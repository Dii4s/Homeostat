//! Portainer : voit les nouvelles images des stacks qu'il a déployées depuis Git, et les met à
//! jour en lui demandant de les redéployer. L'agent ne peut pas s'en charger : leur fichier
//! Compose reste dans le volume de Portainer.

mod client;
mod run;

pub use run::{instant, scheduled, spawn};

use crate::access::{Area, Right};
use crate::db;
use crate::policy;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use anyhow::Context;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration, Utc};
use client::{Client, Error};
use homeostat_common::docker::{registry_interval, registry_refusal, Found, Refusal};
use homeostat_common::{image_name, ContainerState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

const SECRET: &str = "integration:portainer";
const MINE: &str = "Homeostat lui-même : à mettre à jour à la main";
const PORTAINER: &str = "Portainer lui-même : à mettre à jour à la main";

#[derive(Debug, Clone, sqlx::FromRow)]
struct Portainer {
    id: i64,
    name: String,
    url: String,
    secret: String,
    fingerprint: Option<String>,
    host_id: Option<String>,
    env_id: i64,
    enabled: bool,
    version: Option<String>,
    last_ok: Option<String>,
    last_error: Option<String>,
    error_at: Option<String>,
    registries_at: Option<String>,
}

const COLS: &str = "SELECT id, name, url, secret, fingerprint, host_id, env_id, enabled, version, last_ok, last_error, error_at, registries_at FROM portainers";

async fn all(st: &AppState) -> sqlx::Result<Vec<Portainer>> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{COLS} ORDER BY name")))
        .fetch_all(&st.db)
        .await
}
async fn one(st: &AppState, id: i64) -> sqlx::Result<Option<Portainer>> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{COLS} WHERE id = ?")))
        .bind(id)
        .fetch_optional(&st.db)
        .await
}

impl Portainer {
    fn client(&self, st: &AppState) -> anyhow::Result<Client> {
        let key = String::from_utf8(st.vault.open(&self.secret, SECRET)?)?;
        Client::new(&self.url, &key, self.env_id, self.fingerprint.as_deref())
    }
}

// ---------------------------------------------------------------------------
// Relevé
// ---------------------------------------------------------------------------

/// Le conteneur qui fait tourner ce serveur ? Par défaut, Docker donne à un conteneur son
/// identifiant court pour nom d'hôte.
fn is_self(f: &Found) -> bool {
    let host = crate::config::hostname();
    let name = image_name(&f.image).rsplit('/').next().unwrap_or("");
    name == "homeostat" || (host.len() == 12 && f.id.starts_with(&host))
}
fn is_portainer(f: &Found) -> bool {
    let name = image_name(&f.image);
    name.contains("portainer/portainer-") || name.ends_with("portainer/portainer")
}

/// Conteneurs d'une stack : Portainer donne son nom au projet Compose.
fn members<'a>(s: &client::Stack, found: &'a [Found]) -> Vec<&'a Found> {
    let mine = |f: &&Found| f.project.as_ref().is_some_and(|p| p.name == s.name);
    found.iter().filter(mine).collect()
}

/// Pourquoi Homeostat ne redéploie pas cette stack (`None` : il peut).
fn hands_off(s: &client::Stack, members: &[&Found]) -> Option<&'static str> {
    if members.iter().any(|f| is_self(f)) {
        Some(MINE)
    } else if members.iter().any(|f| is_portainer(f)) {
        Some(PORTAINER)
    } else if !s.compose {
        Some("ce n'est pas une stack Docker Compose")
    } else if s.git_ref.is_none() {
        Some("écrite dans Portainer et non déployée depuis Git : à mettre à jour dans Portainer")
    } else if s.status == client::STOPPED {
        Some("stack arrêtée : Homeostat ne la démarre jamais")
    } else if !members.iter().any(|f| f.running) {
        Some("aucun conteneur en marche : Homeostat ne la démarre jamais")
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
struct Digest {
    digest: Option<String>,
    error: Option<String>,
}

/// Interroge les registres, au plus une fois par heure sauf demande. Une image nouvelle
/// l'est tout de suite.
async fn digests(
    st: &AppState,
    p: &Portainer,
    c: &Client,
    images: &BTreeSet<String>,
    force: bool,
) -> anyhow::Result<HashMap<String, Digest>> {
    let rows: Vec<(String, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT image, digest, error FROM portainer_images WHERE portainer_id = ?")
            .bind(p.id)
            .fetch_all(&st.db)
            .await?;
    let mut known: HashMap<String, Digest> = rows
        .into_iter()
        .map(|(i, digest, error)| (i, Digest { digest, error }))
        .collect();
    let every = Duration::from_std(registry_interval(images.len()))?;
    let last = p.registries_at.as_deref().and_then(db::parse);
    let due = force || last.is_none_or(|t| Utc::now() - t >= every);
    known.retain(|i, _| images.contains(i));
    let mut failures = 0;
    for image in images {
        if !due && known.contains_key(image) {
            continue;
        }
        let d = known.entry(image.clone()).or_default();
        match c.remote_digest(image).await {
            Ok(v) => {
                *d = Digest {
                    digest: Some(v),
                    error: None,
                };
                failures = 0;
            }
            // Portainer lui-même ne répond plus : rien à conclure sur l'image.
            Err(e @ (Error::Unreachable(_) | Error::Certificate(_))) => return Err(e.into_err()),
            Err(Error::Status(s, m)) => {
                let refusal = registry_refusal(s, &m);
                // L'empreinte déjà connue reste valable.
                d.error = Some(match refusal {
                    Some(Refusal::Limit) => {
                        "limite de téléchargement du registre atteinte, nouvel essai plus tard".into()
                    }
                    Some(Refusal::Unknown) => {
                        "introuvable dans le registre, ou accès refusé (image locale ou registre privé)".into()
                    }
                    None => format!("registre injoignable : {m}"),
                });
                failures += refusal.is_none() as u32;
                if failures >= 3 {
                    break;
                }
            }
        }
    }
    let mut tx = crate::db::write(&st.db).await?;
    sqlx::query("DELETE FROM portainer_images WHERE portainer_id = ?")
        .bind(p.id)
        .execute(&mut *tx)
        .await?;
    for (image, d) in &known {
        sqlx::query(
            "INSERT INTO portainer_images (portainer_id, image, digest, error) VALUES (?,?,?,?)",
        )
        .bind(p.id)
        .bind(image)
        .bind(&d.digest)
        .bind(&d.error)
        .execute(&mut *tx)
        .await?;
    }
    if due {
        sqlx::query("UPDATE portainers SET registries_at = ? WHERE id = ?")
            .bind(db::now())
            .bind(p.id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(known)
}

struct Row<'a> {
    f: &'a Found,
    stack: Option<i64>,
    /// Empreintes de l'image en service.
    own: Vec<String>,
    note: Option<String>,
}

/// Relit l'état réel d'un Portainer et l'enregistre.
async fn read(st: &AppState, p: &Portainer, host_id: &str, force: bool) -> anyhow::Result<()> {
    let c = p.client(st)?;
    let version = c.version().await.map_err(Error::into_err)?;
    let stacks = c.stacks().await.map_err(Error::into_err)?;
    let found = c.containers().await.map_err(Error::into_err)?;
    let mut rows: Vec<Row> = vec![];
    let mut images: HashMap<String, Vec<String>> = HashMap::new();
    for f in &found {
        let stack = stacks
            .iter()
            .find(|s| f.project.as_ref().is_some_and(|p| p.name == s.name));
        if stack.is_none() && !is_portainer(f) {
            continue; // relevé par l'agent
        }
        if !images.contains_key(&f.image_id) {
            let own = c.image(&f.image_id).await.map_err(Error::into_err)?;
            images.insert(
                f.image_id.clone(),
                own.map(|i| i.digests).unwrap_or_default(),
            );
        }
        let mut own = images[&f.image_id].clone();
        // Une image plus récente déjà téléchargée a pris son étiquette et son empreinte : c'est
        // l'image de l'étiquette qui dit si elle vient d'un registre.
        let local = own.is_empty()
            && c.image(&f.image)
                .await
                .map_err(Error::into_err)?
                .is_some_and(|i| i.digests.is_empty());
        let note = if is_self(f) {
            Some(MINE.to_string())
        } else if is_portainer(f) {
            Some(PORTAINER.to_string())
        } else if f.image.contains("sha256:") {
            Some("version figée par son empreinte dans le fichier Compose".into())
        } else if local {
            Some("image construite ou importée sur cette machine".into())
        } else {
            stack
                .and_then(|s| hands_off(s, &members(s, &found)))
                .map(String::from)
        };
        if !own.contains(&f.image_id) {
            own.push(f.image_id.clone());
        }
        rows.push(Row {
            f,
            stack: stack.map(|s| s.id),
            own,
            note,
        });
    }
    let wanted: BTreeSet<String> = rows
        .iter()
        .filter(|r| r.note.is_none() || is_portainer(r.f))
        .map(|r| r.f.image.clone())
        .collect();
    let known = digests(st, p, &c, &wanted, force).await?;

    let group: Option<i64> = sqlx::query_scalar("SELECT group_id FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_one(&st.db)
        .await?;
    let mut tx = crate::db::write(&st.db).await?;
    let rejected: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT name, rejected FROM containers WHERE host_id = ? AND rejected IS NOT NULL",
    )
    .bind(host_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    sqlx::query("DELETE FROM containers WHERE portainer_id = ?")
        .bind(p.id)
        .execute(&mut *tx)
        .await?;
    for r in &rows {
        let d = known.get(&r.f.image).cloned().unwrap_or_default();
        let newer = d.digest.as_ref().is_some_and(|l| !r.own.contains(l));
        let state = match (&r.note, &d.digest) {
            (Some(_), _) => ContainerState::Unmanaged,
            (None, None) => ContainerState::Unknown,
            (None, Some(_)) if newer => ContainerState::Available,
            (None, Some(_)) => ContainerState::UpToDate,
        };
        let note = match &r.note {
            Some(n) if newer => Some(format!("{n}. Une nouvelle version est disponible")),
            Some(n) => Some(n.clone()),
            None => d.error.clone(),
        };
        // Le refus tombe quand une autre version sort.
        let rejected = rejected
            .get(&r.f.name)
            .filter(|x| newer && d.digest.as_ref() == Some(*x));
        sqlx::query(
            "INSERT OR REPLACE INTO containers (host_id, name, image, project, service, running, version, state, current, latest, note, rejected, fault, portainer_id, stack_id)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(host_id)
        .bind(&r.f.name)
        .bind(&r.f.image)
        .bind(r.f.project.as_ref().map(|p| &p.name))
        .bind(&r.f.service)
        .bind(r.f.running)
        .bind(&r.f.version)
        .bind(state.as_str())
        .bind(r.own.first())
        .bind(&d.digest)
        .bind(note)
        .bind(rejected)
        .bind(lost_network(r.f, &found))
        .bind(p.id)
        .bind(r.stack)
        .execute(&mut *tx)
        .await?;
    }
    let ids: Vec<i64> = stacks.iter().map(|s| s.id).collect();
    sqlx::query("DELETE FROM portainer_stacks WHERE portainer_id = ? AND stack_id NOT IN (SELECT value FROM json_each(?))")
        .bind(p.id)
        .bind(json!(ids).to_string())
        .execute(&mut *tx)
        .await?;
    for s in &stacks {
        sqlx::query(
            "INSERT INTO portainer_stacks (portainer_id, stack_id, name, status, reason) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(portainer_id, stack_id) DO UPDATE SET name = ?3, status = ?4, reason = ?5",
        )
        .bind(p.id)
        .bind(s.id)
        .bind(&s.name)
        .bind(s.status)
        .bind(hands_off(s, &members(s, &found)))
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE portainers SET version = ? WHERE id = ?")
        .bind(&version)
        .bind(p.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    policy::refresh_banned(&st.db, host_id, group).await?;
    Ok(())
}

/// Conteneur dont celui-ci utilisait le réseau : supprimé depuis, il est coupé du réseau.
fn lost_network(f: &Found, all: &[Found]) -> Option<&'static str> {
    let parent = f.network_mode.strip_prefix("container:")?;
    let gone = !all.iter().any(|o| o.id == parent || o.name == parent);
    (gone && f.running).then_some(
        "le conteneur dont il utilise le réseau n'existe plus : redéployez cette stack dans Portainer",
    )
}

/// Relève un Portainer et garde le résultat du contact. Jamais pendant un redéploiement.
async fn refresh(st: &AppState, id: i64, force: bool) -> anyhow::Result<Option<String>> {
    let _one = st.portainer_lock.lock().await;
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE portainer_id = ? AND status = 'running')",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    if busy {
        return Ok(None);
    }
    update_state(st, id, force).await
}

/// Relevé fait par le job lui-même, une fois son travail fini.
async fn reread(st: &AppState, id: i64) -> anyhow::Result<()> {
    let _one = st.portainer_lock.lock().await;
    update_state(st, id, false).await.map(|_| ())
}

async fn update_state(st: &AppState, id: i64, force: bool) -> anyhow::Result<Option<String>> {
    let Some(p) = one(st, id).await?.filter(|p| p.enabled) else {
        return Ok(None);
    };
    let Some(host) = p.host_id.clone() else {
        return Ok(Some("aucun host choisi pour ce Portainer".into()));
    };
    let r = read(st, &p, &host, force)
        .await
        .map_err(|e| format!("{e:#}"));
    contact(st, id, r.as_ref().map(|_| ()).map_err(String::as_str)).await?;
    Ok(r.err())
}

async fn contact(st: &AppState, id: i64, r: Result<(), &str>) -> sqlx::Result<()> {
    match r {
        Ok(()) => sqlx::query(
            "UPDATE portainers SET last_ok = ?, last_error = NULL, error_at = NULL WHERE id = ?",
        )
        .bind(db::now()),
        Err(e) => {
            tracing::warn!(portainer = id, "{e}");
            sqlx::query("UPDATE portainers SET last_error = ?, error_at = ? WHERE id = ?")
                .bind(e.to_string())
                .bind(db::now())
        }
    }
    .bind(id)
    .execute(&st.db)
    .await
    .map(|_| ())
}

impl Error {
    fn into_err(self) -> anyhow::Error {
        anyhow::anyhow!("{self}")
    }
}

// ---------------------------------------------------------------------------
// Réglages (administrateurs)
// ---------------------------------------------------------------------------

pub async fn describe(st: &AppState) -> ApiResult<Vec<Value>> {
    let mut v = vec![];
    for p in all(st).await? {
        let host: Option<String> = sqlx::query_scalar("SELECT name FROM hosts WHERE id = ?")
            .bind(&p.host_id)
            .fetch_optional(&st.db)
            .await?;
        let stacks: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM portainer_stacks WHERE portainer_id = ?")
                .bind(p.id)
                .fetch_one(&st.db)
                .await?;
        v.push(json!({
            "id": p.id, "name": p.name, "url": p.url, "host_id": p.host_id, "host": host,
            "env_id": p.env_id, "enabled": p.enabled, "pinned": p.fingerprint, "version": p.version,
            "last_ok": p.last_ok, "last_error": p.last_error, "error_at": p.error_at, "stacks": stacks,
        }));
    }
    Ok(v)
}

#[derive(Deserialize)]
pub struct Input {
    name: String,
    url: String,
    /// Vide : clé inchangée, si l'adresse l'est aussi.
    #[serde(default)]
    key: String,
    /// Certificat accepté par l'administrateur (`sha256:…`).
    fingerprint: Option<String>,
    host_id: String,
    env_id: i64,
}

#[derive(Deserialize)]
pub struct TestInput {
    /// Portainer déjà enregistré dont la clé peut servir.
    id: Option<i64>,
    url: String,
    #[serde(default)]
    key: String,
    fingerprint: Option<String>,
}

/// Adresse sans `/` final ni `/api`.
fn clean_url(url: &str) -> ApiResult<String> {
    let bad = || ApiError::bad("adresse invalide (https://portainer.example.lan:9443)");
    let u = reqwest::Url::parse(url.trim()).map_err(|_| bad())?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(bad());
    }
    let s = u.as_str().trim_end_matches('/');
    Ok(s.strip_suffix("/api").unwrap_or(s).to_string())
}

fn clean_fingerprint(f: Option<&str>) -> ApiResult<Option<String>> {
    let Some(f) = f.map(str::trim).filter(|f| !f.is_empty()) else {
        return Ok(None);
    };
    let hex = f.strip_prefix("sha256:").unwrap_or("");
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad("empreinte de certificat invalide"));
    }
    Ok(Some(f.to_lowercase()))
}

/// Clé donnée, ou celle déjà enregistrée si l'adresse n'a pas changé : une clé ne part
/// jamais vers une adresse pour laquelle elle n'a pas été saisie.
fn key_for(st: &AppState, given: &str, url: &str, old: Option<&Portainer>) -> ApiResult<String> {
    let given = given.trim();
    if !given.is_empty() {
        if given.len() > 500 || !given.chars().all(|c| c.is_ascii_graphic()) {
            return Err(ApiError::bad("clé invalide"));
        }
        return Ok(given.to_string());
    }
    match old {
        Some(p) if p.url == url => {
            Ok(String::from_utf8(st.vault.open(&p.secret, SECRET)?).context("clé illisible")?)
        }
        Some(_) => Err(ApiError::bad("adresse modifiée : ressaisissez la clé API")),
        None => Err(ApiError::bad("clé API requise")),
    }
}

/// Vérifie l'adresse, le certificat, la clé et la version.
pub async fn test(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(t): Json<TestInput>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let url = clean_url(&t.url)?;
    let old = match t.id {
        Some(id) => one(&st, id).await?,
        None => None,
    };
    let key = key_for(&st, &t.key, &url, old.as_ref())?;
    let pin = clean_fingerprint(t.fingerprint.as_deref())?;
    let c = Client::new(&url, &key, 0, pin.as_deref())?;
    let r = async {
        let version = c.version().await?;
        let envs = c.environments().await?;
        Ok((version, envs, c.is_admin().await?))
    };
    match r.await {
        Ok((version, envs, admin)) => Ok(Json(json!({
            "version": version, "admin": admin,
            "environments": envs.iter().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
        }))),
        // La clé n'est pas partie : la connexion s'est arrêtée au certificat.
        Err(Error::Certificate(r)) => Ok(Json(
            json!({ "untrusted": r.fingerprint, "changed": r.changed }),
        )),
        Err(e) => Err(ApiError(StatusCode::BAD_GATEWAY, e.to_string())),
    }
}

impl Input {
    async fn check(&self, st: &AppState) -> ApiResult<(String, String, Option<String>)> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 60 {
            return Err(ApiError::bad("nom requis (60 caractères au plus)"));
        }
        let host: Option<String> = sqlx::query_scalar("SELECT os FROM hosts WHERE id = ?")
            .bind(&self.host_id)
            .fetch_optional(&st.db)
            .await?;
        if host.as_deref() != Some("debian") {
            return Err(ApiError::bad(
                "choisissez le host Debian où tourne ce Portainer",
            ));
        }
        Ok((
            name.to_string(),
            clean_url(&self.url)?,
            clean_fingerprint(self.fingerprint.as_deref())?,
        ))
    }
}

pub async fn create(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(i): Json<Input>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let (name, url, pin) = i.check(&st).await?;
    let key = key_for(&st, &i.key, &url, None)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO portainers (name, url, secret, fingerprint, host_id, env_id) VALUES (?,?,?,?,?,?) RETURNING id",
    )
    .bind(&name)
    .bind(&url)
    .bind(st.vault.seal(key.as_bytes(), SECRET)?)
    .bind(&pin)
    .bind(&i.host_id)
    .bind(i.env_id)
    .fetch_one(&st.db)
    .await?;
    let details = saved_details(&url, pin.as_deref(), true);
    db::audit(&st.db, &u.username, "portainer.added", &name, details).await;
    Ok(Json(
        json!({ "id": id, "error": refresh(&st, id, true).await? }),
    ))
}

fn saved_details(url: &str, pin: Option<&str>, new_key: bool) -> String {
    format!(
        "{url}, {}{}",
        if new_key {
            "clé enregistrée"
        } else {
            "clé inchangée"
        },
        pin.map(|f| format!(", certificat accepté {f}"))
            .unwrap_or_default()
    )
}

pub async fn update(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(i): Json<Input>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let old = one(&st, id).await?.ok_or_else(ApiError::not_found)?;
    idle(&st, id).await?;
    let (name, url, pin) = i.check(&st).await?;
    let key = key_for(&st, &i.key, &url, Some(&old))?;
    let moved =
        old.host_id.as_deref() != Some(&i.host_id) || old.env_id != i.env_id || old.url != url;
    sqlx::query("UPDATE portainers SET name = ?, url = ?, secret = ?, fingerprint = ?, host_id = ?, env_id = ? WHERE id = ?")
        .bind(&name)
        .bind(&url)
        .bind(st.vault.seal(key.as_bytes(), SECRET)?)
        .bind(&pin)
        .bind(&i.host_id)
        .bind(i.env_id)
        .bind(id)
        .execute(&st.db)
        .await?;
    if moved {
        // Ce ne sont plus les mêmes stacks : leurs réglages ne valent plus.
        forget(&st, id).await?;
        sqlx::query("DELETE FROM portainer_stacks WHERE portainer_id = ?")
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    let details = saved_details(&url, pin.as_deref(), !i.key.trim().is_empty());
    db::audit(&st.db, &u.username, "portainer.updated", &name, details).await;
    Ok(Json(
        json!({ "id": id, "error": refresh(&st, id, true).await? }),
    ))
}

/// Retire ses conteneurs : l'agent les relèvera de nouveau, sans pouvoir y toucher.
async fn forget(st: &AppState, id: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM containers WHERE portainer_id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    sqlx::query(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?, error = 'Portainer retiré ou désactivé'
         WHERE portainer_id = ? AND status = 'queued'",
    )
    .bind(db::now())
    .bind(id)
    .execute(&st.db)
    .await?;
    Ok(())
}

async fn idle(st: &AppState, id: i64) -> ApiResult<()> {
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE portainer_id = ? AND status = 'running')",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    if busy {
        return Err(ApiError::conflict(
            "un redéploiement est en cours sur ce Portainer",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct Enable {
    enabled: bool,
}

pub async fn enable(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(e): Json<Enable>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let p = one(&st, id).await?.ok_or_else(ApiError::not_found)?;
    idle(&st, id).await?;
    sqlx::query("UPDATE portainers SET enabled = ? WHERE id = ?")
        .bind(e.enabled)
        .bind(id)
        .execute(&st.db)
        .await?;
    let action = if e.enabled {
        "portainer.enabled"
    } else {
        forget(&st, id).await?;
        "portainer.disabled"
    };
    db::audit(&st.db, &u.username, action, &p.name, "").await;
    Ok(Json(json!({ "error": refresh(&st, id, true).await? })))
}

pub async fn delete(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let p = one(&st, id).await?.ok_or_else(ApiError::not_found)?;
    idle(&st, id).await?;
    forget(&st, id).await?;
    sqlx::query("DELETE FROM portainers WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(&st.db, &u.username, "portainer.deleted", &p.name, "").await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Stacks d'un host
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
struct StackRow {
    stack_id: i64,
    name: String,
    status: i64,
    reason: Option<String>,
    auto: bool,
    rank: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
struct ContainerRow {
    #[serde(skip)]
    stack_id: Option<i64>,
    name: String,
    image: String,
    service: Option<String>,
    running: bool,
    version: Option<String>,
    state: String,
    #[serde(skip)]
    latest: Option<String>,
    note: Option<String>,
    banned: Option<String>,
    rejected: Option<String>,
    fault: Option<String>,
}

/// Stacks dans l'ordre de passage, avec leurs conteneurs.
async fn stacks(st: &AppState, id: i64) -> sqlx::Result<Vec<(StackRow, Vec<ContainerRow>)>> {
    let list: Vec<StackRow> = sqlx::query_as(
        "SELECT stack_id, name, status, reason, auto, rank FROM portainer_stacks WHERE portainer_id = ? ORDER BY rank, name",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let all = containers(st, id).await?;
    Ok(list
        .into_iter()
        .map(|s| {
            let of = |c: &&ContainerRow| c.stack_id == Some(s.stack_id);
            let mine = all.iter().filter(of).cloned().collect();
            (s, mine)
        })
        .collect())
}

async fn containers(st: &AppState, id: i64) -> sqlx::Result<Vec<ContainerRow>> {
    sqlx::query_as(
        "SELECT stack_id, name, image, service, running, version, state, latest, note, banned, rejected, fault
         FROM containers WHERE portainer_id = ? ORDER BY name",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await
}

/// Pourquoi cette stack ne peut pas être mise à jour (`None` : elle a une nouvelle version).
fn refusal(s: &StackRow, list: &[ContainerRow]) -> Option<String> {
    if let Some(r) = &s.reason {
        return Some(r.clone());
    }
    let new = |c: &&ContainerRow| c.state == "available";
    // Portainer télécharge toutes les images de la stack : un banni passerait aussi.
    if let Some(c) = list.iter().filter(new).find(|c| c.banned.is_some()) {
        return Some(format!(
            "{} est banni, et le redéploiement le mettrait à jour aussi",
            c.name
        ));
    }
    if !list.iter().any(|c| new(&c)) {
        return Some("à jour".into());
    }
    None
}

/// Versions qui n'ont pas démarré : elles attendent un clic.
fn all_rejected(list: &[ContainerRow]) -> bool {
    list.iter()
        .filter(|c| c.state == "available")
        .all(|c| c.rejected.is_some() && c.rejected == c.latest)
}

/// `GET /hosts/{id}/portainer` : ce que Portainer gère sur ce host.
pub async fn for_host(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(host): Path<String>,
) -> ApiResult<Json<Value>> {
    crate::web::api::host_for(&st, &u, &host, Area::Containers, Right::Read).await?;
    let sql = format!("{COLS} WHERE host_id = ? AND enabled = 1");
    let p: Option<Portainer> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&host)
        .fetch_optional(&st.db)
        .await?;
    let Some(p) = p else {
        return Ok(Json(Value::Null));
    };
    let list: Vec<Value> = stacks(&st, p.id)
        .await?
        .into_iter()
        .map(|(s, c)| {
            let why = refusal(&s, &c);
            json!({ "id": s.stack_id, "name": s.name, "status": s.status, "auto": s.auto, "rank": s.rank,
                    "ready": why.is_none(), "why": why, "containers": c })
        })
        .collect();
    let others: Vec<ContainerRow> = containers(&st, p.id)
        .await?
        .into_iter()
        .filter(|c| c.stack_id.is_none())
        .collect();
    Ok(Json(json!({
        "id": p.id, "name": p.name, "version": p.version, "last_ok": p.last_ok, "last_error": p.last_error,
        "error_at": p.error_at, "registries_at": p.registries_at, "stacks": list, "others": others,
    })))
}

async fn reachable(
    st: &AppState,
    u: &CurrentUser,
    id: i64,
    area: Area,
) -> ApiResult<(Portainer, String)> {
    let p = one(st, id).await?.ok_or_else(ApiError::not_found)?;
    let host = p.host_id.clone().ok_or_else(ApiError::not_found)?;
    crate::web::api::host_for(st, u, &host, area, Right::Write).await?;
    if !p.enabled {
        return Err(ApiError::bad("ce Portainer est désactivé"));
    }
    Ok((p, host))
}

/// « Vérifier maintenant » : relit les stacks et interroge les registres.
pub async fn check_now(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    reachable(&st, &u, id, Area::Containers).await?;
    Ok(Json(json!({ "error": refresh(&st, id, true).await? })))
}

#[derive(Deserialize)]
pub struct StackInput {
    auto: Option<bool>,
    rank: Option<i64>,
}

pub async fn update_stack(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((id, stack)): Path<(i64, i64)>,
    Json(i): Json<StackInput>,
) -> ApiResult<StatusCode> {
    let (p, _) = reachable(&st, &u, id, Area::Policies).await?;
    if i.rank.is_some_and(|r| !(1..=99).contains(&r)) {
        return Err(ApiError::bad("ordre de passage entre 1 et 99"));
    }
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE portainer_stacks SET auto = COALESCE(?, auto), rank = COALESCE(?, rank)
         WHERE portainer_id = ? AND stack_id = ? RETURNING name",
    )
    .bind(i.auto)
    .bind(i.rank)
    .bind(id)
    .bind(stack)
    .fetch_optional(&st.db)
    .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    let mut what = vec![];
    what.extend(
        i.auto
            .map(|a| format!("mise à jour {}", if a { "automatique" } else { "manuelle" })),
    );
    what.extend(i.rank.map(|r| format!("ordre {r}")));
    db::audit(
        &st.db,
        &u.username,
        "portainer.stack",
        &p.name,
        format!("{name} : {}", what.join(", ")),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct UpdateInput {
    stacks: Vec<i64>,
}

/// Met à jour des stacks, dans leur ordre de passage.
pub async fn update_stacks(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(i): Json<UpdateInput>,
) -> ApiResult<Json<Value>> {
    let (p, host) = reachable(&st, &u, id, Area::Containers).await?;
    let mut items = vec![];
    for (s, list) in stacks(&st, id).await? {
        if !i.stacks.contains(&s.stack_id) {
            continue;
        }
        if let Some(why) = refusal(&s, &list) {
            return Err(ApiError::bad(format!("{} : {why}", s.name)));
        }
        items.push(run::Item::new(&s, &list));
    }
    if items.is_empty() || items.len() != i.stacks.len() {
        return Err(ApiError::bad("choisissez au moins une stack"));
    }
    let names: Vec<&str> = items.iter().map(|s| s.name.as_str()).collect();
    let asked = format!("{} : {}", p.name, names.join(", "));
    let job = run::queue(&st, &p, &host, items, "manual", &u.username, None).await?;
    let host: String = sqlx::query_scalar("SELECT name FROM hosts WHERE id = ?")
        .bind(&host)
        .fetch_one(&st.db)
        .await?;
    db::audit(
        &st.db,
        &u.username,
        "portainer.update",
        &host,
        format!("job #{job}, {asked}"),
    )
    .await;
    Ok(Json(json!({ "job_id": job })))
}
