//! Version d'Homeostat publiée, pour la dire à côté du logo, avec ses nouveautés et la commande
//! qui l'installe. Indépendante de l'intégration GitHub et sans jeton : vérifiée à chaque
//! connexion et chaque jour, sauf si un administrateur l'arrête.

use super::github::{self, Failure, Release};
use crate::db;
use crate::notify;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const REPO: &str = "Dii4s/Homeostat";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Sans réponse de GitHub depuis ce délai, « à jour » ne se dit plus.
const STALE_DAYS: i64 = 3;
/// À la connexion, un essai plus récent est réutilisé.
const REUSE_MINUTES: i64 = 5;
/// Présent et « off » : aucune vérification automatique.
const AUTO: &str = "release_check";
/// Notes d'une version : au-delà, la suite se lit sur GitHub.
const MAX_NOTES: usize = 20_000;

/// Une version plus récente que celle installée.
#[derive(Serialize, Deserialize)]
struct News {
    version: String,
    published_at: Option<String>,
    /// Texte de la Release (Markdown).
    body: String,
}

#[derive(Default)]
pub struct Checker {
    one: tokio::sync::Mutex<()>,
    running: AtomicBool,
}

/// Vrai le temps d'une vérification, même si elle est abandonnée en route.
struct Running<'a>(&'a AtomicBool);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    tag: Option<String>,
    url: Option<String>,
    etag: Option<String>,
    checked_at: Option<String>,
    next_check: Option<String>,
    error: Option<String>,
    tried_at: Option<String>,
    /// `hidden`, `limit`, `unreachable` ou `other`.
    reason: Option<String>,
    /// Liste de [`News`], de la plus récente à la plus ancienne.
    news: Option<String>,
    /// Dernière étiquette annoncée aux contacts.
    notified: Option<String>,
}

async fn row(st: &AppState) -> sqlx::Result<Row> {
    sqlx::query_as(
        "SELECT tag, url, etag, checked_at, next_check, error, tried_at, reason, news, notified FROM homeostat_release",
    )
    .fetch_one(&st.db)
    .await
}

fn after(at: Option<&str>, t: DateTime<Utc>) -> bool {
    at.and_then(db::parse) > Some(t)
}

/// `version` est-elle plus récente que celle installée ? `None` : incomparables.
fn newer(version: &str) -> Option<bool> {
    let (v, mine) = github::numbers(version).zip(github::numbers(VERSION))?;
    github::compare(&v, &mine).map(|o| o.is_gt())
}

/// Versions stables publiées après celle installée, avec leurs notes.
fn news(list: &[Release]) -> Vec<News> {
    let mut out: Vec<(Vec<u64>, News)> = list
        .iter()
        .filter_map(|r| {
            let version = github::tag_version(REPO, &r.tag_name);
            (newer(version) == Some(true)).then_some(())?;
            Some((
                github::numbers(version)?,
                News {
                    version: version.into(),
                    published_at: r.published_at.clone(),
                    body: r
                        .body
                        .iter()
                        .flat_map(|b| b.chars())
                        .take(MAX_NOTES)
                        .collect(),
                },
            ))
        })
        .collect();
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().map(|(_, n)| n).collect()
}

async fn automatic(st: &AppState) -> sqlx::Result<bool> {
    Ok(db::setting(&st.db, AUTO).await?.as_deref() != Some("off"))
}

async fn check(st: &AppState) -> anyhow::Result<()> {
    let _one = st.release.one.lock().await;
    st.release.running.store(true, Ordering::SeqCst);
    let _running = Running(&st.release.running);
    let old = row(st).await?;
    let now = Utc::now();
    // Jamais avant l'heure donnée par GitHub, même à la demande.
    let paused =
        matches!(old.reason.as_deref(), Some("limit")) && after(old.next_check.as_deref(), now);
    if paused {
        return Ok(());
    }
    let jitter = rand::thread_rng().gen_range(0..120);
    let day = now + Duration::hours(24) + Duration::minutes(jitter);
    let found = github::recent(st, None, REPO, old.etag.as_deref())
        .await
        .and_then(|found| {
            let Some((mut list, etag)) = found else {
                return Ok(None);
            };
            list.retain(|r| !r.prerelease);
            let news = news(&list);
            Ok(Some((github::highest(REPO, list)?, news, etag)))
        });
    let (reason, error, next) = match found {
        Ok(found) => {
            if let Some((r, news, etag)) = found {
                sqlx::query(
                    "UPDATE homeostat_release SET tag = ?, url = ?, published_at = ?, etag = ?, news = ?",
                )
                .bind(r.tag_name.chars().take(200).collect::<String>())
                .bind(github::page(REPO, r.html_url))
                .bind(r.published_at)
                .bind(etag)
                .bind(serde_json::to_string(&news)?)
                .execute(&st.db)
                .await?;
            }
            sqlx::query("UPDATE homeostat_release SET checked_at = ?")
                .bind(db::fmt(now))
                .execute(&st.db)
                .await?;
            announce(st).await?;
            (None, None, day)
        }
        Err(Failure::Hidden) => (Some("hidden"), None, day),
        Err(Failure::Pause(until, e)) => (Some("limit"), Some(e), until),
        Err(Failure::Project(e) | Failure::Token(_, e)) => (Some("other"), Some(e), day),
        Err(Failure::Unreachable(e)) => (
            Some("unreachable"),
            Some(e),
            now + Duration::minutes(60 + jitter / 4),
        ),
    };
    if let Some(e) = &error {
        tracing::warn!("version publiée non vérifiée : {e}");
    }
    sqlx::query("UPDATE homeostat_release SET tried_at = ?, next_check = ?, reason = ?, error = ?")
        .bind(db::fmt(now))
        .bind(db::fmt(next))
        .bind(reason)
        .bind(error)
        .execute(&st.db)
        .await?;
    Ok(())
}

/// Prévient les contacts d'une nouvelle version, une seule fois.
async fn announce(st: &AppState) -> sqlx::Result<()> {
    let r = row(st).await?;
    let Some(tag) = r.tag.filter(|t| r.notified.as_ref() != Some(t)) else {
        return Ok(());
    };
    let version = github::tag_version(REPO, &tag);
    if newer(version) != Some(true) {
        return Ok(());
    }
    sqlx::query("UPDATE homeostat_release SET notified = ?")
        .bind(&tag)
        .execute(&st.db)
        .await?;
    notify::release(
        st,
        "Homeostat",
        version,
        &format!("Version installée : {VERSION}. Nouveautés et commande de mise à jour : dans Homeostat, cliquer sur la version à côté du logo."),
        r.url.as_deref().unwrap_or_default(),
    );
    Ok(())
}

/// Vérification du jour, dans la même tâche que les projets suivis.
pub async fn due(st: &AppState) -> anyhow::Result<()> {
    if automatic(st).await? && !after(row(st).await?.next_check.as_deref(), Utc::now()) {
        check(st).await?;
    }
    Ok(())
}

async fn wanted(st: &AppState) -> sqlx::Result<bool> {
    let recent = Utc::now() - Duration::minutes(REUSE_MINUTES);
    Ok(automatic(st).await? && !after(row(st).await?.tried_at.as_deref(), recent))
}

/// À chaque connexion, sans la retarder.
pub async fn on_login(st: &Shared) {
    if !wanted(st).await.unwrap_or(false) || st.release.running.swap(true, Ordering::SeqCst) {
        return;
    }
    let server = st.clone();
    st.spawn(async move {
        if let Err(e) = check(&server).await {
            tracing::error!("version publiée : {e:#}");
        }
    });
}

/// `current`, `behind`, ou `unknown` avec sa raison.
pub async fn describe(st: &AppState) -> sqlx::Result<Value> {
    let r = row(st).await?;
    let latest = r.tag.as_deref().map(|t| github::tag_version(REPO, t));
    let behind = latest.and_then(newer);
    let fresh = after(
        r.checked_at.as_deref(),
        Utc::now() - Duration::days(STALE_DAYS),
    );
    let state = match behind {
        Some(true) => "behind",
        Some(false) if fresh => "current",
        _ => "unknown",
    };
    Ok(json!({
        "version": VERSION, "state": state, "latest": latest,
        "checking": st.release.running.load(Ordering::SeqCst),
        "checked_at": r.checked_at, "tried_at": r.tried_at, "reason": r.reason, "error": r.error,
        "retry_at": r.next_check.filter(|_| r.reason.as_deref() == Some("limit")),
        "notes": if behind == Some(true) { r.url.unwrap_or_default() } else {
            format!("https://github.com/{REPO}/releases/tag/v{VERSION}")
        },
    }))
}

/// Commande qui installe la version `tag`, selon la façon dont ce serveur a été installé
/// (`root` : `/`). Rien si l'une ou l'autre n'est pas reconnue. Le numéro vient de GitHub et finit
/// dans un terminal de root : des chiffres et des points, rien d'autre.
fn update_command(root: &Path, tag: &str) -> Option<Value> {
    let v = tag.strip_prefix('v')?;
    let number = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if !v.split('.').all(number) {
        return None;
    }
    let is = |p: &str| root.join(p).exists();
    if is("var/lib/dpkg/info/homeostat-server.list") {
        let from = format!("https://github.com/{REPO}/releases/download/v{v}");
        let deb = format!("homeostat-server_{v}-1_amd64.deb");
        return Some(json!({ "kind": "deb", "command": format!(
            "(cd \"$(mktemp -d)\" && curl -fsSLO {from}/{deb} && curl -fsSL {from}/SHA256SUMS | sha256sum -c --ignore-missing && apt-get install ./{deb})"
        )}));
    }
    is(".dockerenv")
        .then(|| json!({ "kind": "docker", "command": "git pull && docker compose up -d --build" }))
}

async fn details(st: &AppState) -> ApiResult<Value> {
    let mut v = describe(st).await?;
    v["automatic"] = json!(automatic(st).await?);
    let r = row(st).await?;
    let news: Vec<News> = r
        .news
        .and_then(|n| serde_json::from_str(&n).ok())
        .unwrap_or_default();
    // Le serveur a pu être mis à jour depuis la vérification.
    let news = news.into_iter().filter(|n| newer(&n.version) == Some(true));
    v["news"] = json!(news.collect::<Vec<_>>());
    if v["state"] == "behind" {
        v["update"] = json!(r.tag.and_then(|t| update_command(Path::new("/"), &t)));
    }
    Ok(v)
}

/// Fenêtre « Version », ouverte à tout compte connecté.
pub async fn get(State(st): State<Shared>, _u: CurrentUser) -> ApiResult<Json<Value>> {
    Ok(Json(details(&st).await?))
}

/// « Vérifier maintenant ». Un compte sans droits ne peut pas épuiser les demandes à GitHub.
pub async fn check_now(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let minute = Utc::now() - Duration::minutes(1);
    if u.access.admin || !after(row(&st).await?.tried_at.as_deref(), minute) {
        check(&st).await?;
    }
    Ok(Json(details(&st).await?))
}

#[derive(Deserialize)]
pub struct AutoReq {
    automatic: bool,
}

pub async fn configure(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<AutoReq>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    db::set_setting(&st.db, AUTO, if r.automatic { "on" } else { "off" })
        .await
        .map_err(ApiError::from)?;
    let what = if r.automatic {
        "vérification automatique activée"
    } else {
        "vérification automatique arrêtée"
    };
    db::audit(&st.db, &u.username, "release.check", "Homeostat", what).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_command_follows_the_installation() {
        let root = std::env::temp_dir().join(format!("homeostat-cmd-{}", std::process::id()));
        std::fs::create_dir_all(root.join("var/lib/dpkg/info")).unwrap();
        let command = |tag: &str| {
            update_command(&root, tag).map(|c| c["command"].as_str().unwrap().to_string())
        };
        assert_eq!(command("v0.3.12"), None);
        std::fs::write(root.join(".dockerenv"), "").unwrap();
        assert!(command("v0.3.12").unwrap().contains("docker compose"));
        let deb = root.join("var/lib/dpkg/info/homeostat-server.list");
        std::fs::write(deb, "").unwrap();
        let c = command("v0.3.12").unwrap();
        assert!(c.contains("/releases/download/v0.3.12/homeostat-server_0.3.12-1_amd64.deb"));
        for bad in [
            "0.3.12",
            "v",
            "v1..2",
            "v1.2; reboot",
            "v1.2-rc1",
            "v$(id)",
            "v1.2\n3",
        ] {
            assert_eq!(command(bad), None, "{bad}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
