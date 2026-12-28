//! GitHub : signale les versions publiées par un projet et pas encore proposées par apt.
//! Rien n'est installé : un paquet pris sur GitHub ne passe pas par la signature du dépôt.

use super::{load, record};
use crate::access::Area;
use crate::db;
use crate::notify;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;

const KIND: &str = "github";
const SECRET: &str = "integration:github";
/// Une vérification par jour et par projet, à une heure qui varie.
const EVERY_HOURS: i64 = 24;
/// Homeostat lui-même. Dépôt privé : GitHub ne répond qu'avec un jeton qui y a accès.
const OWN_REPO: &str = "Dii4s/Homeostat";
const OWN_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Sans réponse de GitHub depuis ce délai, « à jour » ne se dit plus.
const OWN_STALE_DAYS: i64 = 3;

// ---------------------------------------------------------------------------
// Projets et versions
// ---------------------------------------------------------------------------

/// `propriétaire/projet`, à partir de cette forme ou d'une adresse GitHub.
pub fn parse_repo(s: &str) -> Option<String> {
    let s = s.trim();
    let path = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .map_or(Some(s), |r| {
            r.strip_prefix("www.")
                .unwrap_or(r)
                .strip_prefix("github.com/")
        })?;
    let path = path.split(['?', '#']).next()?;
    let mut it = path.split('/');
    let (owner, repo) = (it.next()?, it.next()?);
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    // Placés dans l'adresse appelée.
    let ok = |s: &str, extra: &str| {
        (1..=100).contains(&s.len())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    (ok(owner, "-") && ok(repo, "-._") && !repo.starts_with('.')).then(|| format!("{owner}/{repo}"))
}

/// Nombres au début d'un numéro de version : `1.2.3-BETA` → `[1, 2, 3]`. `None` si le texte
/// ne se compare pas (`nightly`, une date, un identifiant de commit).
fn numbers(s: &str) -> Option<Vec<u64>> {
    let end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let head = s[..end].trim_end_matches('.');
    let v = head
        .split('.')
        .map(|n| n.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    let next = s[end..].chars().next();
    let commit = v.len() == 1 && next.is_some_and(|c| c.is_ascii_alphabetic());
    let date = v.len() == 1 && (v[0] > 9_999_999 || (v[0] >= 1990 && next == Some('-')));
    (!commit && !date).then_some(v)
}

/// Version d'une étiquette, sans le nom du projet ni le « v » : `nexterm-v1.2.3` → `1.2.3`.
fn tag_version<'a>(repo: &str, tag: &'a str) -> &'a str {
    let name = repo.rsplit('/').next().unwrap_or(repo);
    let strip = |s: &'a str, p: &str| match s.get(..p.len()) {
        Some(h) if h.eq_ignore_ascii_case(p) => {
            let r = s[p.len()..].trim_start_matches(['-', '_', '/', ' ', '.']);
            r.starts_with(|c: char| c.is_ascii_digit() || c == 'v' || c == 'V')
                .then_some(r)
        }
        _ => None,
    };
    let mut s = tag.trim();
    for p in [name, "release", "version", "v"] {
        s = strip(s, p).unwrap_or(s);
    }
    // Autre préfixe (`docker-v29.1.0`) : seulement devant un vrai numéro, avec un point.
    let start = s.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
    let prefix = s[..start]
        .chars()
        .all(|c| c.is_ascii_alphabetic() || "-_/".contains(c));
    if start > 0 && prefix && numbers(&s[start..]).is_some_and(|n| n.len() > 1) {
        s = &s[start..];
    }
    s
}

/// Version d'un paquet sans époque ni révision : `5:1.2.3-1~debian.13` → `1.2.3`.
fn package_numbers(v: &str) -> Option<Vec<u64>> {
    let v = match v.split_once(':') {
        Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => r,
        _ => v,
    };
    numbers(v.trim_start_matches(['v', 'V']))
}

/// Compare les nombres seuls (`1.2` = `1.2.0`). `None` : une date face à un numéro.
fn compare(a: &[u64], b: &[u64]) -> Option<Ordering> {
    let year = |v: &[u64]| v.first().is_some_and(|n| *n >= 1990);
    if year(a) != year(b) {
        return None;
    }
    let n = a.len().max(b.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    (0..n)
        .map(|i| at(a, i).cmp(&at(b, i)))
        .find(|o| o.is_ne())
        .or(Some(Ordering::Equal))
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct Project {
    id: i64,
    repo: String,
    packages: String,
    prereleases: bool,
    tag: Option<String>,
    url: Option<String>,
    published_at: Option<String>,
    etag: Option<String>,
    checked_at: Option<String>,
    error: Option<String>,
    ignored: Option<String>,
    notified: Option<String>,
}

const COLS: &str = "SELECT id, repo, packages, prereleases, tag, url, published_at, etag, checked_at, error, ignored, notified FROM github_projects";

impl Project {
    fn packages(&self) -> Vec<String> {
        serde_json::from_str(&self.packages).unwrap_or_default()
    }
    fn name(&self) -> &str {
        self.repo.rsplit('/').next().unwrap_or(&self.repo)
    }
    fn version(&self) -> &str {
        tag_version(&self.repo, self.tag.as_deref().unwrap_or(""))
    }
    fn hidden(&self) -> bool {
        self.tag.is_some() && self.tag == self.ignored
    }
}

async fn projects(st: &AppState) -> sqlx::Result<Vec<Project>> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{COLS} ORDER BY repo")))
        .fetch_all(&st.db)
        .await
}

async fn project(st: &AppState, id: i64) -> sqlx::Result<Option<Project>> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{COLS} WHERE id = ?")))
        .bind(id)
        .fetch_optional(&st.db)
        .await
}

/// Un paquet suivi, sur un host.
#[derive(Debug, Clone, Serialize)]
struct Installed {
    host_id: String,
    host: String,
    package: String,
    source: String,
    version: String,
    /// La version publiée est plus récente, et le dépôt du paquet ne la propose pas encore.
    /// `None` : les numéros ne se comparent pas.
    behind: Option<bool>,
}

/// Où le projet est installé. `hosts` : identifiants en JSON.
async fn installed(st: &AppState, p: &Project, hosts: &str) -> sqlx::Result<Vec<Installed>> {
    type Row = (String, String, String, String, String, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT h.id, h.name, p.name, p.source, p.version,
                (SELECT json_group_array(u.new_version) FROM updates u
                  WHERE u.host_id = p.host_id AND u.name = p.name AND u.new_version IS NOT NULL)
         FROM packages p JOIN hosts h ON h.id = p.host_id
         WHERE h.status = 'active' AND h.id IN (SELECT value FROM json_each(?))
           AND p.name IN (SELECT value FROM json_each(?)) ORDER BY h.name, p.name",
    )
    .bind(hosts)
    .bind(&p.packages)
    .fetch_all(&st.db)
    .await?;
    let published = numbers(p.version());
    // La version publiée dépasse-t-elle celle-ci ?
    let newer = |v: &str| {
        let o = compare(published.as_deref()?, &package_numbers(v)?)?;
        Some(o.is_gt())
    };
    Ok(rows
        .into_iter()
        .map(|(host_id, host, package, source, version, offered)| {
            let offered: Vec<String> = offered
                .and_then(|o| serde_json::from_str(&o).ok())
                .unwrap_or_default();
            // Déjà proposée par le dépôt : c'est une mise à jour normale.
            let coming = offered.iter().any(|v| newer(v) == Some(false));
            Installed {
                behind: newer(&version).map(|n| n && !coming),
                host_id,
                host,
                package,
                source,
                version,
            }
        })
        .collect())
}

async fn all_hosts(st: &AppState) -> sqlx::Result<String> {
    sqlx::query_scalar("SELECT json_group_array(id) FROM hosts")
        .fetch_one(&st.db)
        .await
}

// ---------------------------------------------------------------------------
// Interrogation de GitHub
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
}

#[derive(Debug)]
enum Failure {
    /// Propre au projet : introuvable, privé, sans version publiée…
    Project(String),
    /// Limite atteinte ou jeton refusé : plus aucune demande avant cette heure.
    Pause(DateTime<Utc>, String),
    /// GitHub injoignable ou en panne : dernier résultat gardé, nouvel essai plus tard.
    Unreachable(String),
}

fn header<'a>(r: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    r.headers().get(name)?.to_str().ok()
}

fn at(t: DateTime<Utc>) -> String {
    format!("{} UTC", t.format("%d/%m à %H:%M"))
}

/// Attente demandée par GitHub, si la réponse est un refus pour cause de limite.
fn limited(r: &reqwest::Response, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let status = r.status().as_u16();
    if status != 403 && status != 429 {
        return None;
    }
    let until = if let Some(s) = header(r, "retry-after").and_then(|v| v.parse::<i64>().ok()) {
        now + Duration::seconds(s.clamp(60, 86400))
    } else if header(r, "x-ratelimit-remaining") == Some("0") {
        header(r, "x-ratelimit-reset")
            .and_then(|v| v.parse().ok())
            .and_then(|s| DateTime::from_timestamp(s, 0))
            .unwrap_or(now + Duration::hours(1))
            .clamp(now + Duration::minutes(1), now + Duration::hours(24))
    } else if status == 429 {
        now + Duration::hours(1)
    } else {
        return None;
    };
    Some(until)
}

async fn get(
    st: &AppState,
    token: Option<&str>,
    path: &str,
    etag: Option<&str>,
) -> Result<reqwest::Response, Failure> {
    let api = st.cfg.integrations.github_api.trim_end_matches('/');
    let mut req = st
        .http
        .get(format!("{api}{path}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(e) = etag {
        req = req.header("If-None-Match", e);
    }
    let r = req.send().await.map_err(|e| {
        let cause = anyhow::Error::from(e.without_url());
        Failure::Unreachable(format!("GitHub injoignable : {cause:#}"))
    })?;
    let now = Utc::now();
    if let Some(until) = limited(&r, now) {
        let hint = if token.is_none() {
            " Un jeton relève la limite."
        } else {
            ""
        };
        return Err(Failure::Pause(
            until,
            format!(
                "limite de demandes atteinte, reprise le {}.{hint}",
                at(until)
            ),
        ));
    }
    match r.status().as_u16() {
        401 => Err(Failure::Pause(
            now + Duration::hours(EVERY_HOURS),
            "jeton refusé par GitHub : enregistrez-en un autre".into(),
        )),
        s if s >= 500 => Err(Failure::Unreachable(format!(
            "GitHub en panne (réponse {s})"
        ))),
        _ => Ok(r),
    }
}

/// Dernière version publiée. `None` : rien de nouveau depuis `etag`.
async fn latest(
    st: &AppState,
    token: Option<&str>,
    repo: &str,
    prereleases: bool,
    etag: Option<&str>,
) -> Result<Option<(Release, Option<String>)>, Failure> {
    let base = format!("/repos/{repo}");
    let path = if prereleases {
        format!("{base}/releases?per_page=20")
    } else {
        format!("{base}/releases/latest")
    };
    let r = get(st, token, &path, etag).await?;
    let status = r.status().as_u16();
    let none = || Failure::Project("aucune version publiée sur GitHub".into());
    match status {
        200 => {}
        304 => return Ok(None),
        404 => {
            // Même réponse pour un projet sans version et un projet inconnu.
            return Err(match get(st, token, &base, None).await?.status().as_u16() {
                200 => none(),
                _ => Failure::Project("projet introuvable, ou privé".into()),
            });
        }
        s => return Err(Failure::Project(format!("refusé par GitHub (réponse {s})"))),
    }
    let etag = header(&r, "etag").map(String::from);
    let unreadable = |_| Failure::Unreachable("réponse de GitHub illisible".into());
    let release = if prereleases {
        // Triées par date : une correction d'une ancienne branche peut arriver en tête.
        let list: Vec<Release> = r.json().await.map_err(unreadable)?;
        let list: Vec<Release> = list.into_iter().filter(|r| !r.draft).collect();
        let num = |r: &Release| numbers(tag_version(repo, &r.tag_name));
        let mut best: Option<Release> = None;
        for r in list {
            let better = match &best {
                None => true,
                Some(b) => match (num(&r), num(b)) {
                    (Some(x), Some(y)) => compare(&x, &y) == Some(Ordering::Greater),
                    (Some(_), None) => true,
                    _ => false,
                },
            };
            if better {
                best = Some(r);
            }
        }
        best.ok_or_else(none)?
    } else {
        r.json().await.map_err(unreadable)?
    };
    Ok(Some((release, etag)))
}

fn token(st: &AppState, sealed: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(s) = sealed else { return Ok(None) };
    Ok(Some(String::from_utf8(st.vault.open(s, SECRET)?)?))
}

/// Page d'une version, jamais ailleurs que sur GitHub.
fn page(repo: &str, url: String) -> String {
    Some(url)
        .filter(|u| u.starts_with("https://github.com/"))
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases"))
}

async fn pause(st: &AppState, until: DateTime<Utc>, e: &str) -> sqlx::Result<()> {
    record(st, KIND, Err(e)).await?;
    sqlx::query("UPDATE integrations SET retry_after = ? WHERE kind = ?")
        .bind(db::fmt(until))
        .bind(KIND)
        .execute(&st.db)
        .await?;
    Ok(())
}

/// Dernière version d'Homeostat publiée, pour le dire à côté du logo.
async fn check_own(
    st: &AppState,
    token: Option<&str>,
    force: bool,
) -> anyhow::Result<Option<String>> {
    let (etag, next): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT etag, next_check FROM homeostat_release")
            .fetch_one(&st.db)
            .await?;
    let now = Utc::now();
    if !force && next.as_deref().and_then(db::parse) > Some(now) {
        return Ok(None);
    }
    let jitter = rand::thread_rng().gen_range(0..120);
    let day = db::fmt(now + Duration::hours(EVERY_HOURS) + Duration::minutes(jitter));
    match latest(st, token, OWN_REPO, false, etag.as_deref()).await {
        Ok(found) => {
            if let Some((r, etag)) = found {
                sqlx::query(
                    "UPDATE homeostat_release SET tag = ?, url = ?, published_at = ?, etag = ?",
                )
                .bind(r.tag_name.chars().take(200).collect::<String>())
                .bind(page(OWN_REPO, r.html_url))
                .bind(r.published_at)
                .bind(etag)
                .execute(&st.db)
                .await?;
            }
            sqlx::query(
                "UPDATE homeostat_release SET checked_at = ?, next_check = ?, error = NULL",
            )
            .bind(db::fmt(now))
            .bind(day)
            .execute(&st.db)
            .await?;
            record(st, KIND, Ok(())).await?;
            Ok(None)
        }
        Err(Failure::Project(e)) => {
            sqlx::query("UPDATE homeostat_release SET error = ?, next_check = ?, etag = NULL")
                .bind(e)
                .bind(day)
                .execute(&st.db)
                .await?;
            record(st, KIND, Ok(())).await?;
            Ok(None)
        }
        Err(Failure::Pause(until, e)) => {
            pause(st, until, &e).await?;
            Ok(Some(e))
        }
        Err(Failure::Unreachable(e)) => {
            record(st, KIND, Err(&e)).await?;
            sqlx::query("UPDATE homeostat_release SET next_check = ?")
                .bind(db::fmt(now + Duration::minutes(60 + jitter / 4)))
                .execute(&st.db)
                .await?;
            Ok(Some(e))
        }
    }
}

/// Version de ce serveur, et ce qu'on sait de la dernière publiée. `state` : `current`,
/// `behind`, `off` (intégration désactivée), `denied` (dépôt inaccessible) ou `unknown`.
pub async fn own_release(st: &AppState) -> sqlx::Result<Value> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let (tag, url, checked, error): Row =
        sqlx::query_as("SELECT tag, url, checked_at, error FROM homeostat_release")
            .fetch_one(&st.db)
            .await?;
    let latest = tag.as_deref().map(|t| tag_version(OWN_REPO, t));
    let behind = latest
        .and_then(numbers)
        .zip(numbers(OWN_VERSION))
        .and_then(|(l, v)| compare(&l, &v))
        .map(|o| o.is_gt());
    let fresh =
        checked.as_deref().and_then(db::parse) > Some(Utc::now() - Duration::days(OWN_STALE_DAYS));
    let state = if !load(st, KIND).await?.enabled {
        "off"
    } else if behind == Some(true) {
        "behind"
    } else if error.is_some() {
        "denied"
    } else if behind == Some(false) && fresh {
        "current"
    } else {
        "unknown"
    };
    let known = state == "behind" || state == "current";
    Ok(json!({
        "version": OWN_VERSION, "state": state, "checked_at": checked,
        "latest": latest.filter(|_| known), "url": url.filter(|_| known),
    }))
}

/// Interroge GitHub pour un projet. `Err` : inutile de continuer avec les suivants.
async fn check(
    st: &AppState,
    token: Option<&str>,
    p: &Project,
) -> anyhow::Result<Result<(), String>> {
    let now = Utc::now();
    let jitter = rand::thread_rng().gen_range(0..120);
    let next = db::fmt(now + Duration::hours(EVERY_HOURS) + Duration::minutes(jitter));
    let found = latest(st, token, &p.repo, p.prereleases, p.etag.as_deref()).await;
    let failure = match found {
        Ok(found) => {
            if let Some((r, etag)) = found {
                let url = page(&p.repo, r.html_url);
                sqlx::query("UPDATE github_projects SET tag = ?, url = ?, published_at = ?, etag = ? WHERE id = ?")
                    .bind(r.tag_name.chars().take(200).collect::<String>())
                    .bind(url)
                    .bind(r.published_at)
                    .bind(etag)
                    .bind(p.id)
                    .execute(&st.db)
                    .await?;
            }
            sqlx::query("UPDATE github_projects SET checked_at = ?, next_check = ?, error = NULL WHERE id = ?")
                .bind(db::now())
                .bind(next)
                .bind(p.id)
                .execute(&st.db)
                .await?;
            record(st, KIND, Ok(())).await?;
            announce(st, p.id).await?;
            return Ok(Ok(()));
        }
        Err(f) => f,
    };
    match failure {
        Failure::Project(e) => {
            sqlx::query(
                "UPDATE github_projects SET error = ?, checked_at = ?, next_check = ?, etag = NULL WHERE id = ?",
            )
            .bind(e)
                .bind(db::now())
            .bind(next)
            .bind(p.id)
            .execute(&st.db)
            .await?;
            // GitHub a répondu : l'intégration elle-même fonctionne.
            record(st, KIND, Ok(())).await?;
            Ok(Ok(()))
        }
        Failure::Pause(until, e) => {
            pause(st, until, &e).await?;
            Ok(Err(e))
        }
        Failure::Unreachable(e) => {
            record(st, KIND, Err(&e)).await?;
            let later = db::fmt(now + Duration::minutes(60 + jitter / 4));
            sqlx::query("UPDATE github_projects SET next_check = ? WHERE next_check IS NULL OR next_check < ?")
                .bind(&later)
                .bind(&later)
                .execute(&st.db)
                .await?;
            Ok(Err(e))
        }
    }
}

/// Prévient les contacts, une seule fois par version.
async fn announce(st: &AppState, id: i64) -> sqlx::Result<()> {
    let Some(p) = project(st, id).await? else {
        return Ok(());
    };
    if p.tag.is_none() || p.hidden() || p.tag == p.notified {
        return Ok(());
    }
    let behind: Vec<Installed> = installed(st, &p, &all_hosts(st).await?)
        .await?
        .into_iter()
        .filter(|i| i.behind == Some(true))
        .collect();
    if behind.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE github_projects SET notified = tag WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    let mut by_version: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for i in &behind {
        let hosts = by_version.entry(&i.version).or_default();
        if !hosts.contains(&i.host.as_str()) {
            hosts.push(&i.host);
        }
    }
    let text = by_version
        .iter()
        .map(|(v, h)| format!("{v} sur {}", h.join(", ")))
        .collect::<Vec<_>>()
        .join(" ; ");
    notify::release(
        st,
        p.name(),
        p.version(),
        &format!("Pas encore proposée par le dépôt. Installée : {text}."),
        p.url.as_deref().unwrap_or_default(),
    );
    Ok(())
}

/// Vérifie les projets dus, ou `all` / un seul à la demande. Renvoie l'erreur qui a tout arrêté.
async fn round(st: &AppState, which: Which) -> anyhow::Result<Option<String>> {
    let _one = st.github_lock.lock().await;
    let s = load(st, KIND).await?;
    if !s.enabled {
        return Ok(None);
    }
    // Jamais avant l'heure donnée par GitHub, même à la demande.
    if s.retry_after.as_deref().and_then(db::parse) > Some(Utc::now()) {
        return Ok(s.last_error);
    }
    let token = token(st, s.secret.as_deref())?;
    let ids: Vec<i64> = match &which {
        Which::Due => {
            sqlx::query_scalar(
                "SELECT id FROM github_projects WHERE next_check IS NULL OR next_check <= ? ORDER BY next_check",
            )
            .bind(db::now())
            .fetch_all(&st.db)
            .await?
        }
        Which::One(id) => vec![*id],
        Which::All => projects(st).await?.into_iter().map(|p| p.id).collect(),
    };
    for id in ids {
        // Relu à chaque tour : il a pu être modifié ou retiré entre-temps.
        let Some(p) = project(st, id).await? else {
            continue;
        };
        if let Err(e) = check(st, token.as_deref(), &p).await? {
            return Ok(Some(e));
        }
    }
    match which {
        Which::One(_) => Ok(None),
        _ => check_own(st, token.as_deref(), matches!(which, Which::All)).await,
    }
}

enum Which {
    Due,
    One(i64),
    All,
}

/// Tâche à part : GitHub lent ou muet ne retarde pas les patchs.
pub fn spawn(st: Shared) {
    let server = st.clone();
    server.spawn(async move {
        loop {
            if let Err(e) = round(&st, Which::Due).await {
                tracing::error!("intégration GitHub : {e:#}");
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {}
                _ = st.github_wake.notified() => {}
            }
        }
    });
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

/// Projets proposés : paquets hors dépôts de la distribution dont la page est sur GitHub.
async fn suggestions(st: &AppState, followed: &[Project]) -> sqlx::Result<Vec<Value>> {
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT name, homepage, origin, COUNT(DISTINCT host_id) FROM packages
         WHERE homepage IS NOT NULL AND origin IS NOT NULL GROUP BY name, homepage, origin ORDER BY name",
    )
    .fetch_all(&st.db)
    .await?;
    let mut found: BTreeMap<String, (Vec<String>, String, i64)> = BTreeMap::new();
    for (name, homepage, origin, hosts) in rows {
        let distro = ["debian", "proxmox", "ubuntu", "raspberry pi", "raspbian"];
        let o = origin.to_ascii_lowercase();
        let Some(repo) = parse_repo(&homepage) else {
            continue;
        };
        if distro.iter().any(|d| o.starts_with(d))
            || followed.iter().any(|p| p.repo.eq_ignore_ascii_case(&repo))
        {
            continue;
        }
        let e = found.entry(repo).or_insert((vec![], origin, 0));
        if !e.0.contains(&name) {
            e.0.push(name);
        }
        e.2 = e.2.max(hosts);
    }
    Ok(found
        .into_iter()
        .map(|(repo, (packages, origin, hosts))| {
            json!({"repo": repo, "packages": packages, "origin": origin, "hosts": hosts})
        })
        .collect())
}

pub async fn describe(st: &AppState, admin: bool) -> ApiResult<Value> {
    let s = load(st, KIND).await?;
    let mut v = serde_json::to_value(&s).unwrap_or_default();
    v["has_token"] = json!(s.secret.is_some());
    v["homeostat"] = own_release(st).await?;
    if !admin {
        return Ok(v);
    }
    let hosts = all_hosts(st).await?;
    let followed = projects(st).await?;
    let mut list = vec![];
    for p in &followed {
        let found = installed(st, p, &hosts).await?;
        let state = if p.tag.is_none() {
            "waiting"
        } else if found.is_empty() {
            "absent"
        } else if found.iter().any(|i| i.behind == Some(true)) {
            "behind"
        } else if found.iter().any(|i| i.behind.is_none()) {
            "unclear"
        } else {
            "current"
        };
        list.push(json!({
            "id": p.id, "repo": p.repo, "name": p.name(), "packages": p.packages(),
            "prereleases": p.prereleases, "tag": p.tag, "version": p.version(), "url": p.url,
            "published_at": p.published_at, "checked_at": p.checked_at, "error": p.error,
            "ignored": p.hidden(), "state": state, "installed": found,
        }));
    }
    v["projects"] = json!(list);
    v["suggestions"] = json!(suggestions(st, &followed).await?);
    Ok(v)
}

#[derive(Deserialize)]
pub struct ConfigInput {
    enabled: Option<bool>,
    /// Absent : inchangé. Vide : retiré.
    token: Option<String>,
}

fn clean_token(t: &str) -> ApiResult<&str> {
    let t = t.trim();
    if t.len() > 500 || !t.chars().all(|c| c.is_ascii_graphic()) {
        return Err(ApiError::bad("jeton invalide"));
    }
    Ok(t)
}

pub async fn configure(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<ConfigInput>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let old = load(&st, KIND).await?;
    let enabled = c.enabled.unwrap_or(old.enabled);
    let (secret, what) = match c.token.as_deref().map(clean_token).transpose()? {
        None => (old.secret, "jeton inchangé"),
        Some("") => (None, "sans jeton"),
        Some(t) => (
            Some(st.vault.seal(t.as_bytes(), SECRET)?),
            "nouveau jeton enregistré",
        ),
    };
    // Un nouveau jeton lève l'attente due à l'ancien.
    let fresh = c.token.is_some();
    sqlx::query(
        "INSERT INTO integrations (kind, enabled, secret) VALUES (?1, ?2, ?3)
         ON CONFLICT(kind) DO UPDATE SET enabled = ?2, secret = ?3,
           retry_after = CASE WHEN ?4 THEN NULL ELSE retry_after END,
           last_error = CASE WHEN ?4 THEN NULL ELSE last_error END,
           error_at = CASE WHEN ?4 THEN NULL ELSE error_at END",
    )
    .bind(KIND)
    .bind(enabled)
    .bind(secret)
    .bind(fresh)
    .execute(&st.db)
    .await?;
    if fresh {
        sqlx::query("UPDATE github_projects SET next_check = NULL, etag = NULL")
            .execute(&st.db)
            .await?;
        sqlx::query("UPDATE homeostat_release SET next_check = NULL, etag = NULL")
            .execute(&st.db)
            .await?;
    }
    db::audit(
        &st.db,
        &u.username,
        "integration.saved",
        "GitHub",
        format!("{}, {what}", if enabled { "activée" } else { "désactivée" }),
    )
    .await;
    st.github_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

/// Vérifie l'accès, et le jeton s'il y en a un. Cette demande n'est pas décomptée par GitHub.
pub async fn test(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<ConfigInput>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let token = match c.token.as_deref().map(clean_token).transpose()? {
        Some("") => None,
        Some(t) => Some(t.to_string()),
        None => token(&st, load(&st, KIND).await?.secret.as_deref())?,
    };
    let bad = |e: String| ApiError(StatusCode::BAD_GATEWAY, e);
    let r = get(&st, token.as_deref(), "/rate_limit", None)
        .await
        .map_err(|f| match f {
            Failure::Project(e) | Failure::Pause(_, e) | Failure::Unreachable(e) => bad(e),
        })?;
    if !r.status().is_success() {
        return Err(bad(format!("réponse {} de GitHub", r.status().as_u16())));
    }
    let v: Value = r
        .json()
        .await
        .map_err(|_| bad("réponse de GitHub illisible".into()))?;
    let core = &v["resources"]["core"];
    Ok(Json(
        json!({ "limit": core["limit"], "remaining": core["remaining"], "token": token.is_some() }),
    ))
}

#[derive(Deserialize)]
pub struct ProjectInput {
    repo: String,
    packages: Vec<String>,
    #[serde(default)]
    prereleases: bool,
}

impl ProjectInput {
    fn clean(&self) -> ApiResult<(String, String)> {
        let repo = parse_repo(&self.repo)
            .ok_or_else(|| ApiError::bad("projet invalide (propriétaire/projet)"))?;
        let mut names: Vec<&str> = self
            .packages
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        names.sort_unstable();
        names.dedup();
        if names.is_empty() || names.len() > 50 || names.iter().any(|n| n.len() > 200) {
            return Err(ApiError::bad(
                "indiquez au moins un paquet installé (50 au plus)",
            ));
        }
        Ok((repo, json!(names).to_string()))
    }
}

pub async fn create_project(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(p): Json<ProjectInput>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let (repo, packages) = p.clean()?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO github_projects (repo, packages, prereleases, created_at) VALUES (?,?,?,?) RETURNING id",
    )
    .bind(&repo)
    .bind(&packages)
    .bind(p.prereleases)
    .bind(db::now())
    .fetch_one(&st.db)
    .await?;
    db::audit(&st.db, &u.username, "github.followed", &repo, &packages).await;
    let error = round(&st, Which::One(id)).await?;
    Ok(Json(json!({ "id": id, "error": error })))
}

pub async fn update_project(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(p): Json<ProjectInput>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let old = project(&st, id).await?.ok_or_else(ApiError::not_found)?;
    let (repo, packages) = p.clean()?;
    sqlx::query("UPDATE github_projects SET repo = ?, packages = ?, prereleases = ? WHERE id = ?")
        .bind(&repo)
        .bind(&packages)
        .bind(p.prereleases)
        .bind(id)
        .execute(&st.db)
        .await?;
    if repo != old.repo || p.prereleases != old.prereleases {
        // Ce qui était connu ne vaut plus.
        sqlx::query(
            "UPDATE github_projects SET tag = NULL, url = NULL, published_at = NULL, etag = NULL,
               checked_at = NULL, error = NULL, ignored = NULL, notified = NULL WHERE id = ?",
        )
        .bind(id)
        .execute(&st.db)
        .await?;
    }
    db::audit(&st.db, &u.username, "github.followed", &repo, &packages).await;
    let error = round(&st, Which::One(id)).await?;
    Ok(Json(json!({ "id": id, "error": error })))
}

pub async fn delete_project(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let repo: Option<String> =
        sqlx::query_scalar("DELETE FROM github_projects WHERE id = ? RETURNING repo")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let repo = repo.ok_or_else(ApiError::not_found)?;
    db::audit(&st.db, &u.username, "github.unfollowed", &repo, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// « Vérifier maintenant », pour tous les projets.
pub async fn check_now(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    if !load(&st, KIND).await?.enabled {
        return Err(ApiError::bad("intégration GitHub désactivée"));
    }
    Ok(Json(json!({ "error": round(&st, Which::All).await? })))
}

#[derive(Deserialize)]
pub struct IgnoreInput {
    /// Étiquette à masquer ; absente : ne plus rien masquer.
    tag: Option<String>,
}

pub async fn ignore(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(i): Json<IgnoreInput>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let p = project(&st, id).await?.ok_or_else(ApiError::not_found)?;
    if i.tag.is_some() && i.tag != p.tag {
        return Err(ApiError::conflict(
            "une autre version est sortie entre-temps : rechargez la page",
        ));
    }
    sqlx::query("UPDATE github_projects SET ignored = ? WHERE id = ?")
        .bind(&i.tag)
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(
        &st.db,
        &u.username,
        if i.tag.is_some() {
            "github.ignored"
        } else {
            "github.unignored"
        },
        &p.repo,
        i.tag.or(p.tag).unwrap_or_default(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ReleasesQ {
    host: Option<String>,
}

/// Versions publiées et pas encore proposées par le dépôt, sur les hosts visibles.
pub async fn releases(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(q): Query<ReleasesQ>,
) -> ApiResult<Json<Vec<Value>>> {
    let readable = u.readable(&st.db, Area::Hosts).await?;
    if !load(&st, KIND).await?.enabled {
        return Ok(Json(vec![]));
    }
    let mut out = vec![];
    for p in projects(&st).await? {
        if p.tag.is_none() || p.hidden() {
            continue;
        }
        let behind: Vec<Installed> = installed(&st, &p, &readable)
            .await?
            .into_iter()
            .filter(|i| i.behind == Some(true) && q.host.as_ref().is_none_or(|h| *h == i.host_id))
            .collect();
        if !behind.is_empty() {
            out.push(json!({
                "id": p.id, "name": p.name(), "repo": p.repo, "tag": p.tag, "version": p.version(),
                "url": p.url, "published_at": p.published_at, "checked_at": p.checked_at, "installed": behind,
            }));
        }
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repositories() {
        let r = |s| parse_repo(s);
        assert_eq!(r("gnmyt/Nexterm").as_deref(), Some("gnmyt/Nexterm"));
        assert_eq!(
            r(" https://github.com/docker/buildx.git ").as_deref(),
            Some("docker/buildx")
        );
        assert_eq!(
            r("https://www.github.com/a/b/tree/main?x#y").as_deref(),
            Some("a/b")
        );
        for bad in [
            "",
            "nexterm",
            "https://gitlab.com/a/b",
            "a/..",
            "a/b c",
            "../x",
            "https://github.com/a",
            "https://github.com.evil.fr/a/b",
            "a@x/b",
        ] {
            assert_eq!(r(bad), None, "{bad}");
        }
    }

    #[test]
    fn versions_are_compared_by_numbers_only() {
        let cmp =
            |repo, tag, pkg| compare(&numbers(tag_version(repo, tag))?, &package_numbers(pkg)?);
        use Ordering::*;
        // Le cas réel : l'étiquette porte « BETA », pas le paquet.
        assert_eq!(cmp("gnmyt/Nexterm", "v1.2.3-BETA", "1.2.2"), Some(Greater));
        assert_eq!(cmp("gnmyt/Nexterm", "v1.2.3-BETA", "1.2.3"), Some(Equal));
        assert_eq!(
            cmp("a/Nexterm", "nexterm-v1.10.0", "1.9.9-2"),
            Some(Greater)
        );
        assert_eq!(
            cmp("docker/buildx", "v0.30.1", "0.30.1-1~debian.13~trixie"),
            Some(Equal)
        );
        assert_eq!(
            cmp("moby/moby", "docker-v29.1.0", "5:29.1.3-1~debian"),
            Some(Less)
        );
        assert_eq!(cmp("a/b", "release-2.0", "2.0.0+dfsg-1"), Some(Equal));
        assert_eq!(cmp("a/b", "2024.10.1", "2024.9.30"), Some(Greater));
        // Rien à conclure.
        for tag in [
            "nightly",
            "2024-10-05",
            "20241005",
            "1a2b3c4",
            "latest",
            "",
            "v",
            "version",
        ] {
            assert_eq!(cmp("a/b", tag, "1.2.3"), None, "{tag}");
        }
        assert_eq!(cmp("a/b", "2024.10.1", "1.2.3"), None);
    }
}
