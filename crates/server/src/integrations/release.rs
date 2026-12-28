//! Version d'Homeostat publiée, pour la dire à côté du logo. Indépendante de l'intégration
//! GitHub, dont elle emprunte seulement le jeton : vérifiée à chaque connexion et chaque jour,
//! sauf si un administrateur l'arrête.

use super::github::{self, Failure};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};

/// Dépôt privé : GitHub ne répond qu'avec un jeton qui y a accès.
const REPO: &str = "Dii4s/Homeostat";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Sans réponse de GitHub depuis ce délai, « à jour » ne se dit plus.
const STALE_DAYS: i64 = 3;
/// À la connexion, un essai plus récent est réutilisé.
const REUSE_MINUTES: i64 = 5;
/// Présent et « off » : aucune vérification automatique.
const AUTO: &str = "release_check";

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
    /// `private`, `token`, `limit`, `unreachable` ou `other`.
    reason: Option<String>,
}

async fn row(st: &AppState) -> sqlx::Result<Row> {
    sqlx::query_as(
        "SELECT tag, url, etag, checked_at, next_check, error, tried_at, reason FROM homeostat_release",
    )
    .fetch_one(&st.db)
    .await
}

fn after(at: Option<&str>, t: DateTime<Utc>) -> bool {
    at.and_then(db::parse) > Some(t)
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
    let github = super::load(st, github::KIND).await?;
    // Jamais avant l'heure donnée par GitHub, même à la demande.
    let paused =
        matches!(old.reason.as_deref(), Some("limit")) && after(old.next_check.as_deref(), now);
    if paused {
        return Ok(());
    }
    if after(github.retry_after.as_deref(), now) {
        sqlx::query("UPDATE homeostat_release SET tried_at = ?, next_check = ?, reason = 'other', error = ?")
            .bind(db::fmt(now))
            .bind(github.retry_after)
            .bind(github.last_error)
            .execute(&st.db)
            .await?;
        return Ok(());
    }
    let token = github::token(st, github.secret.as_deref())?;
    let jitter = rand::thread_rng().gen_range(0..120);
    let day = now + Duration::hours(24) + Duration::minutes(jitter);
    let found = github::latest(st, token.as_deref(), REPO, false, old.etag.as_deref()).await;
    let (reason, error, next) = match found {
        Ok(found) => {
            if let Some((r, etag)) = found {
                sqlx::query(
                    "UPDATE homeostat_release SET tag = ?, url = ?, published_at = ?, etag = ?",
                )
                .bind(r.tag_name.chars().take(200).collect::<String>())
                .bind(github::page(REPO, r.html_url))
                .bind(r.published_at)
                .bind(etag)
                .execute(&st.db)
                .await?;
            }
            sqlx::query("UPDATE homeostat_release SET checked_at = ?")
                .bind(db::fmt(now))
                .execute(&st.db)
                .await?;
            (None, None, day)
        }
        Err(Failure::Hidden) => (Some("private"), None, day),
        Err(Failure::Token(_, e)) => (Some("token"), Some(e), day),
        Err(Failure::Pause(until, e)) => (Some("limit"), Some(e), until),
        Err(Failure::Project(e)) => (Some("other"), Some(e), day),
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
    let behind = latest
        .and_then(github::numbers)
        .zip(github::numbers(VERSION))
        .and_then(|(l, v)| github::compare(&l, &v))
        .map(|o| o.is_gt());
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

async fn details(st: &AppState) -> ApiResult<Value> {
    let mut v = describe(st).await?;
    v["automatic"] = json!(automatic(st).await?);
    v["has_token"] = json!(super::load(st, github::KIND).await?.secret.is_some());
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
