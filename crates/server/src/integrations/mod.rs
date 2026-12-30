//! Intégrations : services extérieurs que le serveur interroge (jamais les agents). Tout est
//! désactivé par défaut, réservé aux administrateurs, et une panne n'arrête rien d'autre.

pub mod github;
pub mod portainer;
pub mod release;

use crate::access::{Area, Right};
use crate::db;
use crate::state::{ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::State;
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Default, Serialize, sqlx::FromRow)]
pub struct Status {
    pub enabled: bool,
    #[serde(skip)]
    pub secret: Option<String>,
    pub last_ok: Option<String>,
    pub last_error: Option<String>,
    pub error_at: Option<String>,
    pub retry_after: Option<String>,
}

pub async fn load(st: &AppState, kind: &str) -> sqlx::Result<Status> {
    Ok(sqlx::query_as(
        "SELECT enabled, secret, last_ok, last_error, error_at, retry_after FROM integrations WHERE kind = ?",
    )
    .bind(kind)
    .fetch_optional(&st.db)
    .await?
    .unwrap_or_default())
}

/// Résultat du dernier contact. Un succès efface l'erreur précédente.
pub async fn record(st: &AppState, kind: &str, r: Result<(), &str>) -> sqlx::Result<()> {
    match r {
        Ok(()) => sqlx::query(
            "UPDATE integrations SET last_ok = ?, last_error = NULL, error_at = NULL, retry_after = NULL WHERE kind = ?",
        )
        .bind(db::now())
        .bind(kind),
        Err(e) => {
            tracing::warn!(integration = kind, "{e}");
            sqlx::query("UPDATE integrations SET last_error = ?, error_at = ? WHERE kind = ?")
                .bind(e.to_string())
                .bind(db::now())
                .bind(kind)
        }
    }
    .execute(&st.db)
    .await
    .map(|_| ())
}

pub async fn list(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Settings, Right::Read)?;
    let last_read = *st.monitoring_read.lock().unwrap();
    let homepage_read = *st.homepage_read.lock().unwrap();
    Ok(Json(json!({
        "github": github::describe(&st, u.access.admin).await?,
        "portainer": if u.access.admin { portainer::describe(&st).await? } else { vec![] },
        "cve": crate::cve::describe(&st).await?,
        "zabbix": {
            "enabled": crate::monitoring::enabled(&st).await?,
            "url": format!("{}/api/monitoring", st.cfg.web_url()),
            "last_read": last_read.map(db::fmt),
        },
        "homepage": {
            "enabled": crate::monitoring::homepage_enabled(&st).await?,
            "url": st.cfg.web_url(),
            "last_read": homepage_read.map(db::fmt),
        },
    })))
}
