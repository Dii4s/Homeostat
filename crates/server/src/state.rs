use crate::config::Config;
use crate::db::Db;
use crate::pki::Pki;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

pub type Shared = Arc<AppState>;

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub pki: Pki,
    pub wakeups: Wakeups,
    pub http: reqwest::Client,
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Anti-bruteforce (connexion, enrôlement).
    pub guards: crate::security::Guards,
    /// Reverse proxies autorisés à fournir X-Forwarded-*.
    pub proxies: crate::security::TrustedProxies,
}

/// Réveil des long-polls agents quand un job est créé.
#[derive(Default)]
pub struct Wakeups(Mutex<HashMap<String, Arc<Notify>>>);

impl Wakeups {
    pub fn get(&self, host_id: &str) -> Arc<Notify> {
        self.0.lock().unwrap().entry(host_id.to_string()).or_default().clone()
    }
    pub fn wake(&self, host_id: &str) {
        self.get(host_id).notify_one();
    }
}

/// Erreur API rendue en JSON `{ "error": "..." }`.
#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
    pub fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "introuvable".into())
    }
    pub fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "authentification requise".into())
    }
    pub fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "droits insuffisants".into())
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, msg.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(d) = &e {
            if d.is_unique_violation() {
                return ApiError::conflict("cet élément existe déjà");
            }
        }
        tracing::error!("base de données: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "erreur interne (base de données)".into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("erreur interne: {e:#}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("erreur interne: {e}"))
    }
}
