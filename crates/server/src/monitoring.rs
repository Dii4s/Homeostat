//! Supervision : `GET /api/monitoring` (JSON) lu par Zabbix ou un autre outil, avec un
//! jeton dédié en lecture seule, et modèles Zabbix à télécharger.

use crate::access::{Area, Right};
use crate::agent_api::hash_token;
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::api::load_hosts;
use crate::web::auth::{random_token, CurrentUser};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{Duration, Utc};
use serde_json::{json, Value};

const TOKEN_KEY: &str = "monitoring_token";

macro_rules! template {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("../../../packaging/zabbix/homeostat-", $name)),
        )
    };
}
/// Un fichier par version de Zabbix, dont le format d'export est propre, et par langue.
const TEMPLATES: [(&str, &str); 6] = [
    template!("zabbix-7.0.yaml"),
    template!("zabbix-7.0-en.yaml"),
    template!("zabbix-7.0-es.yaml"),
    template!("zabbix-8.0.yaml"),
    template!("zabbix-8.0-en.yaml"),
    template!("zabbix-8.0-es.yaml"),
];

pub async fn enabled(st: &AppState) -> sqlx::Result<bool> {
    Ok(db::setting(&st.db, TOKEN_KEY).await?.is_some())
}

/// Crée ou remplace le jeton : affiché une seule fois, gardé haché.
pub async fn create_token(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    // Le jeton montre tout le parc.
    u.need_admin()?;
    let token = random_token(32);
    db::set_setting(&st.db, TOKEN_KEY, &hash_token(&token)).await?;
    db::audit(
        &st.db,
        &u.username,
        "monitoring.token",
        "",
        "nouveau jeton de supervision",
    )
    .await;
    Ok(Json(
        json!({ "token": token, "url": format!("{}/api/monitoring", st.cfg.web_url()) }),
    ))
}

pub async fn delete_token(State(st): State<Shared>, u: CurrentUser) -> ApiResult<StatusCode> {
    u.need_admin()?;
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(TOKEN_KEY)
        .execute(&st.db)
        .await?;
    db::audit(
        &st.db,
        &u.username,
        "monitoring.token",
        "",
        "jeton de supervision révoqué",
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn template(u: CurrentUser, Path(file): Path<String>) -> ApiResult<impl IntoResponse> {
    u.need(Area::Settings, Right::Read)?;
    let (name, content) = TEMPLATES
        .into_iter()
        .find(|(n, _)| *n == file)
        .ok_or_else(ApiError::not_found)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/yaml; charset=utf-8".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"homeostat-{name}\""),
            ),
        ],
        content,
    ))
}

pub async fn status(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let sent = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Comparaison des empreintes : le temps de réponse n'apprend rien sur le jeton.
    if db::setting(&st.db, TOKEN_KEY).await?.as_deref() != Some(hash_token(sent).as_str()) {
        return Err(ApiError::unauthorized());
    }
    *st.monitoring_read.lock().unwrap() = Some(Utc::now());
    let hosts = load_hosts(&st).await?;
    let count =
        |f: &dyn Fn(&crate::web::api::HostRow) -> bool| hosts.iter().filter(|h| f(h)).count();
    let day = db::fmt(Utc::now() - Duration::hours(24));
    let (running, queued, ok, failed): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(status = 'running'), 0), COALESCE(SUM(status IN ('queued','sent')), 0),
                COALESCE(SUM(status = 'success' AND finished_at > ?1), 0), COALESCE(SUM(status = 'failed' AND finished_at > ?1), 0)
         FROM jobs WHERE kind <> 'scan'",
    )
    .bind(&day)
    .fetch_one(&st.db)
    .await?;
    let alerts: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT host_id, COALESCE(SUM(severity = 'critical'), 0), COUNT(*) FROM alerts WHERE resolved_at IS NULL GROUP BY host_id",
    )
    .fetch_all(&st.db)
    .await?;
    let fleet: Vec<Value> = hosts
        .iter()
        .filter(|h| h.status == "active")
        .map(|h| {
            let (critical, open) = alerts
                .iter()
                .find(|a| a.0 == h.id)
                .map_or((0, 0), |a| (a.1, a.2));
            json!({
                "id": h.id,
                "name": h.name,
                "os": h.os,
                "group": h.group_name.as_deref().unwrap_or(""),
                "online": (h.state != "offline") as i64,
                "updates": h.pending_updates,
                "security_updates": h.security_updates,
                "containers": h.pending_containers,
                "reboot_required": h.reboot_required,
                "disk_low": !h.disk_alerts.is_empty() as i64,
                "docker_problem": h.docker_issue.is_some() as i64,
                "last_patch_failed": (h.last_patch_status.as_deref() == Some("failed")) as i64,
                "alerts": open,
                "critical_alerts": critical,
            })
        })
        .collect();
    let backup = crate::backup::settings(&st.db).await?;
    let backup_state = crate::backup::state(&st.db).await?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "backup": {
            "enabled": backup.enabled as i64,
            "failed": backup_state.last_error.is_some() as i64,
            "last_ok": backup_state.last_ok,
        },
        "uptime": (Utc::now() - st.started_at).num_seconds(),
        "hosts": {
            "total": hosts.len(),
            "online": count(&|h| h.state == "online" || h.state == "error"),
            "offline": count(&|h| h.state == "offline"),
            "pending": count(&|h| h.state == "pending"),
            "reboot_required": count(&|h| h.reboot_required != 0),
            "disk_low": count(&|h| !h.disk_alerts.is_empty()),
        },
        "updates": {
            "total": hosts.iter().map(|h| h.pending_updates).sum::<i64>(),
            "security": hosts.iter().map(|h| h.security_updates).sum::<i64>(),
            "containers": hosts.iter().map(|h| h.pending_containers).sum::<i64>(),
        },
        "jobs": { "running": running, "queued": queued, "success_24h": ok, "failed_24h": failed },
        "alerts": {
            "total": alerts.iter().map(|a| a.2).sum::<i64>(),
            "critical": alerts.iter().map(|a| a.1).sum::<i64>(),
        },
        "fleet": fleet,
    })))
}
