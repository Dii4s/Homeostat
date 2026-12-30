//! Supervision : `GET /api/monitoring` (JSON) lu par Zabbix ou un autre outil, avec un
//! jeton dédié en lecture seule, et modèles Zabbix à télécharger.

use crate::access::{Area, Right};
use crate::agent_api::hash_token;
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::api::{load_hosts, HostRow};
use crate::web::auth::{random_token, CurrentUser};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{Duration, Utc};
use serde_json::{json, Value};

const TOKEN_KEY: &str = "monitoring_token";
const HOMEPAGE_KEY: &str = "homepage_token";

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
pub async fn homepage_enabled(st: &AppState) -> sqlx::Result<bool> {
    Ok(db::setting(&st.db, HOMEPAGE_KEY).await?.is_some())
}

/// Un jeton par outil : en remplacer un ne coupe pas l'autre.
struct Tool {
    key: &'static str,
    path: &'static str,
    name: &'static str,
}
const ZABBIX: Tool = Tool {
    key: TOKEN_KEY,
    path: "/api/monitoring",
    name: "Zabbix",
};
const HOMEPAGE: Tool = Tool {
    key: HOMEPAGE_KEY,
    path: "/api/homepage",
    name: "Homepage",
};

impl Tool {
    /// Crée ou remplace le jeton : affiché une seule fois, gardé haché.
    async fn create(&self, st: &AppState, u: &CurrentUser) -> ApiResult<Json<Value>> {
        // Le jeton montre tout le parc.
        u.need_admin()?;
        let token = random_token(32);
        db::set_setting(&st.db, self.key, &hash_token(&token)).await?;
        let details = "nouveau jeton de supervision";
        db::audit(&st.db, &u.username, "monitoring.token", self.name, details).await;
        Ok(Json(
            json!({ "token": token, "url": format!("{}{}", st.cfg.web_url(), self.path) }),
        ))
    }

    async fn delete(&self, st: &AppState, u: &CurrentUser) -> ApiResult<StatusCode> {
        u.need_admin()?;
        sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(self.key)
            .execute(&st.db)
            .await?;
        let details = "jeton de supervision révoqué";
        db::audit(&st.db, &u.username, "monitoring.token", self.name, details).await;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn check(&self, st: &AppState, headers: &HeaderMap) -> ApiResult<()> {
        let sent = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        // Comparaison des empreintes : le temps de réponse n'apprend rien sur le jeton.
        if db::setting(&st.db, self.key).await?.as_deref() != Some(hash_token(sent).as_str()) {
            return Err(ApiError::unauthorized());
        }
        Ok(())
    }
}

pub async fn create_token(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    ZABBIX.create(&st, &u).await
}
pub async fn delete_token(State(st): State<Shared>, u: CurrentUser) -> ApiResult<StatusCode> {
    ZABBIX.delete(&st, &u).await
}
pub async fn create_homepage_token(
    State(st): State<Shared>,
    u: CurrentUser,
) -> ApiResult<Json<Value>> {
    HOMEPAGE.create(&st, &u).await
}
pub async fn delete_homepage_token(
    State(st): State<Shared>,
    u: CurrentUser,
) -> ApiResult<StatusCode> {
    HOMEPAGE.delete(&st, &u).await
}

/// Hors ligne, dernier patch en échec ou disque presque plein ; pas pendant une maintenance.
fn trouble(h: &HostRow) -> Vec<String> {
    if h.maintenance_until.is_some() {
        return vec![];
    }
    let mut v = vec![];
    if h.state == "offline" {
        v.push("hors ligne".into());
    }
    if h.last_patch_status.as_deref() == Some("failed") {
        v.push("patch en échec".into());
    }
    if !h.disk_alerts.is_empty() {
        v.push("disque presque plein".into());
    }
    v
}

/// Ce que Homepage affiche : quatre compteurs de machines, et la liste de celles à traiter.
pub async fn homepage(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    HOMEPAGE.check(&st, &headers).await?;
    *st.homepage_read.lock().unwrap() = Some(Utc::now());
    let mut hosts = load_hosts(&st).await?;
    hosts.retain(|h| h.status == "active");
    Ok(Json(homepage_state(&hosts)))
}

fn homepage_state(hosts: &[HostRow]) -> Value {
    let updates = |h: &HostRow| h.pending_updates + h.pending_containers;
    let count = |f: &dyn Fn(&HostRow) -> bool| hosts.iter().filter(|h| f(h)).count();
    let mut todo: Vec<(&HostRow, Vec<String>, bool)> = hosts
        .iter()
        .filter_map(|h| {
            let mut v = trouble(h);
            let problem = !v.is_empty();
            let others = h.pending_updates - h.security_updates;
            // Le singulier est un texte à part : les traductions ne s'accordent pas seules.
            let mut add = |n: i64, one: &str, several: String| match n {
                ..=0 => {}
                1 => v.push(one.into()),
                _ => v.push(several),
            };
            let (n, c) = (h.security_updates, h.pending_containers);
            add(n, "1 MAJ de sécurité", format!("{n} MAJ de sécurité"));
            add(others, "1 autre MAJ", format!("{others} autres MAJ"));
            add(c, "1 conteneur", format!("{c} conteneurs"));
            if h.reboot_required != 0 {
                v.push("redémarrage".into());
            }
            (!v.is_empty()).then_some((h, v, problem))
        })
        .collect();
    todo.sort_by_key(|(h, _, problem)| {
        std::cmp::Reverse((*problem, h.security_updates, h.reboot_required, updates(h)))
    });
    let mut list: Vec<Value> = todo
        .iter()
        .map(|(h, v, _)| json!({ "id": h.id, "name": h.name, "what": v.join(", ") }))
        .collect();
    if list.is_empty() {
        // Homepage écrirait « No items found ».
        list.push(json!({ "id": "", "name": "Homeostat", "what": "rien à faire" }));
    }
    json!({
        "hosts": hosts.len(),
        "security": count(&|h| h.security_updates > 0),
        "updates": count(&|h| updates(h) > 0),
        "reboot": count(&|h| h.reboot_required != 0),
        "problems": count(&|h| !trouble(h).is_empty()),
        "todo": list,
    })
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
    ZABBIX.check(&st, &headers).await?;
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
                "maintenance": h.maintenance_until.is_some() as i64,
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
