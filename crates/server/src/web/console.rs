//! Console : compteurs du menu, recherche globale, alertes, journal en direct.

use super::api::{check_job, readable_jobs};
use super::auth::CurrentUser;
use crate::access::{Area, Right};
use crate::alerts;
use crate::db;
use crate::state::{ApiError, ApiResult, Shared};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

/// Compteurs affichés dans le menu.
pub async fn summary(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let hosts = u.readable(&st.db, Area::Hosts).await?;
    let alerts = u.readable(&st.db, Area::Alerts).await?;
    let (patches, containers) = readable_jobs(&st, &u).await?;
    let groups: Vec<i64> = sqlx::query_scalar("SELECT id FROM groups")
        .fetch_all(&st.db)
        .await?;
    let groups = groups
        .into_iter()
        .filter(|g| u.access.on(Area::Hosts, Some(*g)) >= Right::Read)
        .count();
    let (hosts, running, alerts, critical): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT json_array_length(?1),
                (SELECT COUNT(*) FROM jobs WHERE status = 'running' AND kind <> 'scan'
                    AND host_id IN (SELECT value FROM json_each(CASE WHEN kind = 'containers' THEN ?2 ELSE ?3 END))),
                (SELECT COUNT(*) FROM alerts WHERE resolved_at IS NULL AND host_id IN (SELECT value FROM json_each(?4))),
                (SELECT COUNT(*) FROM alerts WHERE resolved_at IS NULL AND severity = 'critical' AND host_id IN (SELECT value FROM json_each(?4)))",
    )
    .bind(hosts)
    .bind(containers)
    .bind(patches)
    .bind(alerts)
    .fetch_one(&st.db)
    .await?;
    let release = crate::integrations::release::describe(&st).await?;
    Ok(Json(json!({
        "hosts": hosts, "groups": groups, "running": running, "alerts": alerts, "critical": critical,
        "release": release, "language": st.language.code(),
    })))
}

#[derive(Deserialize)]
pub struct SearchQ {
    #[serde(default)]
    q: String,
}

/// `%` et `_` saisis par l'utilisateur sont cherchés tels quels.
fn like(q: &str) -> String {
    let q = q
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{q}%")
}

pub async fn search(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(s): Query<SearchQ>,
) -> ApiResult<Json<Value>> {
    let q: String = s.q.trim().chars().take(100).collect();
    let number: Option<i64> = q.trim_start_matches('#').parse().ok();
    if q.chars().count() < 2 && number.is_none() {
        return Ok(Json(json!({ "hosts": [], "packages": [], "jobs": [] })));
    }
    let l = like(&q);
    let visible = u.readable(&st.db, Area::Hosts).await?;
    let (patches, containers) = readable_jobs(&st, &u).await?;
    let hosts: Vec<(String, String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, name, os, os_name, (SELECT COUNT(*) FROM updates u WHERE u.host_id = hosts.id AND u.banned IS NULL AND u.host_id IN (SELECT value FROM json_each(?3)))
         FROM hosts WHERE id IN (SELECT value FROM json_each(?2))
           AND (name LIKE ?1 ESCAPE '\\' OR hostname LIKE ?1 ESCAPE '\\' OR ip_addresses LIKE ?1 ESCAPE '\\')
         ORDER BY name LIMIT 6",
    )
    .bind(&l)
    .bind(&visible)
    .bind(&patches)
    .fetch_all(&st.db)
    .await?;
    let packages: Vec<(String, String, i64, i64)> = if q.chars().count() < 2 {
        vec![]
    } else {
        sqlx::query_as(
            "SELECT name, source, COUNT(DISTINCT host_id) AS n,
                    (SELECT COUNT(DISTINCT u.host_id) FROM updates u WHERE u.name = packages.name AND u.banned IS NULL AND u.host_id IN (SELECT value FROM json_each(?4)))
             FROM packages WHERE host_id IN (SELECT value FROM json_each(?3)) AND name LIKE ?1 ESCAPE '\\' GROUP BY name, source
             ORDER BY name <> ?2 COLLATE NOCASE, n DESC, length(name), name LIMIT 6",
        )
        .bind(&l)
        .bind(&q)
        .bind(&visible)
        .bind(&patches)
        .fetch_all(&st.db)
        .await?
    };
    let jobs: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT j.id, h.name, j.kind, j.status FROM jobs j JOIN hosts h ON h.id = j.host_id
         WHERE j.host_id IN (SELECT value FROM json_each(CASE WHEN j.kind = 'containers' THEN ?3 ELSE ?4 END))
           AND (j.id = ?1 OR (?1 IS NULL AND j.kind <> 'scan' AND h.name LIKE ?2 ESCAPE '\\')) ORDER BY j.id DESC LIMIT 4",
    )
    .bind(number)
    .bind(&l)
    .bind(&containers)
    .bind(&patches)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!({
        "hosts": hosts.into_iter().map(|h| json!({"id": h.0, "name": h.1, "os": h.2, "os_name": h.3, "pending": h.4})).collect::<Vec<_>>(),
        "packages": packages.into_iter().map(|p| json!({"name": p.0, "source": p.1, "hosts": p.2, "outdated": p.3})).collect::<Vec<_>>(),
        "jobs": jobs.into_iter().map(|j| json!({"id": j.0, "host_name": j.1, "kind": j.2, "status": j.3})).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct AlertQ {
    #[serde(default)]
    resolved: bool,
    limit: Option<i64>,
}

pub async fn alerts(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(q): Query<AlertQ>,
) -> ApiResult<Json<Value>> {
    let ids = u.readable(&st.db, Area::Alerts).await?;
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
        Option<String>,
        Option<i64>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, a.host_id, h.name, a.kind, a.severity, a.message, a.job_id, a.opened_at, a.resolved_at, a.resolved_by, h.group_id
         FROM alerts a JOIN hosts h ON h.id = a.host_id WHERE a.host_id IN (SELECT value FROM json_each(?)) AND (a.resolved_at IS NOT NULL) = ?
         ORDER BY CASE WHEN a.resolved_at IS NULL THEN a.severity END, COALESCE(a.resolved_at, a.opened_at) DESC LIMIT ?",
    )
    .bind(&ids)
    .bind(q.resolved)
    .bind(q.limit.unwrap_or(200).clamp(1, 1000))
    .fetch_all(&st.db)
    .await?;
    let (open, resolved): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(resolved_at IS NULL), 0), COALESCE(SUM(resolved_at IS NOT NULL), 0) FROM alerts
         WHERE host_id IN (SELECT value FROM json_each(?))",
    )
    .bind(&ids)
    .fetch_one(&st.db)
    .await?;
    Ok(Json(json!({
        "open": open,
        "resolved": resolved,
        "alerts": rows.into_iter().map(|a| json!({
            "id": a.0, "host_id": a.1, "host_name": a.2, "kind": a.3, "severity": a.4, "message": a.5,
            "job_id": a.6, "opened_at": a.7, "resolved_at": a.8, "resolved_by": a.9,
            "writable": u.access.on(Area::Alerts, a.10) == Right::Write,
        })).collect::<Vec<_>>(),
    })))
}

pub async fn resolve_alert(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let group: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT h.group_id FROM alerts a JOIN hosts h ON h.id = a.host_id WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    u.need_on(
        Area::Alerts,
        Right::Write,
        group.ok_or_else(ApiError::not_found)?,
    )?;
    let Some((host, message)) = alerts::resolve(&st.db, id, &u.username).await? else {
        return Err(ApiError::conflict("alerte inconnue ou déjà résolue"));
    };
    db::audit(&st.db, &u.username, "alert.resolved", &host, message).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LiveQ {
    #[serde(default)]
    rev: u64,
    #[serde(default)]
    from: usize,
}

/// Suite du journal d'un job en cours. `live` : `null` si l'agent n'envoie rien
/// (pas encore démarré, ou antérieur à 0.2.0).
pub async fn job_live(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Query(q): Query<LiveQ>,
) -> ApiResult<Json<Value>> {
    check_job(&st, &u, id, Right::Read).await?;
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    let status = status.ok_or_else(ApiError::not_found)?;
    let live = st.live.read(id, |l| {
        json!({ "log": l.since(q.rev, q.from), "steps": l.steps, "done": l.done, "total": l.total })
    });
    Ok(Json(
        json!({ "status": status, "now": db::now(), "live": live }),
    ))
}
