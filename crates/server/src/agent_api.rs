//! API du canal agents (port 7171, mTLS).

use crate::db;
use crate::notify;
use crate::pki;
use crate::policy;
use crate::scripts;
use crate::state::{ApiError, ApiResult, Shared};
use crate::tlsserve::{ClientAddr, PeerCert};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use patchwarden_common::*;
use sha2::{Digest, Sha256};
use sqlx::QueryBuilder;
use std::time::Duration as StdDuration;

pub fn router(st: Shared) -> Router {
    Router::new()
        .route("/api/v1/ca", get(ca))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/poll", get(poll))
        .route("/api/v1/inventory", post(inventory))
        .route("/api/v1/jobs/{id}/start", post(job_start))
        .route("/api/v1/jobs/{id}/result", post(job_result))
        .merge(scripts::public_routes())
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(st)
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.trim().as_bytes()))
}

/// Hôte authentifié par son certificat client.
pub struct AgentHost {
    pub id: String,
    pub name: String,
    pub group_id: Option<i64>,
}

impl FromRequestParts<Shared> for AgentHost {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Self::Rejection> {
        let der = parts
            .extensions
            .get::<PeerCert>()
            .and_then(|p| p.0.clone())
            .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "certificat client requis".into()))?;
        let fp = pki::client_fingerprint(&der);
        let row: Option<(String, String, Option<i64>)> =
            sqlx::query_as("SELECT id, name, group_id FROM hosts WHERE cert_fingerprint = ? AND status = 'active'")
                .bind(&fp)
                .fetch_optional(&st.db)
                .await?;
        let Some((id, name, group_id)) = row else {
            let addr = parts.extensions.get::<ClientAddr>().map(|a| a.0.to_string()).unwrap_or_default();
            tracing::warn!(%addr, fingerprint = %fp, "certificat agent inconnu ou révoqué");
            return Err(ApiError(StatusCode::FORBIDDEN, "agent inconnu ou révoqué".into()));
        };
        sqlx::query("UPDATE hosts SET last_seen = ? WHERE id = ?").bind(db::now()).bind(&id).execute(&st.db).await?;
        Ok(AgentHost { id, name, group_id })
    }
}

async fn ca(State(st): State<Shared>) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/x-pem-file")], st.pki.ca_pem.clone())
}

async fn enroll(
    State(st): State<Shared>,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Json(req): Json<EnrollRequest>,
) -> ApiResult<Json<EnrollResponse>> {
    let row: Option<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT id, name, os, enroll_expires_at FROM hosts WHERE enroll_token_hash = ?")
            .bind(hash_token(&req.token))
            .fetch_optional(&st.db)
            .await?;
    let Some((id, name, os, expires)) = row else {
        tracing::warn!(addr = %addr.0, hostname = %req.hostname, "enrôlement refusé: jeton inconnu");
        return Err(ApiError(StatusCode::FORBIDDEN, "jeton d'enrôlement invalide".into()));
    };
    if expires.as_deref().and_then(db::parse).map(|e| e < Utc::now()).unwrap_or(true) {
        return Err(ApiError(StatusCode::FORBIDDEN, "jeton d'enrôlement expiré : régénérez-le dans l'interface".into()));
    }
    if os != req.os.as_str() {
        return Err(ApiError::bad(format!(
            "cet hôte a été déclaré « {os} » dans l'interface mais l'agent tourne sous « {} »",
            req.os.as_str()
        )));
    }
    let cert_pem = st.pki.sign_agent_csr(&req.csr_pem, &id, st.cfg.agents.cert_days)?;
    let der = rustls_pemfile::certs(&mut cert_pem.as_bytes()).next().ok_or_else(|| anyhow::anyhow!("PEM"))?.map_err(anyhow::Error::from)?;
    let fp = pki::client_fingerprint(&der);
    sqlx::query(
        "UPDATE hosts SET status = 'active', cert_fingerprint = ?, enroll_token_hash = NULL, enroll_expires_at = NULL,
         hostname = ?, agent_version = ?, last_seen = ? WHERE id = ?",
    )
    .bind(&fp)
    .bind(&req.hostname)
    .bind(&req.agent_version)
    .bind(db::now())
    .bind(&id)
    .execute(&st.db)
    .await?;
    db::audit(&st.db, "agent", "host.enrolled", &name, format!("hostname={} ip={} agent={}", req.hostname, addr.0.ip(), req.agent_version)).await;
    // Premier scan immédiat.
    let _ = policy::create_job(&st, &id, &JobKind::Scan, "system", "system").await;
    Ok(Json(EnrollResponse { host_id: id, cert_pem, ca_pem: st.pki.ca_pem.clone() }))
}

#[derive(serde::Deserialize)]
struct PollQuery {
    wait: Option<u64>,
}

async fn poll(State(st): State<Shared>, host: AgentHost, Query(q): Query<PollQuery>) -> ApiResult<Json<PollResponse>> {
    let wait = StdDuration::from_secs(q.wait.unwrap_or(50).min(55));
    let deadline = tokio::time::Instant::now() + wait;
    let notify = st.wakeups.get(&host.id);
    loop {
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, params FROM jobs WHERE host_id = ? AND status = 'queued' ORDER BY id")
                .bind(&host.id)
                .fetch_all(&st.db)
                .await?;
        if !rows.is_empty() {
            let mut jobs = Vec::new();
            for (id, params) in rows {
                match serde_json::from_str::<JobKind>(&params) {
                    Ok(kind) => {
                        sqlx::query("UPDATE jobs SET status = 'sent' WHERE id = ? AND status = 'queued'")
                            .bind(id)
                            .execute(&st.db)
                            .await?;
                        jobs.push(Job { id, kind });
                    }
                    Err(e) => {
                        sqlx::query("UPDATE jobs SET status = 'failed', error = ? WHERE id = ?")
                            .bind(format!("paramètres invalides: {e}"))
                            .bind(id)
                            .execute(&st.db)
                            .await?;
                    }
                }
            }
            return Ok(Json(PollResponse { jobs, settings: settings(&st, &host).await? }));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Json(PollResponse { jobs: vec![], settings: settings(&st, &host).await? }));
        }
        let _ = tokio::time::timeout(deadline - now, notify.notified()).await;
    }
}

async fn settings(st: &Shared, host: &AgentHost) -> sqlx::Result<AgentSettings> {
    let p = policy::effective(&st.db, &host.id, host.group_id).await?;
    Ok(AgentSettings { scan_interval_minutes: p.scan_interval.clamp(5, 10080) as u32 })
}

async fn inventory(State(st): State<Shared>, host: AgentHost, Json(inv): Json<Inventory>) -> ApiResult<StatusCode> {
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "UPDATE hosts SET hostname = ?, os_name = ?, os_version = ?, kernel = ?, arch = ?, ip_addresses = ?,
         agent_version = ?, reboot_required = ?, warnings = ?, last_inventory_at = ? WHERE id = ?",
    )
    .bind(&inv.hostname)
    .bind(&inv.os_info.name)
    .bind(&inv.os_info.version)
    .bind(&inv.os_info.kernel)
    .bind(&inv.os_info.arch)
    .bind(serde_json::to_string(&inv.ip_addresses).unwrap())
    .bind(&inv.agent_version)
    .bind(inv.reboot_required as i64)
    .bind(serde_json::to_string(&inv.warnings).unwrap())
    .bind(db::now())
    .bind(&host.id)
    .execute(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM packages WHERE host_id = ?").bind(&host.id).execute(&mut *tx).await?;
    for chunk in inv.packages.chunks(500) {
        let mut qb = QueryBuilder::new("INSERT INTO packages (host_id, name, version, source, publisher, arch) ");
        qb.push_values(chunk, |mut b, p| {
            b.push_bind(&host.id)
                .push_bind(&p.name)
                .push_bind(&p.version)
                .push_bind(p.source.as_str())
                .push_bind(&p.publisher)
                .push_bind(&p.arch);
        });
        qb.build().execute(&mut *tx).await?;
    }

    sqlx::query("DELETE FROM updates WHERE host_id = ?").bind(&host.id).execute(&mut *tx).await?;
    for chunk in inv.updates.chunks(500) {
        let mut qb = QueryBuilder::new(
            "INSERT INTO updates (host_id, update_id, name, current_version, new_version, source, security, kb, severity) ",
        );
        qb.push_values(chunk, |mut b, u| {
            b.push_bind(&host.id)
                .push_bind(&u.id)
                .push_bind(&u.name)
                .push_bind(&u.current_version)
                .push_bind(&u.new_version)
                .push_bind(u.source.as_str())
                .push_bind(u.security as i64)
                .push_bind(&u.kb)
                .push_bind(&u.severity);
        });
        qb.build().execute(&mut *tx).await?;
    }
    tx.commit().await?;
    tracing::info!(
        host = %host.name,
        packages = inv.packages.len(),
        updates = inv.updates.len(),
        reboot = inv.reboot_required,
        "inventaire reçu"
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn job_start(State(st): State<Shared>, host: AgentHost, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let r = sqlx::query("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ? AND host_id = ? AND status IN ('sent','queued')")
        .bind(db::now())
        .bind(id)
        .bind(&host.id)
        .execute(&st.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::conflict("job annulé ou inconnu"));
    }
    tracing::info!(host = %host.name, job = id, "job démarré");
    Ok(StatusCode::NO_CONTENT)
}

async fn job_result(
    State(st): State<Shared>,
    host: AgentHost,
    Path(id): Path<i64>,
    Json(res): Json<JobResult>,
) -> ApiResult<StatusCode> {
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM jobs WHERE id = ? AND host_id = ?")
        .bind(id)
        .bind(&host.id)
        .fetch_optional(&st.db)
        .await?;
    let Some(kind) = kind else { return Err(ApiError::not_found()) };
    let ok = res.outcome == JobOutcome::Success;
    let error = if ok {
        None
    } else {
        Some(res.output.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("échec").chars().take(500).collect::<String>())
    };
    sqlx::query(
        "UPDATE jobs SET status = ?, finished_at = ?, output = ?, applied = ?, applied_count = ?, failed_count = ?, error = ?,
         started_at = COALESCE(started_at, ?) WHERE id = ?",
    )
    .bind(if ok { "success" } else { "failed" })
    .bind(db::now())
    .bind(truncate_log(&res.output, 2 * 1024 * 1024))
    .bind(serde_json::to_string(&res.applied).unwrap())
    .bind(res.applied.len() as i64)
    .bind(res.failed.len() as i64)
    .bind(&error)
    .bind(db::now())
    .bind(id)
    .execute(&st.db)
    .await?;
    sqlx::query("UPDATE hosts SET reboot_required = ? WHERE id = ?")
        .bind((res.reboot_required && !res.rebooting) as i64)
        .bind(&host.id)
        .execute(&st.db)
        .await?;
    if ok {
        tracing::info!(host = %host.name, job = id, applied = res.applied.len(), rebooting = res.rebooting, "job réussi");
    } else {
        tracing::warn!(host = %host.name, job = id, error = ?error, "job en échec");
    }
    if kind != "scan" {
        db::audit(
            &st.db,
            "agent",
            if ok { "job.success" } else { "job.failed" },
            &host.name,
            format!("job #{id} {kind}: {} appliquée(s), {} en échec", res.applied.len(), res.failed.len()),
        )
        .await;
        notify::job_finished(&st, &host.name, id, &kind, ok, res.applied.len(), error.as_deref());
    }
    Ok(StatusCode::NO_CONTENT)
}
