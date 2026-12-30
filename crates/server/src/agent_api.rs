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
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use homeostat_common::*;
use sha2::{Digest, Sha256};
use sqlx::QueryBuilder;
use std::time::Duration as StdDuration;

pub fn router(st: Shared) -> Router {
    Router::new()
        .route("/api/v1/ca", get(ca))
        .route(
            "/api/v1/enroll",
            post(enroll).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/renew",
            post(renew).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/api/v1/poll", get(poll))
        .route("/api/v1/hello", get(hello))
        .route("/api/v1/inventory", post(inventory))
        .route("/api/v1/jobs/{id}/start", post(job_start))
        .route(
            "/api/v1/jobs/{id}/progress",
            post(job_progress).layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/api/v1/jobs/{id}/result", post(job_result))
        .merge(scripts::install_routes(&st))
        .layer(axum::middleware::from_fn_with_state(
            st.clone(),
            crate::i18n::translate,
        ))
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
    /// Empreinte du certificat présenté pour cette requête.
    pub fingerprint: String,
    pub cert_expires_at: Option<String>,
    /// `false` si l'agent se présente avec son certificat précédent (renouvellement non adopté).
    pub cert_is_current: bool,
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
        // Certificat courant, ou précédent pendant un renouvellement.
        let row: Option<(String, String, Option<i64>, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT id, name, group_id, cert_fingerprint, cert_fingerprint_prev, cert_expires_at FROM hosts
             WHERE (cert_fingerprint = ?1 OR cert_fingerprint_prev = ?1) AND status = 'active'",
        )
        .bind(&fp)
        .fetch_optional(&st.db)
        .await?;
        let Some((id, name, group_id, current, prev, cert_expires_at)) = row else {
            let addr = parts
                .extensions
                .get::<ClientAddr>()
                .map(|a| a.0.to_string())
                .unwrap_or_default();
            tracing::warn!(%addr, fingerprint = %fp, "certificat agent inconnu ou révoqué");
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "agent inconnu ou révoqué".into(),
            ));
        };
        if prev.is_some() && current.as_deref() == Some(fp.as_str()) {
            // L'agent utilise son nouveau certificat : l'ancien est définitivement retiré.
            sqlx::query("UPDATE hosts SET cert_fingerprint_prev = NULL WHERE id = ?")
                .bind(&id)
                .execute(&st.db)
                .await?;
            tracing::info!(host = %name, "certificat renouvelé en service, ancien certificat révoqué");
        }
        // Adresse demandée par l'agent : nom ou IP de secours.
        let via = parts
            .uri
            .authority()
            .map(|a| a.as_str())
            .or_else(|| parts.headers.get(header::HOST)?.to_str().ok())
            .filter(|v| v.len() <= 300);
        sqlx::query("UPDATE hosts SET last_seen = ?, via = COALESCE(?, via) WHERE id = ?")
            .bind(db::now())
            .bind(via)
            .bind(&id)
            .execute(&st.db)
            .await?;
        let cert_is_current = current.as_deref() == Some(fp.as_str());
        Ok(AgentHost {
            id,
            name,
            group_id,
            fingerprint: fp,
            cert_expires_at,
            cert_is_current,
        })
    }
}

async fn ca(State(st): State<Shared>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/x-pem-file")],
        st.pki.ca_pem.clone(),
    )
}

async fn enroll(
    State(st): State<Shared>,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Json(req): Json<EnrollRequest>,
) -> ApiResult<Response> {
    let ip = addr.0.ip().to_string();
    if let Some(secs) = st.guards.enroll_ip.blocked(&ip) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "trop de jetons invalides depuis cette adresse, réessayez dans {} min",
                secs.div_ceil(60)
            ),
        ));
    }
    if req.token.len() > 256 || req.hostname.len() > 253 || req.agent_version.len() > 64 {
        return Err(ApiError::bad("requête d'enrôlement invalide"));
    }
    let token_hash = hash_token(&req.token);
    let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, name, os, enroll_expires_at FROM hosts WHERE enroll_token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&st.db)
    .await?;
    let Some((id, name, os, expires)) = row else {
        // Commande d'installation rejouée : le jeton est à usage unique, mais il est connu.
        if let Some((host_id, message)) = already_enrolled(&st.db, &token_hash).await? {
            tracing::info!(addr = %addr.0, hostname = %req.hostname, "enrôlement rejoué: {message}");
            return Ok((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": message,
                    "code": ALREADY_ENROLLED,
                    "host_id": host_id,
                })),
            )
                .into_response());
        }
        tracing::warn!(addr = %addr.0, hostname = %req.hostname, "enrôlement refusé: jeton inconnu");
        if st.guards.enroll_ip.fail(&ip) {
            tracing::warn!(%ip, "SÉCURITÉ : enrôlement bloqué pour cette adresse (jetons invalides répétés)");
            db::audit(&st.db, "system", "enroll.locked", "", format!("ip={ip}")).await;
        }
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "jeton d'enrôlement invalide".into(),
        ));
    };
    if expires
        .as_deref()
        .and_then(db::parse)
        .map(|e| e < Utc::now())
        .unwrap_or(true)
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "jeton d'enrôlement expiré : régénérez-le dans l'interface".into(),
        ));
    }
    if os != req.os.as_str() {
        return Err(ApiError::bad(format!(
            "cet hôte a été déclaré « {os} » dans l'interface mais l'agent tourne sous « {} »",
            req.os.as_str()
        )));
    }
    let (cert_pem, fp, cert_expires) = sign(&st, &req.csr_pem, &id)?;
    // Consommation atomique du jeton : deux enrôlements simultanés ne peuvent pas réussir.
    let done = sqlx::query(
        "UPDATE hosts SET status = 'active', cert_fingerprint = ?, cert_fingerprint_prev = NULL, cert_expires_at = ?,
         enroll_token_hash = NULL, enroll_expires_at = NULL, hostname = ?, agent_version = ?, last_seen = ?,
         enroll_token_used_hash = ?, enrolled_at = ?
         WHERE id = ? AND enroll_token_hash = ?",
    )
    .bind(&fp)
    .bind(&cert_expires)
    .bind(&req.hostname)
    .bind(&req.agent_version)
    .bind(db::now())
    .bind(&token_hash)
    .bind(db::now())
    .bind(&id)
    .bind(&token_hash)
    .execute(&st.db)
    .await?;
    if done.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "jeton d'enrôlement déjà utilisé".into(),
        ));
    }
    st.guards.enroll_ip.reset(&ip);
    db::audit(
        &st.db,
        "agent",
        "host.enrolled",
        &name,
        format!(
            "hostname={} ip={} agent={}",
            req.hostname,
            addr.0.ip(),
            req.agent_version
        ),
    )
    .await;
    // Premier scan immédiat.
    let _ = policy::create_job(&st, &id, &JobKind::Scan, "system", "system").await;
    Ok(Json(EnrollResponse {
        host_id: id,
        cert_pem,
        ca_pem: st.pki.ca_pem.clone(),
    })
    .into_response())
}

/// Le jeton a déjà servi : `(host_id, message)`. `None` s'il est inconnu.
async fn already_enrolled(
    db: &crate::db::Db,
    token_hash: &str,
) -> sqlx::Result<Option<(String, String)>> {
    let row: Option<(String, String, Option<String>)> =
        sqlx::query_as("SELECT id, name, enrolled_at FROM hosts WHERE enroll_token_used_hash = ?")
            .bind(token_hash)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(id, name, at)| {
        let at = at.map(|a| format!(" le {a}")).unwrap_or_default();
        let msg = format!(
            "déjà enrôlée : ce jeton a servi à enrôler « {name} »{at}. Pour réenrôler, \
             utilisez la commande donnée par le bouton « Réenrôler » dans l'interface"
        );
        (id, msg)
    }))
}

/// Signe une CSR d'agent : (certificat PEM, empreinte, fin de validité).
fn sign(st: &Shared, csr_pem: &str, host_id: &str) -> ApiResult<(String, String, String)> {
    let days = st.cfg.agents.cert_days.clamp(7, 3650);
    let cert_pem = st
        .pki
        .sign_agent_csr(csr_pem, host_id, days)
        .map_err(|e| ApiError::bad(format!("{e:#}")))?;
    let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .next()
        .ok_or_else(|| anyhow::anyhow!("PEM"))?
        .map_err(anyhow::Error::from)?;
    let expires = db::fmt(Utc::now() + chrono::Duration::days(days));
    Ok((cert_pem, pki::client_fingerprint(&der), expires))
}

/// Renouvellement du certificat client. Le certificat utilisé pour la requête reste
/// accepté jusqu'à ce que l'agent se présente avec le nouveau.
async fn renew(
    State(st): State<Shared>,
    host: AgentHost,
    Json(req): Json<RenewRequest>,
) -> ApiResult<Json<RenewResponse>> {
    let (cert_pem, fp, expires) = sign(&st, &req.csr_pem, &host.id)?;
    sqlx::query("UPDATE hosts SET cert_fingerprint_prev = ?, cert_fingerprint = ?, cert_expires_at = ? WHERE id = ?")
        .bind(&host.fingerprint)
        .bind(&fp)
        .bind(&expires)
        .bind(&host.id)
        .execute(&st.db)
        .await?;
    db::audit(
        &st.db,
        "agent",
        "host.cert_renewed",
        &host.name,
        format!("expire={expires}"),
    )
    .await;
    tracing::info!(host = %host.name, %expires, "certificat agent renouvelé");
    Ok(Json(RenewResponse { cert_pem }))
}

/// Renouvellement demandé au dernier tiers de la validité, si la date est inconnue, ou si
/// l'agent utilise encore l'ancien certificat (réponse de renouvellement perdue).
fn needs_renewal(st: &Shared, host: &AgentHost) -> bool {
    if !host.cert_is_current {
        return true;
    }
    let window = chrono::Duration::days((st.cfg.agents.cert_days.clamp(7, 3650) / 3).max(2));
    match host.cert_expires_at.as_deref().and_then(db::parse) {
        Some(exp) => exp - Utc::now() < window,
        None => true,
    }
}

#[derive(Default, serde::Deserialize)]
pub(crate) struct PollQuery {
    wait: Option<u64>,
    /// Jobs que l'agent a reçus et pas terminés (`3,7`). Absent avant l'agent 0.3.2.
    jobs: Option<String>,
}

/// Essai d'un nouvel agent avant la mise à jour : certificat reconnu, rien d'autre.
async fn hello(_host: AgentHost) -> StatusCode {
    StatusCode::NO_CONTENT
}

pub(crate) async fn poll(
    State(st): State<Shared>,
    host: AgentHost,
    Query(q): Query<PollQuery>,
) -> ApiResult<Json<PollResponse>> {
    let wait = StdDuration::from_secs(q.wait.unwrap_or(50).min(55));
    let deadline = tokio::time::Instant::now() + wait;
    if let Some(known) = &q.jobs {
        let known: Vec<i64> = known.split(',').filter_map(|s| s.parse().ok()).collect();
        let lost = policy::lost_jobs(&st.db, &host.id, &known, Utc::now()).await?;
        policy::close_lost(&st, lost, policy::LOST).await?;
        policy::requeue_unknown(&st.db, &host.id, &known, Utc::now()).await?;
    }
    let (slot, generation) = st.wakeups.register(&host.id);
    loop {
        // Abonné AVANT de lire la base : un job créé entre-temps réveille quand même.
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if slot.superseded(generation) {
            return Ok(Json(PollResponse {
                jobs: vec![],
                settings: settings(&st, &host).await?,
            }));
        }
        crate::policy::expire_windows(&st.db, Some(&host.id), chrono::Utc::now()).await?;
        let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as(QUEUED)
            .bind(&host.id)
            .fetch_all(&st.db)
            .await?;
        if !rows.is_empty() && !slot.superseded(generation) {
            let mut jobs = Vec::new();
            for (id, params, not_after) in rows {
                let kind = match serde_json::from_str(&params) {
                    // Fichier et empreinte du moment : le serveur a pu être mis à jour depuis.
                    Ok(JobKind::Agent { .. }) => crate::scripts::agent_job(&st, &host.id).await,
                    Ok(kind) => crate::hooks::complete(&st.db, &host.id, kind).await,
                    Err(e) => Err(ApiError::bad(format!("paramètres invalides: {e}"))),
                };
                match kind {
                    Ok(kind) => {
                        let r = sqlx::query(
                            "UPDATE jobs SET status = 'sent', sent_at = ?1 WHERE id = ?2 AND status = 'queued'
                               AND (kind = 'scan' OR NOT EXISTS (SELECT 1 FROM jobs p WHERE p.host_id = jobs.host_id
                                      AND p.portainer_id IS NOT NULL AND p.status = 'running'))",
                        )
                        .bind(db::now())
                        .bind(id)
                        .execute(&st.db)
                        .await?;
                        if r.rows_affected() == 0 {
                            continue; // pris entre-temps par une autre attente
                        }
                        jobs.push(Job {
                            id,
                            kind,
                            not_after: not_after.as_deref().and_then(db::parse),
                        });
                    }
                    Err(e) => policy::refuse(&st, &host.id, &host.name, id, &e.1).await?,
                }
            }
            return Ok(Json(PollResponse {
                jobs,
                settings: settings(&st, &host).await?,
            }));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Json(PollResponse {
                jobs: vec![],
                settings: settings(&st, &host).await?,
            }));
        }
        let _ = tokio::time::timeout(deadline - now, notified).await;
    }
}

async fn settings(st: &Shared, host: &AgentHost) -> sqlx::Result<AgentSettings> {
    let p = policy::effective(&st.db, &host.id, host.group_id).await?;
    let docker: bool = sqlx::query_scalar("SELECT docker FROM hosts WHERE id = ?")
        .bind(&host.id)
        .fetch_one(&st.db)
        .await?;
    Ok(AgentSettings {
        scan_interval_minutes: p.scan_interval.clamp(5, 10080) as u32,
        renew_cert: needs_renewal(st, host),
        docker,
        servers: crate::addresses::urls(st).await?,
    })
}

pub(crate) async fn inventory(
    State(st): State<Shared>,
    host: AgentHost,
    Json(inv): Json<Inventory>,
) -> ApiResult<StatusCode> {
    save_inventory(&st.db, &host.id, &inv).await?;
    if let Some(d) = &inv.docker {
        crate::containers::save(&st.db, &host.id, d).await?;
        crate::containers::notify_issue(&st, &host.id, &host.name, d).await?;
    }
    crate::policy::refresh_banned(&st.db, &host.id, host.group_id).await?;
    crate::cve::refresh(&st.db, Some(&host.id)).await?;
    crate::health::check_disks(&st, &host.id, &host.name, &inv.disks).await?;
    if let Some(s) = &inv.smart {
        crate::smart::check(&st, &host.id, &host.name, s).await?;
    }
    crate::health::check_reboot(&st, &host.id, &host.name, &inv).await?;
    crate::alerts::check_host(&st, &host.id).await;
    tracing::info!(
        host = %host.name,
        packages = inv.packages.len(),
        updates = inv.updates.len(),
        reboot = inv.reboot_required,
        update_error = ?inv.update_error,
        "inventaire reçu"
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Enregistre un inventaire. Si la liste des MAJ n'a pas pu être rafraîchie
/// (`update_error`), la dernière liste connue est CONSERVÉE et l'erreur datée :
/// un hôte aux dépôts injoignables ne doit jamais apparaître « à jour ».
pub async fn save_inventory(
    db: &crate::db::Db,
    host_id: &str,
    inv: &Inventory,
) -> sqlx::Result<()> {
    let mut tx = crate::db::write(db).await?;
    // Inventaire non rafraîchi (après un patch) alors qu'une erreur de dépôts est en
    // cours : il ne prouve rien sur les dépôts. Erreur et dernière liste sont gardées.
    let current_error: Option<String> =
        sqlx::query_scalar("SELECT update_error FROM hosts WHERE id = ?")
            .bind(host_id)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    let keep_error = !inv.refreshed && inv.update_error.is_none() && current_error.is_some();
    sqlx::query(
        "UPDATE hosts SET hostname = ?, os_name = ?, os_version = ?, kernel = ?, arch = ?, ip_addresses = ?,
         agent_version = ?, self_update = ?, reboot_required = ?, warnings = ?, last_inventory_at = ?,
         disks = CASE WHEN ? = '[]' THEN disks ELSE ? END,
         hardware = COALESCE(?, hardware), boot_time = COALESCE(?, boot_time), failed_units = ?, hooks = ?, smart = ?,
         repos = CASE WHEN ? THEN repos ELSE ? END WHERE id = ?",
    )
    .bind(&inv.hostname)
    .bind(&inv.os_info.name)
    .bind(&inv.os_info.version)
    .bind(&inv.os_info.kernel)
    .bind(&inv.os_info.arch)
    .bind(serde_json::to_string(&inv.ip_addresses).unwrap())
    .bind(&inv.agent_version)
    .bind(inv.self_update)
    .bind(inv.reboot_required as i64)
    .bind(serde_json::to_string(&inv.warnings).unwrap())
    .bind(db::now())
    .bind(serde_json::to_string(&inv.disks).unwrap())
    .bind(serde_json::to_string(&inv.disks).unwrap())
    .bind(inv.hardware.as_ref().map(|h| serde_json::to_string(h).unwrap()))
    .bind(inv.boot_time.map(db::fmt))
    .bind(serde_json::to_string(&inv.failed_units).unwrap())
    .bind(inv.hooks)
    .bind(inv.smart.as_ref().map(|s| serde_json::to_string(s).unwrap()))
    // Dépôts non interrogés cette fois : l'état de chacun est celui du dernier rafraîchissement.
    .bind(!inv.refreshed && inv.repos.is_some())
    .bind(inv.repos.as_ref().map(|r| serde_json::to_string(r).unwrap()))
    .bind(host_id)
    .execute(&mut *tx)
    .await?;
    if !keep_error {
        sqlx::query(
            "UPDATE hosts SET update_error = ?,
               update_error_since = CASE WHEN ? IS NULL THEN NULL ELSE COALESCE(update_error_since, ?) END
             WHERE id = ?",
        )
        .bind(&inv.update_error)
        .bind(&inv.update_error)
        .bind(db::now())
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query("DELETE FROM packages WHERE host_id = ?")
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    for chunk in inv.packages.chunks(500) {
        let mut qb = QueryBuilder::new(
            "INSERT INTO packages (host_id, name, version, source, publisher, arch, user_name, homepage, origin) ",
        );
        qb.push_values(chunk, |mut b, p| {
            b.push_bind(host_id)
                .push_bind(&p.name)
                .push_bind(&p.version)
                .push_bind(p.source.as_str())
                .push_bind(&p.publisher)
                .push_bind(&p.arch)
                .push_bind(&p.user)
                .push_bind(&p.homepage)
                .push_bind(&p.origin);
        });
        qb.build().execute(&mut *tx).await?;
    }

    if inv.update_error.is_some() || keep_error {
        return tx.commit().await;
    }
    sqlx::query("DELETE FROM updates WHERE host_id = ?")
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    for chunk in inv.updates.chunks(500) {
        let mut qb = QueryBuilder::new(
            "INSERT INTO updates (host_id, update_id, name, current_version, new_version, source, security, kb, severity, origin, category, held, repo, source_package, source_current, source_new) ",
        );
        qb.push_values(chunk, |mut b, u| {
            b.push_bind(host_id)
                .push_bind(&u.id)
                .push_bind(&u.name)
                .push_bind(&u.current_version)
                .push_bind(&u.new_version)
                .push_bind(u.source.as_str())
                .push_bind(u.security as i64)
                .push_bind(&u.kb)
                .push_bind(&u.severity)
                .push_bind(&u.origin)
                .push_bind(&u.category)
                .push_bind(u.held as i64)
                .push_bind(&u.repo)
                .push_bind(u.source_package.as_ref().map(|s| &s.name))
                .push_bind(u.source_package.as_ref().map(|s| &s.current))
                .push_bind(u.source_package.as_ref().map(|s| &s.new));
        });
        qb.build().execute(&mut *tx).await?;
    }
    tx.commit().await
}

/// Jobs à remettre à l'agent. Un redéploiement par Portainer passe à son tour : les jobs
/// demandés après lui attendent, sauf les scans.
pub(crate) const QUEUED: &str = "SELECT id, params, not_after FROM jobs j
     WHERE host_id = ? AND status = 'queued' AND portainer_id IS NULL
       AND (after_job IS NULL OR EXISTS (SELECT 1 FROM jobs f WHERE f.id = j.after_job AND f.status = 'success'))
       AND (kind = 'scan' OR NOT EXISTS (SELECT 1 FROM jobs p WHERE p.host_id = j.host_id
              AND p.portainer_id IS NOT NULL AND (p.status = 'running' OR (p.status = 'queued' AND p.id < j.id))))
     ORDER BY id";

async fn job_start(
    State(st): State<Shared>,
    host: AgentHost,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    crate::policy::expire_windows(&st.db, Some(&host.id), chrono::Utc::now()).await?;
    let r = sqlx::query("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ? AND host_id = ? AND portainer_id IS NULL AND status IN ('sent','queued')")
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

/// Journal en direct : seul l'hôte qui exécute le job peut l'alimenter.
async fn job_progress(
    State(st): State<Shared>,
    host: AgentHost,
    Path(id): Path<i64>,
    Json(p): Json<JobProgress>,
) -> ApiResult<Json<ProgressAck>> {
    let running: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE id = ? AND host_id = ? AND status = 'running')",
    )
    .bind(id)
    .bind(&host.id)
    .fetch_one(&st.db)
    .await?;
    if !running {
        return Err(ApiError::conflict("job inconnu, annulé ou déjà clôturé"));
    }
    Ok(Json(ProgressAck {
        resync: !st.live.apply(id, &p),
    }))
}

pub(crate) async fn job_result(
    State(st): State<Shared>,
    host: AgentHost,
    Path(id): Path<i64>,
    Json(res): Json<JobResult>,
) -> ApiResult<StatusCode> {
    // Seul un job encore en cours pour CET hôte peut recevoir un résultat.
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM jobs WHERE id = ? AND host_id = ? AND status IN ('sent','running')",
    )
    .bind(id)
    .bind(&host.id)
    .fetch_optional(&st.db)
    .await?;
    let Some(kind) = kind else {
        tracing::info!(host = %host.name, job = id, "résultat ignoré : job inconnu, annulé ou déjà clôturé");
        return Err(ApiError::conflict("job inconnu, annulé ou déjà clôturé"));
    };
    let ok = res.outcome == JobOutcome::Success;
    let error = result_error(&res);
    sqlx::query(
        "UPDATE jobs SET status = ?, finished_at = ?, output = ?, applied = ?, applied_count = ?, failed_count = ?, error = ?,
         removed = ?, started_at = COALESCE(started_at, ?) WHERE id = ? AND host_id = ?",
    )
    .bind(if ok { "success" } else { "failed" })
    .bind(db::now())
    .bind(truncate_log(&res.output, 2 * 1024 * 1024))
    .bind(serde_json::to_string(&res.applied).unwrap())
    .bind(res.applied.len() as i64)
    .bind(res.failed.len() as i64)
    .bind(&error)
    .bind(serde_json::to_string(&res.removed).unwrap())
    .bind(db::now())
    .bind(id)
    .bind(&host.id)
    .execute(&st.db)
    .await?;
    sqlx::query("UPDATE hosts SET reboot_required = ? WHERE id = ?")
        .bind((res.reboot_required && !res.rebooting) as i64)
        .bind(&host.id)
        .execute(&st.db)
        .await?;
    crate::containers::reject(&st.db, &host.id, &res.rejected).await?;
    if res.rebooting {
        crate::health::watch_reboot(&st.db, &host.id, id, Utc::now()).await?;
    } else if kind == "upgrade" && !res.applied.is_empty() {
        // Avec un redémarrage, la vérification attend le retour de la machine.
        crate::hooks::check_after(&st, &host.id).await?;
    }
    crate::live::flush(&st).await?;
    policy::settle_followers(&st).await?;
    crate::alerts::check_host(&st, &host.id).await;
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
            format!(
                "job #{id} {kind}: {} appliquée(s), {} en échec",
                res.applied.len(),
                res.failed.len()
            ),
        )
        .await;
        if !crate::maintenance::active(&st.db, &host.id).await? {
            notify::job_finished(
                &st,
                &host.name,
                id,
                &kind,
                ok,
                res.applied.len(),
                error.as_deref(),
            );
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Message d'erreur d'un job en échec : le champ dédié de l'agent ; pour un ancien
/// agent, la dernière ligne « ERREUR : » du journal, sinon sa dernière ligne utile
/// (jamais « Redémarrage programmé… »).
pub fn result_error(res: &JobResult) -> Option<String> {
    if res.outcome == JobOutcome::Success {
        return None;
    }
    let from_log = || {
        let lines: Vec<&str> = res
            .output
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        lines
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix("ERREUR : "))
            .or_else(|| {
                lines
                    .iter()
                    .rev()
                    .find(|l| !l.starts_with("Redémarrage"))
                    .copied()
            })
            .unwrap_or("échec")
            .to_string()
    };
    let e = res
        .error
        .clone()
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(from_log);
    Some(e.chars().take(1000).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_db;

    fn inv(updates: Vec<AvailableUpdate>, update_error: Option<&str>) -> Inventory {
        Inventory {
            hostname: "h1".into(),
            os: OsKind::Debian,
            os_info: OsInfo {
                name: "Debian 13".into(),
                version: "13.6".into(),
                kernel: "6.12".into(),
                arch: "x86_64".into(),
            },
            ip_addresses: vec![],
            packages: vec![],
            updates,
            reboot_required: false,
            agent_version: "0.1.0".into(),
            self_update: false,
            collected_at: chrono::Utc::now(),
            warnings: vec![],
            update_error: update_error.map(String::from),
            refreshed: true,
            disks: vec![],
            hardware: None,
            boot_time: None,
            failed_units: vec![],
            docker: None,
            repos: None,
            hooks: Some(true),
            smart: None,
        }
    }

    fn up(id: &str) -> AvailableUpdate {
        AvailableUpdate {
            id: id.into(),
            name: id.into(),
            current_version: Some("1".into()),
            new_version: Some("2".into()),
            source: PackageSource::Apt,
            security: true,
            kb: None,
            severity: None,
            origin: None,
            category: None,
            held: false,
            ..Default::default()
        }
    }

    async fn host_state(db: &crate::db::Db) -> (i64, Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM updates WHERE host_id = 'h1'), update_error, update_error_since FROM hosts WHERE id = 'h1'",
        )
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// Bug 2 : dépôts injoignables → la dernière liste est gardée, l'erreur datée.
    /// Commande d'enrôlement rejouée : « déjà enrôlée », pas « jeton invalide ».
    #[tokio::test]
    async fn used_token_says_already_enrolled() {
        let db = test_db::new("enroll-replay").await;
        assert!(already_enrolled(&db, "H").await.unwrap().is_none());
        sqlx::query("UPDATE hosts SET enroll_token_used_hash = 'H', enrolled_at = '2026-12-01T00:00:00Z' WHERE id = 'h1'")
            .execute(&db)
            .await
            .unwrap();
        let (id, msg) = already_enrolled(&db, "H").await.unwrap().unwrap();
        assert_eq!(id, "h1");
        assert!(msg.starts_with("déjà enrôlée"), "{msg}");
        assert!(already_enrolled(&db, "autre").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn unreachable_repos_keep_last_list() {
        let db = test_db::new("inventory").await;
        save_inventory(
            &db,
            "h1",
            &inv((0..32).map(|i| up(&format!("p{i}"))).collect(), None),
        )
        .await
        .unwrap();
        assert_eq!(host_state(&db).await, (32, None, None));

        save_inventory(&db, "h1", &inv(vec![], Some("dépôts injoignables")))
            .await
            .unwrap();
        let (n, err, since) = host_state(&db).await;
        assert_eq!(n, 32, "la liste ne doit pas être vidée");
        assert_eq!(err.as_deref(), Some("dépôts injoignables"));
        let since = since.unwrap();

        // Erreur persistante : la date du début est conservée.
        save_inventory(&db, "h1", &inv(vec![], Some("toujours injoignables")))
            .await
            .unwrap();
        assert_eq!(host_state(&db).await.2.as_deref(), Some(since.as_str()));

        // Retour à la normale : liste remplacée, erreur effacée.
        save_inventory(&db, "h1", &inv(vec![up("a")], None))
            .await
            .unwrap();
        assert_eq!(host_state(&db).await, (1, None, None));
    }

    /// Un agent plus ancien n'envoie ni processeur ni mémoire : les derniers connus restent.
    #[tokio::test]
    async fn hardware_is_kept() {
        let db = test_db::new("inventory-hardware").await;
        let mut i = inv(vec![], None);
        i.hardware = Some(Hardware {
            cpu: "Xeon".into(),
            cores: 4,
            ..Default::default()
        });
        for i in [i, inv(vec![], None)] {
            save_inventory(&db, "h1", &i).await.unwrap();
            let hw: String = sqlx::query_scalar("SELECT hardware FROM hosts WHERE id = 'h1'")
                .fetch_one(&db)
                .await
                .unwrap();
            let hw: Hardware = serde_json::from_str(&hw).unwrap();
            assert_eq!((hw.cpu.as_str(), hw.cores), ("Xeon", 4));
        }
    }

    /// Retour 2, point B : l'inventaire non rafraîchi envoyé après un patch refusé
    /// n'efface pas l'alerte « dépôts injoignables » et ne vide pas la liste.
    #[tokio::test]
    async fn unrefreshed_inventory_keeps_error() {
        let db = test_db::new("inventory-unrefreshed").await;
        save_inventory(
            &db,
            "h1",
            &inv((0..32).map(|i| up(&format!("p{i}"))).collect(), None),
        )
        .await
        .unwrap();
        save_inventory(&db, "h1", &inv(vec![], Some("dépôts injoignables")))
            .await
            .unwrap();
        let (_, _, since) = host_state(&db).await;

        // URL du dépôt changée : sans `apt-get update`, la liste calculée est vide.
        let post_patch = Inventory {
            refreshed: false,
            ..inv(vec![], None)
        };
        save_inventory(&db, "h1", &post_patch).await.unwrap();
        assert_eq!(
            host_state(&db).await,
            (32, Some("dépôts injoignables".into()), since.clone())
        );

        // Une erreur constatée sans rafraîchir (apt cassé) reste prise en compte.
        save_inventory(
            &db,
            "h1",
            &Inventory {
                refreshed: false,
                ..inv(vec![], Some("simulation échouée"))
            },
        )
        .await
        .unwrap();
        assert_eq!(
            host_state(&db).await,
            (32, Some("simulation échouée".into()), since)
        );

        // Seul un inventaire rafraîchi sans erreur lève l'alerte.
        save_inventory(&db, "h1", &inv(vec![up("a")], None))
            .await
            .unwrap();
        assert_eq!(host_state(&db).await, (1, None, None));

        // Sans erreur en cours, l'inventaire post-patch met la liste à jour.
        save_inventory(
            &db,
            "h1",
            &Inventory {
                refreshed: false,
                ..inv(vec![], None)
            },
        )
        .await
        .unwrap();
        assert_eq!(host_state(&db).await, (0, None, None));
    }

    /// Points 10 et 11 : espace disque gardé ; MAJ retenue enregistrée et jamais comptée comme en attente.
    #[tokio::test]
    async fn held_updates_and_disks() {
        let db = test_db::new("inventory-held").await;
        let disks = vec![DiskUsage {
            mount: "/".into(),
            total_bytes: 10 << 30,
            free_bytes: 1 << 30,
        }];
        let held = AvailableUpdate {
            held: true,
            ..up("libc6")
        };
        save_inventory(
            &db,
            "h1",
            &Inventory {
                disks: disks.clone(),
                ..inv(vec![up("curl"), held], None)
            },
        )
        .await
        .unwrap();
        crate::policy::refresh_banned(&db, "h1", None)
            .await
            .unwrap();
        let rows: Vec<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT update_id, held, banned FROM updates WHERE host_id = 'h1' ORDER BY update_id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(rows[0], ("curl".into(), 0, None));
        assert_eq!(
            rows[1],
            (
                "libc6".into(),
                1,
                Some("retenue sur la machine (apt-mark hold)".into())
            )
        );
        let p = crate::policy::effective(&db, "h1", None).await.unwrap();
        assert_eq!(
            crate::policy::relevant_pending(&db, "h1", &p)
                .await
                .unwrap(),
            1,
            "la MAJ retenue ne déclenche pas de patch"
        );
        let stored: String = sqlx::query_scalar("SELECT disks FROM hosts WHERE id = 'h1'")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<DiskUsage>>(&stored).unwrap(),
            disks
        );
        // Agent antérieur (sans relevé) : le dernier relevé est gardé.
        save_inventory(&db, "h1", &inv(vec![], None)).await.unwrap();
        let kept: String = sqlx::query_scalar("SELECT disks FROM hosts WHERE id = 'h1'")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(kept, stored);
    }

    /// Point 7 : l'erreur affichée est la vraie, pas « Redémarrage programmé… ».
    #[test]
    fn error_field() {
        let base = JobResult {
            outcome: JobOutcome::Failed,
            output: "apt...\nERREUR : apt-get a échoué (code 100)\nRedémarrage programmé dans 60 secondes.\n".into(),
            applied: vec![],
            failed: vec![],
            reboot_required: false,
            rebooting: true,
            error: None,
            removed: vec![],
            rejected: vec![],
        };
        assert_eq!(
            result_error(&base).as_deref(),
            Some("apt-get a échoué (code 100)")
        );
        let with = JobResult {
            error: Some("E: Sub-process /usr/bin/dpkg returned an error code (1)".into()),
            ..base.clone()
        };
        assert_eq!(
            result_error(&with).as_deref(),
            Some("E: Sub-process /usr/bin/dpkg returned an error code (1)")
        );
        let ok = JobResult {
            outcome: JobOutcome::Success,
            ..base
        };
        assert!(result_error(&ok).is_none());
    }
}
