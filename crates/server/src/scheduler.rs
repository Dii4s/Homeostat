//! Tâche de fond : déclenchement instantané / planifié des patchs, expiration des jobs,
//! purge de l'historique.

use crate::containers;
use crate::db;
use crate::integrations::portainer;
use crate::policy;
use crate::state::Shared;
use chrono::{Duration, Utc};
use std::time::Duration as StdDuration;

/// Fenêtre de rattrapage d'un créneau planifié (minutes) : si le serveur était
/// arrêté à 03:00, le patch part encore jusqu'à 03:59.
const SCHEDULE_WINDOW_MIN: i64 = 59;

pub fn spawn(st: Shared) {
    let server = st.clone();
    server.spawn(async move {
        let mut tick = tokio::time::interval(StdDuration::from_secs(30));
        let mut n: u64 = 0;
        loop {
            tick.tick().await;
            if let Err(e) = expire_jobs(&st).await {
                tracing::error!("scheduler/expire: {e:#}");
            }
            if let Err(e) = evaluate_policies(&st).await {
                tracing::error!("scheduler/policies: {e:#}");
            }
            if let Err(e) = crate::health::check_presence(&st).await {
                tracing::error!("scheduler/presence: {e:#}");
            }
            if let Err(e) = crate::health::check_late_reboots(&st).await {
                tracing::error!("scheduler/reboot: {e:#}");
            }
            if let Err(e) = crate::live::flush(&st).await {
                tracing::error!("scheduler/live: {e:#}");
            }
            if let Err(e) = crate::alerts::check_fleet(&st).await {
                tracing::error!("scheduler/alerts: {e:#}");
            }
            if let Err(e) = crate::backup::tick(&st).await {
                tracing::error!("scheduler/backup: {e:#}");
            }
            if let Err(e) = crate::weekly::tick(&st, Utc::now()).await {
                tracing::error!("scheduler/weekly: {e:#}");
            }
            if let Err(e) = crate::cve::tick(&st).await {
                tracing::error!("scheduler/cve: {e:#}");
            }
            if n.is_multiple_of(120) {
                if let Err(e) = cleanup(&st).await {
                    tracing::error!("scheduler/cleanup: {e:#}");
                }
            }
            n += 1;
        }
    });
}

async fn expire_jobs(st: &Shared) -> anyhow::Result<()> {
    let now = Utc::now();
    // Job remis à l'agent mais jamais démarré : remis en file. À partir de l'agent 0.3.2,
    // `policy::requeue_unknown` le fait dès que l'agent rappelle.
    let r = sqlx::query("UPDATE jobs SET status = 'queued' WHERE status = 'sent' AND started_at IS NULL AND COALESCE(sent_at, created_at) < ?")
        .bind(db::fmt(now - Duration::minutes(10)))
        .execute(&st.db)
        .await?;
    if r.rows_affected() > 0 {
        tracing::warn!("{} job(s) non démarré(s) remis en file", r.rows_affected());
    }
    let timeout = db::fmt(now - Duration::minutes(st.cfg.agents.job_timeout_minutes));
    let late: Vec<policy::LostJob> = sqlx::query_as(
        "SELECT id, host_id, kind FROM jobs WHERE status = 'running' AND portainer_id IS NULL AND started_at < ?",
    )
    .bind(&timeout)
    .fetch_all(&st.db)
    .await?;
    policy::close_lost(st, late, "délai dépassé (aucun résultat de l'agent)").await?;
    policy::settle_followers(st).await?;
    let n = policy::expire_windows(&st.db, None, now).await?;
    if n > 0 {
        tracing::warn!(
            "{n} patch(s) planifié(s) hors fenêtre de maintenance : reportés au prochain créneau"
        );
    }
    // Patchs automatiques restés en file plus de 24 h (hôte éteint) : annulés.
    sqlx::query(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?, error = 'hôte injoignable pendant 24 h'
         WHERE status = 'queued' AND trigger IN ('instant','schedule') AND created_at < ?",
    )
    .bind(db::now())
    .bind(db::fmt(now - Duration::hours(24)))
    .execute(&st.db)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct HostRow {
    id: String,
    name: String,
    group_id: Option<i64>,
    last_schedule_slot: Option<String>,
}

async fn evaluate_policies(st: &Shared) -> anyhow::Result<()> {
    let now = Utc::now();
    let hosts: Vec<HostRow> = sqlx::query_as(
        "SELECT id, name, group_id, last_schedule_slot FROM hosts WHERE status = 'active'",
    )
    .fetch_all(&st.db)
    .await?;

    for h in hosts {
        let p = policy::effective(&st.db, &h.id, h.group_id).await?;
        match p.mode.as_str() {
            "instant" => {
                containers::instant(st, &h.id, &h.name, &p).await?;
                portainer::instant(st, &h.id, &h.name, &p).await?;
                let pending = policy::relevant_pending(&st.db, &h.id, &p).await?;
                if pending == 0 {
                    continue;
                }
                // Pas de relance en boucle après un échec (une réussite depuis lève l'attente).
                let recent_fail: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM jobs
                     WHERE id = (SELECT MAX(id) FROM jobs WHERE host_id = ? AND kind = 'upgrade'
                                                            AND status IN ('success','failed'))
                       AND status = 'failed' AND finished_at > ?",
                )
                .bind(&h.id)
                .bind(db::fmt(
                    now - Duration::minutes(st.cfg.agents.retry_after_failure_minutes),
                ))
                .fetch_one(&st.db)
                .await?;
                // Un patch vient de réussir mais l'inventaire n'est pas encore remonté.
                let recent_ok: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM jobs j JOIN hosts h ON h.id = j.host_id
                     WHERE j.host_id = ? AND j.kind = 'upgrade' AND j.status = 'success'
                       AND (h.last_inventory_at IS NULL OR j.finished_at > h.last_inventory_at)",
                )
                .bind(&h.id)
                .fetch_one(&st.db)
                .await?;
                if recent_fail > 0 || recent_ok > 0 {
                    continue;
                }
                if policy::create_job(
                    st,
                    &h.id,
                    &p.job_kind(&policy::host_bans(&st.db, &h.id).await?),
                    "instant",
                    "system",
                )
                .await
                .is_ok()
                {
                    db::audit(
                        &st.db,
                        "system",
                        "patch.instant",
                        &h.name,
                        format!("{pending} MAJ en attente"),
                    )
                    .await;
                }
            }
            "scheduled" => {
                // Rattrapage limité à la fenêtre de maintenance.
                let Some(slot) = p.current_slot(now, SCHEDULE_WINDOW_MIN.min(p.window_minutes))
                else {
                    continue;
                };
                if h.last_schedule_slot.as_deref() == Some(slot.as_str()) {
                    continue;
                }
                sqlx::query("UPDATE hosts SET last_schedule_slot = ? WHERE id = ?")
                    .bind(&slot)
                    .bind(&h.id)
                    .execute(&st.db)
                    .await?;
                let kind = p.job_kind(&policy::host_bans(&st.db, &h.id).await?);
                let not_after = now + Duration::minutes(p.window_minutes);
                // Conteneurs d'abord : le patch du système peut finir par un redémarrage.
                containers::scheduled(st, &h.id, &h.name, &p, &slot, not_after).await?;
                portainer::scheduled(st, &h.id, &h.name, &p, not_after).await?;
                match policy::create_job_until(
                    st,
                    &h.id,
                    &kind,
                    "schedule",
                    "system",
                    Some(not_after),
                    None,
                )
                .await
                {
                    Ok(id) => {
                        db::audit(
                            &st.db,
                            "system",
                            "patch.schedule",
                            &h.name,
                            format!("créneau {slot} → job #{id}"),
                        )
                        .await
                    }
                    Err(e) => tracing::info!(host = %h.name, "créneau {slot} ignoré: {}", e.1),
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn cleanup(st: &Shared) -> anyhow::Result<()> {
    let now = Utc::now();
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
        .bind(db::now())
        .execute(&st.db)
        .await?;
    if st.cfg.web.session_idle_minutes > 0 {
        sqlx::query("DELETE FROM sessions WHERE last_used < ?")
            .bind(db::fmt(
                now - Duration::minutes(st.cfg.web.session_idle_minutes),
            ))
            .execute(&st.db)
            .await?;
    }
    st.guards.purge();
    sqlx::query("DELETE FROM oidc_states WHERE created_at < ?")
        .bind(db::fmt(now - Duration::minutes(15)))
        .execute(&st.db)
        .await?;
    let limit = db::fmt(now - Duration::days(st.cfg.log.history_days as i64));
    let j = sqlx::query("DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at < ?")
        .bind(&limit)
        .execute(&st.db)
        .await?;
    sqlx::query("DELETE FROM alerts WHERE resolved_at < ? AND muted = 0")
        .bind(&limit)
        .execute(&st.db)
        .await?;
    sqlx::query("DELETE FROM fleet_daily WHERE day < ?")
        .bind(&limit)
        .execute(&st.db)
        .await?;
    let a = sqlx::query("DELETE FROM audit_log WHERE ts < ?")
        .bind(&limit)
        .execute(&st.db)
        .await?;
    if j.rows_affected() + a.rows_affected() > 0 {
        tracing::info!(
            jobs = j.rows_affected(),
            audit = a.rows_affected(),
            "purge de l'historique"
        );
    }
    Ok(())
}
