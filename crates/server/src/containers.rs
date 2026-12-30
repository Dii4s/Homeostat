//! Conteneurs Docker des hosts : état relevé par l'agent, bannissements, jobs de mise à jour.

use crate::db::{self, Db};
use crate::policy::{self, Policy};
use crate::state::{ApiError, ApiResult, AppState};
use chrono::{DateTime, Duration, Utc};
use homeostat_common::{
    container_excluded, Container, ContainerState, DockerIssue, DockerReport, JobKind,
};
use serde_json::json;
use sqlx::{Sqlite, Transaction};
use std::collections::HashMap;

/// Mise à jour disponible et autorisée.
pub const PENDING: &str = "state = 'available' AND banned IS NULL AND portainer_id IS NULL";
/// Même chose, sans les versions qui n'ont pas démarré : celles-là attendent un clic.
const AUTOMATIC: &str =
    "state = 'available' AND banned IS NULL AND portainer_id IS NULL AND (rejected IS NULL OR rejected <> latest)";

/// Ce qui manque, en une phrase (alerte, notification).
pub fn issue_text(issue: DockerIssue) -> &'static str {
    match issue {
        DockerIssue::NotInstalled => "Docker introuvable sur cette machine",
        DockerIssue::Stopped => "Docker est installé mais son service ne répond pas",
        DockerIssue::Rootless => "Docker tourne sans root, sous le compte d'un utilisateur",
        DockerIssue::ComposeMissing => "Docker Compose introuvable (version 2 ou plus)",
        DockerIssue::Unknown => "Docker inutilisable",
    }
}

/// Enregistre le relevé d'un agent, si la gestion est toujours activée pour ce host.
pub async fn save(db: &Db, host_id: &str, r: &DockerReport) -> sqlx::Result<()> {
    let mut tx = crate::db::write(db).await?;
    let mut head = r.clone();
    head.containers.clear();
    let done = sqlx::query("UPDATE hosts SET docker_report = ? WHERE id = ? AND docker = 1")
        .bind(serde_json::to_string(&head).unwrap())
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    // Docker arrêté : la dernière liste connue n'est plus vraie, elle est retirée.
    if done.rows_affected() == 0 {
        return Ok(());
    }
    let rejected: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT name, rejected FROM containers WHERE host_id = ? AND rejected IS NOT NULL",
    )
    .bind(host_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    sqlx::query("DELETE FROM containers WHERE host_id = ? AND portainer_id IS NULL")
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    for c in &r.containers {
        // Un conteneur relevé par Portainer garde ce relevé : l'agent ne peut pas s'en charger.
        // Le refus tombe quand le conteneur est à jour ou qu'une autre version sort.
        let rejected = rejected.get(&c.name).filter(|d| match &c.latest {
            Some(l) => l == *d && c.state != ContainerState::UpToDate,
            None => true,
        });
        sqlx::query(
            "INSERT OR IGNORE INTO containers (host_id, name, image, project, service, running, version, state, current, latest, note, rejected, fault)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(host_id)
        .bind(&c.name)
        .bind(&c.image)
        .bind(&c.project)
        .bind(&c.service)
        .bind(c.running)
        .bind(&c.version)
        .bind(c.state.as_str())
        .bind(&c.current)
        .bind(&c.latest)
        .bind(&c.note)
        .bind(rejected)
        .bind(&c.fault)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// Prévient une fois quand Docker est attendu mais inutilisable (`host.docker_missing`).
pub async fn notify_issue(
    st: &AppState,
    host_id: &str,
    host: &str,
    r: &DockerReport,
) -> sqlx::Result<()> {
    if r.issue.is_some() && crate::maintenance::active(&st.db, host_id).await? {
        return Ok(());
    }
    let changed = sqlx::query(
        "UPDATE hosts SET docker_notified = ?1 WHERE id = ?2 AND docker = 1 AND docker_notified <> ?1",
    )
    .bind(r.issue.is_some())
    .bind(host_id)
    .execute(&st.db)
    .await?
    .rows_affected()
        > 0;
    if let (Some(issue), true) = (r.issue, changed) {
        let text = issue_text(issue);
        db::audit(&st.db, "system", "host.docker_missing", host, text).await;
        crate::notify::host_event(
            st,
            "host.docker_missing",
            host_id,
            host,
            &format!("🐳 Homeostat — {host} : {text}, ses conteneurs ne sont pas suivis"),
            json!({ "issue": issue, "checks": r.checks }),
        );
    }
    Ok(())
}

/// Active ou retire la gestion des conteneurs d'un host.
pub async fn set_enabled(db: &Db, host_id: &str, on: bool) -> sqlx::Result<bool> {
    let mut tx = crate::db::write(db).await?;
    let changed = sqlx::query(
        "UPDATE hosts SET docker = ?1, docker_report = NULL, docker_notified = 0 WHERE id = ?2 AND docker <> ?1",
    )
    .bind(on)
    .bind(host_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if changed && !on {
        sqlx::query("DELETE FROM containers WHERE host_id = ? AND portainer_id IS NULL")
            .bind(host_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE jobs SET status = 'cancelled', finished_at = ?, error = 'gestion des conteneurs désactivée'
             WHERE host_id = ? AND kind = 'containers' AND portainer_id IS NULL AND status = 'queued'",
        )
        .bind(db::now())
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// Conteneurs dont la nouvelle image n'a pas démarré.
pub async fn reject(db: &Db, host_id: &str, names: &[String]) -> sqlx::Result<()> {
    for n in names {
        sqlx::query("UPDATE containers SET rejected = latest WHERE host_id = ? AND name = ?")
            .bind(host_id)
            .bind(n)
            .execute(db)
            .await?;
    }
    Ok(())
}

/// Recalcule `containers.banned`, avec les motifs `docker:…` de la politique et du host.
pub async fn refresh_banned(
    tx: &mut Transaction<'_, Sqlite>,
    host_id: &str,
    exclusions: &[String],
    bans: &[String],
) -> sqlx::Result<()> {
    let rows: Vec<(String, String, Option<String>)> =
        sqlx::query_as("SELECT name, image, service FROM containers WHERE host_id = ?")
            .bind(host_id)
            .fetch_all(&mut **tx)
            .await?;
    for (name, image, service) in rows {
        let c = Container {
            name,
            image,
            service,
            ..Default::default()
        };
        let banned = container_excluded(&c, bans)
            .map(|p| format!("banni sur ce host : {p}"))
            .or_else(|| {
                container_excluded(&c, exclusions)
                    .map(|p| format!("exclusion de la politique : {p}"))
            });
        sqlx::query("UPDATE containers SET banned = ? WHERE host_id = ? AND name = ?")
            .bind(banned)
            .bind(host_id)
            .bind(&c.name)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn names(db: &Db, host_id: &str, filter: &'static str) -> sqlx::Result<Vec<String>> {
    // `filter` : toujours une constante de ce fichier.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT name FROM containers WHERE host_id = ? AND {filter} ORDER BY project, name"
    )))
    .bind(host_id)
    .fetch_all(db)
    .await
}

async fn job(db: &Db, host_id: &str, p: &Policy, only: Vec<String>) -> sqlx::Result<JobKind> {
    let mut exclusions = p.exclusion_list();
    exclusions.extend(policy::host_bans(db, host_id).await?);
    exclusions.retain(|e| e.to_lowercase().starts_with(homeostat_common::DOCKER_BAN));
    Ok(JobKind::Containers {
        only,
        exclusions,
        cleanup: p.autoremove,
    })
}

/// Job demandé depuis la console : une sélection, ou tout ce qui est en attente.
pub async fn manual(
    st: &AppState,
    host_id: &str,
    group_id: Option<i64>,
    only: &[String],
) -> ApiResult<JobKind> {
    let pending = names(&st.db, host_id, PENDING).await?;
    let only: Vec<String> = pending
        .into_iter()
        .filter(|n| only.is_empty() || only.contains(n))
        .collect();
    if only.is_empty() {
        return Err(ApiError::bad(
            "aucun conteneur à mettre à jour (déjà à jour, banni ou non géré)",
        ));
    }
    let p = policy::effective(&st.db, host_id, group_id).await?;
    Ok(job(&st.db, host_id, &p, only).await?)
}

/// Mode instantané. Jamais pendant un patch, un redémarrage ou une réparation : ils
/// peuvent arrêter Docker.
pub async fn instant(st: &AppState, host_id: &str, host: &str, p: &Policy) -> anyhow::Result<()> {
    if !p.containers {
        return Ok(());
    }
    let only = names(&st.db, host_id, AUTOMATIC).await?;
    if only.is_empty() || !idle(&st.db, host_id, st.cfg.agents.retry_after_failure_minutes).await? {
        return Ok(());
    }
    let n = only.len();
    let kind = job(&st.db, host_id, p, only).await?;
    if policy::create_job(st, host_id, &kind, "instant", "system")
        .await
        .is_ok()
    {
        let details = format!("{n} conteneur(s) à mettre à jour");
        db::audit(&st.db, "system", "containers.instant", host, details).await;
    }
    Ok(())
}

/// Rien d'autre en cours, dernier job pas en échec récent, et inventaire plus récent que le dernier job.
async fn idle(db: &Db, host_id: &str, retry_minutes: i64) -> sqlx::Result<bool> {
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE host_id = ?1 AND kind <> 'scan' AND status IN ('queued','sent','running'))
             OR EXISTS (SELECT 1 FROM jobs j JOIN hosts h ON h.id = j.host_id
                        WHERE j.id = (SELECT MAX(id) FROM jobs WHERE host_id = ?1 AND kind = 'containers' AND portainer_id IS NULL
                                                               AND status IN ('success','failed'))
                          AND (h.last_inventory_at IS NULL OR j.finished_at > h.last_inventory_at
                               OR (j.status = 'failed' AND j.finished_at > ?2)))
             OR EXISTS (SELECT 1 FROM hosts WHERE id = ?1 AND reboot_pending_since IS NOT NULL)",
    )
    .bind(host_id)
    .bind(db::fmt(Utc::now() - Duration::minutes(retry_minutes)))
    .fetch_one(db)
    .await?;
    Ok(!busy)
}

/// Mode planifié : au créneau, avant le patch du système.
pub async fn scheduled(
    st: &AppState,
    host_id: &str,
    host: &str,
    p: &Policy,
    slot: &str,
    not_after: DateTime<Utc>,
) -> anyhow::Result<()> {
    if !p.containers {
        return Ok(());
    }
    let only = names(&st.db, host_id, AUTOMATIC).await?;
    if only.is_empty() {
        return Ok(());
    }
    let kind = job(&st.db, host_id, p, only).await?;
    match policy::create_job_until(
        st,
        host_id,
        &kind,
        "schedule",
        "system",
        Some(not_after),
        None,
    )
    .await
    {
        Ok(id) => {
            let details = format!("créneau {slot} → job #{id}");
            db::audit(&st.db, "system", "containers.schedule", host, details).await
        }
        Err(e) => tracing::info!(host, "conteneurs, créneau {slot} ignoré : {}", e.1),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_db;

    fn report(current: &str, latest: &str) -> DockerReport {
        DockerReport {
            containers: vec![Container {
                name: "site-web-1".into(),
                image: "nginx:1.29".into(),
                service: Some("web".into()),
                running: true,
                state: if current == latest {
                    ContainerState::UpToDate
                } else {
                    ContainerState::Available
                },
                current: Some(current.into()),
                latest: Some(latest.into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn rejected_version_waits_for_a_click() {
        let db = test_db::new("containers-reject").await;
        // Gestion désactivée : un relevé en retard est ignoré.
        save(&db, "h1", &report("a", "b")).await.unwrap();
        assert!(names(&db, "h1", PENDING).await.unwrap().is_empty());

        assert!(set_enabled(&db, "h1", true).await.unwrap());
        assert!(!set_enabled(&db, "h1", true).await.unwrap());
        save(&db, "h1", &report("a", "b")).await.unwrap();
        assert_eq!(names(&db, "h1", AUTOMATIC).await.unwrap(), ["site-web-1"]);
        reject(&db, "h1", &["site-web-1".into()]).await.unwrap();
        save(&db, "h1", &report("a", "b")).await.unwrap();
        assert!(names(&db, "h1", AUTOMATIC).await.unwrap().is_empty());
        assert_eq!(names(&db, "h1", PENDING).await.unwrap(), ["site-web-1"]);
        // Version suivante : de nouveau automatique.
        save(&db, "h1", &report("a", "c")).await.unwrap();
        assert_eq!(names(&db, "h1", AUTOMATIC).await.unwrap(), ["site-web-1"]);

        // Désactivée : plus aucune trace.
        set_enabled(&db, "h1", false).await.unwrap();
        assert!(names(&db, "h1", "1 = 1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn docker_bans_only_touch_containers() {
        let db = test_db::new("containers-bans").await;
        set_enabled(&db, "h1", true).await.unwrap();
        save(&db, "h1", &report("a", "b")).await.unwrap();
        let ban = |p: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query("DELETE FROM host_bans")
                    .execute(&db)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO host_bans (host_id, pattern, note, created_by, created_at) VALUES ('h1', ?, '', 'a', '')")
                    .bind(p)
                    .execute(&db)
                    .await
                    .unwrap();
                policy::refresh_banned(&db, "h1", None).await.unwrap();
                names(&db, "h1", PENDING).await.unwrap().is_empty()
            }
        };
        assert!(!ban("nginx*").await);
        assert!(ban("docker:nginx*").await);
        assert!(ban("docker:web").await);
    }

    #[tokio::test]
    async fn instant_waits_for_other_jobs() {
        let db = test_db::new("containers-idle").await;
        assert!(idle(&db, "h1", 60).await.unwrap());
        let j = test_db::job(&db, "running", "manual", None).await;
        assert!(!idle(&db, "h1", 60).await.unwrap());
        sqlx::query(
            "UPDATE jobs SET status = 'success', finished_at = '2026-01-01T00:00:00Z' WHERE id = ?",
        )
        .bind(j)
        .execute(&db)
        .await
        .unwrap();
        assert!(idle(&db, "h1", 60).await.unwrap());

        // Un échec récent fait attendre, sauf si une mise à jour a réussi depuis.
        sqlx::query("UPDATE hosts SET last_inventory_at = '2999-01-01T00:00:00Z' WHERE id = 'h1'")
            .execute(&db)
            .await
            .unwrap();
        for (status, expected) in [("failed", false), ("cancelled", false), ("success", true)] {
            let j = test_db::job(&db, status, "manual", None).await;
            sqlx::query("UPDATE jobs SET kind = 'containers', finished_at = ? WHERE id = ?")
                .bind(db::now())
                .bind(j)
                .execute(&db)
                .await
                .unwrap();
            assert_eq!(idle(&db, "h1", 60).await.unwrap(), expected, "{status}");
        }
    }
}
