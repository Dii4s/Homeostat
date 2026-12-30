//! Alertes de la console : déduites de l'état de chaque host, ouvertes une seule fois par
//! problème et résolues d'elles-mêmes quand il disparaît. Les notifications (webhook)
//! sont indépendantes, voir `health.rs` et `notify.rs`.

use crate::db::{self, Db};
use crate::state::AppState;
use crate::web::api::{self, HostRow};
use chrono::Utc;

/// Problème constaté sur un host.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub kind: &'static str,
    pub critical: bool,
    /// Identifie l'occurrence : une alerte résolue à la main n'est pas rouverte tant que
    /// la même occurrence dure.
    pub key: String,
    pub message: String,
    pub job_id: Option<i64>,
    pub since: Option<String>,
}

const OFFLINE: &str = "offline";

pub fn problems(h: &HostRow) -> Vec<Problem> {
    let mut v = vec![];
    if h.status != "active" {
        return v;
    }
    let offline = h.state == "offline";
    if h.reboot_late {
        v.push(Problem {
            kind: "reboot_timeout",
            critical: true,
            key: h.reboot_pending_since.clone().unwrap_or_default(),
            message: if offline {
                "Pas revenue après le redémarrage".into()
            } else {
                "Joignable, mais n'a pas redémarré".into()
            },
            job_id: h.reboot_job_id,
            since: h.reboot_pending_since.clone(),
        });
    } else if offline && h.reboot_pending_since.is_none() {
        // Un redémarrage lancé par Homeostat explique l'absence, jusqu'au délai ci-dessus.
        v.push(Problem {
            kind: OFFLINE,
            critical: false,
            key: h.last_seen.clone().unwrap_or_default(),
            message: "Hors ligne".into(),
            job_id: None,
            since: h.last_seen.clone(),
        });
    }
    if h.last_patch_status.as_deref() == Some("failed") {
        let id = h.last_patch_id.unwrap_or_default();
        v.push(Problem {
            kind: "patch_failed",
            critical: true,
            key: id.to_string(),
            message: format!(
                "Patch #{id} en échec : {}",
                h.last_patch_error.as_deref().unwrap_or("voir le journal")
            ),
            job_id: h.last_patch_id,
            since: h.last_patch_at.clone(),
        });
    }
    if h.check_failed() {
        let id = h.last_check_id.unwrap_or_default();
        v.push(Problem {
            kind: "check_failed",
            critical: true,
            key: id.to_string(),
            message: format!(
                "Vérification #{id} en échec : {}",
                h.last_check_error.as_deref().unwrap_or("voir le journal")
            ),
            job_id: h.last_check_id,
            since: h.last_check_at.clone(),
        });
    }
    if let Some(b) = h.bad_disks() {
        v.push(Problem {
            kind: "disk_failing",
            critical: b.critical,
            key: b.key,
            message: b.message,
            job_id: None,
            since: None,
        });
    }
    if let Some((s, message)) = h.support.as_ref().and_then(|s| Some((s, s.warning()?))) {
        v.push(Problem {
            kind: "support",
            critical: false,
            // La fin passée est une autre occurrence que son approche.
            key: format!("{} {}", s.state, s.end),
            message,
            job_id: None,
            since: None,
        });
    }
    if let Some(e) = &h.update_error {
        v.push(Problem {
            kind: "updates_unavailable",
            critical: false,
            key: h.update_error_since.clone().unwrap_or_default(),
            message: format!("Liste des mises à jour non rafraîchie : {e}"),
            job_id: None,
            since: h.update_error_since.clone(),
        });
    }
    if !h.disk_alerts.is_empty() {
        v.push(Problem {
            kind: "disk_low",
            critical: false,
            // Les montages, pas la place restante, qui change à chaque inventaire.
            key: h
                .disk_alerts
                .iter()
                .filter_map(|a| a.split(" : ").next())
                .collect::<Vec<_>>()
                .join(","),
            message: format!("Disque presque plein : {}", h.disk_alerts.join(" ; ")),
            job_id: None,
            since: None,
        });
    }
    let units: Vec<String> = serde_json::from_str(&h.failed_units).unwrap_or_default();
    if !units.is_empty() {
        v.push(Problem {
            kind: "failed_units",
            critical: false,
            key: units.join(","),
            message: format!(
                "{} en échec : {}",
                if units.len() > 1 {
                    "Services"
                } else {
                    "Service"
                },
                units.join(", ")
            ),
            job_id: None,
            since: None,
        });
    }
    if let Some(issue) = h.docker_issue {
        v.push(Problem {
            kind: "docker_missing",
            critical: false,
            key: format!("{issue:?}"),
            message: format!(
                "{} : conteneurs non suivis",
                crate::containers::issue_text(issue)
            ),
            job_id: None,
            since: None,
        });
    }
    if let Some(faults) = &h.container_faults {
        v.push(Problem {
            kind: "container_fault",
            critical: true,
            key: faults.clone(),
            message: faults.replace('\n', " ; "),
            job_id: None,
            since: None,
        });
    }
    // Un échec sans suite à donner (conteneur banni ou mis à jour depuis) n'est plus un problème.
    let stopped = h.broken_containers > 0;
    if h.last_containers_status.as_deref() == Some("failed")
        && (stopped || h.pending_containers > 0)
    {
        let id = h.last_containers_id.unwrap_or_default();
        v.push(Problem {
            kind: "containers_failed",
            critical: stopped,
            key: id.to_string(),
            message: format!(
                "Mise à jour des conteneurs #{id} en échec : {}",
                h.last_containers_error
                    .as_deref()
                    .unwrap_or("voir le journal")
            ),
            job_id: h.last_containers_id,
            since: h.last_containers_at.clone(),
        });
    }
    v
}

/// Aligne les alertes d'un host sur ses problèmes actuels. `presence_known` : `false`
/// juste après le démarrage du serveur, quand les agents n'ont pas encore rappelé.
/// `quiet` : mode maintenance, aucune nouvelle alerte.
pub async fn reconcile(
    db: &Db,
    host_id: &str,
    problems: &[Problem],
    presence_known: bool,
    quiet: bool,
) -> sqlx::Result<()> {
    let now = db::now();
    let mut tx = crate::db::write(db).await?;
    let known: Vec<(i64, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, kind, key, message, resolved_at FROM alerts
         WHERE host_id = ? AND (resolved_at IS NULL OR muted = 1)",
    )
    .bind(host_id)
    .fetch_all(&mut *tx)
    .await?;
    for p in problems {
        if p.kind == OFFLINE && !presence_known {
            continue;
        }
        let severity = if p.critical { "critical" } else { "warning" };
        let open = known.iter().find(|k| k.1 == p.kind && k.4.is_none());
        if let Some((id, _, key, message, _)) = open {
            if *key != p.key || *message != p.message {
                sqlx::query(
                    "UPDATE alerts SET severity = ?, key = ?, message = ?, job_id = ? WHERE id = ?",
                )
                .bind(severity)
                .bind(&p.key)
                .bind(&p.message)
                .bind(p.job_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
        } else if !quiet && !known.iter().any(|k| k.1 == p.kind && k.2 == p.key) {
            sqlx::query(
                "INSERT OR IGNORE INTO alerts (host_id, kind, severity, key, message, job_id, opened_at)
                 VALUES (?,?,?,?,?,?,?)",
            )
            .bind(host_id)
            .bind(p.kind)
            .bind(severity)
            .bind(&p.key)
            .bind(&p.message)
            .bind(p.job_id)
            .bind(p.since.as_ref().unwrap_or(&now))
            .execute(&mut *tx)
            .await?;
        }
    }
    for (id, kind, ..) in &known {
        if problems.iter().any(|p| p.kind == kind) || (kind == OFFLINE && !presence_known) {
            continue;
        }
        sqlx::query(
            "UPDATE alerts SET resolved_at = COALESCE(resolved_at, ?), muted = 0 WHERE id = ?",
        )
        .bind(&now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

fn presence_known(st: &AppState) -> bool {
    (Utc::now() - st.started_at).num_seconds() >= st.cfg.agents.offline_after_secs
}

/// Après un inventaire ou un résultat de job. Une erreur ici ne doit pas les faire échouer.
pub async fn check_host(st: &AppState, host_id: &str) {
    let _one = st.alerts_lock.lock().await;
    let r = match api::load_host(st, host_id).await {
        Ok(h) => {
            reconcile(
                &st.db,
                host_id,
                &problems(&h),
                presence_known(st),
                h.maintenance_until.is_some(),
            )
            .await
        }
        Err(e) => {
            tracing::warn!(host_id, "alertes : {}", e.1);
            return;
        }
    };
    if let Err(e) = r {
        tracing::warn!(host_id, "alertes : {e}");
    }
}

/// Tâche périodique : alertes de tout le parc et relevé du jour pour la courbe du dashboard.
pub async fn check_fleet(st: &AppState) -> sqlx::Result<()> {
    let one = st.alerts_lock.lock().await;
    let hosts = api::load_hosts(st).await?;
    for h in &hosts {
        reconcile(
            &st.db,
            &h.id,
            &problems(h),
            presence_known(st),
            h.maintenance_until.is_some(),
        )
        .await?;
    }
    drop(one);
    crate::support::notify(st, &hosts).await?;
    if hosts.iter().any(|h| h.last_inventory_at.is_some()) {
        sqlx::query(
            "INSERT OR REPLACE INTO fleet_daily (day, hosts, pending, security) VALUES (?,?,?,?)",
        )
        .bind(&db::now()[..10])
        .bind(hosts.len() as i64)
        .bind(hosts.iter().map(|h| h.pending_updates).sum::<i64>())
        .bind(hosts.iter().map(|h| h.security_updates).sum::<i64>())
        .execute(&st.db)
        .await?;
    }
    Ok(())
}

/// Résolution à la main. `None` : alerte inconnue ou déjà résolue ; sinon (host, message).
pub async fn resolve(db: &Db, id: i64, by: &str) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(
        "UPDATE alerts SET resolved_at = ?, resolved_by = ?, muted = 1 WHERE id = ? AND resolved_at IS NULL
         RETURNING (SELECT name FROM hosts WHERE hosts.id = alerts.host_id), message",
    )
    .bind(db::now())
    .bind(by)
    .bind(id)
    .fetch_optional(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(kind: &'static str, key: &str) -> Problem {
        Problem {
            kind,
            critical: false,
            key: key.into(),
            message: format!("{kind} {key}"),
            job_id: None,
            since: None,
        }
    }

    async fn list(db: &Db) -> Vec<(i64, String, bool, Option<String>)> {
        sqlx::query_as(
            "SELECT id, message, resolved_at IS NULL, resolved_by FROM alerts ORDER BY id",
        )
        .fetch_all(db)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn opens_once_and_resolves_itself() {
        let db = crate::policy::test_db::new("alerts-auto").await;
        let low = [p("disk_low", "/boot")];
        reconcile(&db, "h1", &low, true, false).await.unwrap();
        reconcile(&db, "h1", &low, true, false).await.unwrap();
        // Même alerte, dont le texte suit l'état.
        reconcile(&db, "h1", &[p("disk_low", "/boot,/var")], true, false)
            .await
            .unwrap();
        let l = list(&db).await;
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].1.as_str(), l[0].2), ("disk_low /boot,/var", true));
        reconcile(&db, "h1", &[], true, false).await.unwrap();
        assert!(!list(&db).await[0].2);
        // Le problème revient : nouvelle alerte, l'ancienne reste dans l'historique.
        reconcile(&db, "h1", &low, true, false).await.unwrap();
        assert_eq!(list(&db).await.len(), 2);
    }

    #[tokio::test]
    async fn manual_resolution_holds_for_the_same_occurrence() {
        let db = crate::policy::test_db::new("alerts-manual").await;
        let failed = [p("patch_failed", "12")];
        reconcile(&db, "h1", &failed, true, false).await.unwrap();
        let r = resolve(&db, 1, "admin").await.unwrap();
        assert_eq!(r, Some(("h1".into(), "patch_failed 12".into())));
        assert_eq!(resolve(&db, 1, "admin").await.unwrap(), None);
        reconcile(&db, "h1", &failed, true, false).await.unwrap();
        assert_eq!(list(&db).await.len(), 1, "pas rouverte pour le même job");
        reconcile(&db, "h1", &[p("patch_failed", "13")], true, false)
            .await
            .unwrap();
        assert!(list(&db).await[1].2, "nouvel échec : nouvelle alerte");

        // Résolue à la main, puis le problème disparaît et revient à l'identique.
        let low = [p("disk_low", "/")];
        reconcile(&db, "h1", &low, true, false).await.unwrap();
        resolve(&db, 3, "admin").await.unwrap();
        reconcile(&db, "h1", &[], true, false).await.unwrap();
        reconcile(&db, "h1", &low, true, false).await.unwrap();
        let l = list(&db).await;
        assert_eq!(l.len(), 4);
        assert_eq!(l[2].3.as_deref(), Some("admin"));
        assert!(l[3].2);
    }

    #[tokio::test]
    async fn restart_of_the_server_does_not_touch_presence() {
        let db = crate::policy::test_db::new("alerts-presence").await;
        let off = [p("offline", "t")];
        reconcile(&db, "h1", &off, false, false).await.unwrap();
        assert!(list(&db).await.is_empty());
        reconcile(&db, "h1", &off, true, false).await.unwrap();
        reconcile(&db, "h1", &[], false, false).await.unwrap();
        assert!(list(&db).await[0].2);
        reconcile(&db, "h1", &[], true, false).await.unwrap();
        assert!(!list(&db).await[0].2);
    }

    #[tokio::test]
    async fn maintenance_opens_nothing_and_still_closes() {
        let db = crate::policy::test_db::new("alerts-maintenance").await;
        let (low, off) = (p("disk_low", "/"), p("offline", "t"));
        let one = std::slice::from_ref(&low);
        reconcile(&db, "h1", one, true, false).await.unwrap();
        let both = [low, off.clone()];
        reconcile(&db, "h1", &both, true, true).await.unwrap();
        assert_eq!(list(&db).await.len(), 1, "rien de nouveau");
        reconcile(&db, "h1", std::slice::from_ref(&off), true, true)
            .await
            .unwrap();
        assert!(!list(&db).await[0].2, "le problème réglé se ferme");
        // Maintenance finie, machine toujours absente : l'alerte s'ouvre.
        reconcile(&db, "h1", &[off], true, false).await.unwrap();
        assert!(list(&db).await[1].2);
    }
}
