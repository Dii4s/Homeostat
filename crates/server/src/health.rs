//! Surveillance des hosts : présence (hors ligne / de retour), espace disque et
//! vérification après redémarrage.

use crate::config::AgentsSection;
use crate::db;
use crate::db::Db;
use crate::state::AppState;
use chrono::{DateTime, Duration, Utc};
use homeostat_common::{DiskUsage, Inventory, JobKind};
use serde_json::json;

const MIB: u64 = 1024 * 1024;

fn fmt_size(b: u64) -> String {
    if b >= 10 * 1024 * MIB {
        format!("{:.0} Gio", b as f64 / (1024 * MIB) as f64)
    } else if b >= 1024 * MIB {
        format!("{:.1} Gio", b as f64 / (1024 * MIB) as f64)
    } else {
        format!("{} Mio", b / MIB)
    }
}

/// Systèmes de fichiers sous le seuil d'espace libre (`os` : `debian` | `windows`).
pub fn disk_alerts(cfg: &AgentsSection, os: &str, disks: &[DiskUsage]) -> Vec<String> {
    disks
        .iter()
        .filter_map(|d| {
            let min_mb = if os == "windows" {
                cfg.windows_min_free_mb
            } else if d.mount.starts_with("/boot") {
                cfg.boot_min_free_mb
            } else {
                cfg.disk_min_free_mb
            };
            (d.free_bytes < min_mb * MIB).then(|| {
                format!(
                    "{} : {} libres sur {} (minimum {})",
                    d.mount,
                    fmt_size(d.free_bytes),
                    fmt_size(d.total_bytes),
                    fmt_size(min_mb * MIB)
                )
            })
        })
        .collect()
}

/// Après un inventaire : notifie une fois le passage sous le seuil (`host.disk_low`),
/// et réarme la notification quand l'espace redevient suffisant.
pub async fn check_disks(
    st: &AppState,
    host_id: &str,
    host_name: &str,
    disks: &[DiskUsage],
) -> sqlx::Result<()> {
    if disks.is_empty() {
        return Ok(()); // agent antérieur : pas de relevé
    }
    let (os,): (String,) = sqlx::query_as("SELECT os FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_one(&st.db)
        .await?;
    let alerts = disk_alerts(&st.cfg.agents, &os, disks);
    if alerts.is_empty() {
        sqlx::query("UPDATE hosts SET disk_low_notified = 0 WHERE id = ?")
            .bind(host_id)
            .execute(&st.db)
            .await?;
        return Ok(());
    }
    // En maintenance, rien n'est noté : le premier inventaire d'après préviendra si besoin.
    if crate::maintenance::active(&st.db, host_id).await? {
        return Ok(());
    }
    let r = sqlx::query(
        "UPDATE hosts SET disk_low_notified = 1 WHERE id = ? AND disk_low_notified = 0",
    )
    .bind(host_id)
    .execute(&st.db)
    .await?;
    if r.rows_affected() > 0 {
        let msg = alerts.join(" ; ");
        db::audit(&st.db, "system", "host.disk_low", host_name, &msg).await;
        crate::notify::host_event(
            st,
            "host.disk_low",
            host_id,
            host_name,
            &format!("💾 Homeostat — {host_name} : disque presque plein — {msg}"),
            json!({ "alerts": alerts }),
        );
    }
    Ok(())
}

/// Passage hors ligne (`host.offline`) et retour (`host.online`), une fois chacun.
pub async fn check_presence(st: &AppState) -> anyhow::Result<()> {
    let now = Utc::now();
    let limit = st.cfg.agents.offline_after_secs;
    // Juste après le démarrage du serveur, les agents n'ont pas encore eu le temps de rappeler.
    if (now - st.started_at).num_seconds() < limit {
        return Ok(());
    }
    let rows: Vec<(String, String, String, i64)> =
        sqlx::query_as("SELECT id, name, last_seen, offline_notified FROM hosts WHERE status = 'active' AND last_seen IS NOT NULL")
            .fetch_all(&st.db)
            .await?;
    for (id, name, last_seen, notified) in rows {
        let Some(seen) = db::parse(&last_seen) else {
            continue;
        };
        let online = (now - seen).num_seconds() < limit;
        if !online && notified == 0 {
            if crate::maintenance::active(&st.db, &id).await? {
                continue;
            }
            let r = sqlx::query(
                "UPDATE hosts SET offline_notified = 1 WHERE id = ? AND offline_notified = 0",
            )
            .bind(&id)
            .execute(&st.db)
            .await?;
            if r.rows_affected() > 0 {
                db::audit(
                    &st.db,
                    "system",
                    "host.offline",
                    &name,
                    format!("dernier contact {last_seen}"),
                )
                .await;
                crate::notify::host_event(
                    st,
                    "host.offline",
                    &id,
                    &name,
                    &format!("🔌 Homeostat — {name} hors ligne (dernier contact {last_seen})"),
                    json!({ "last_seen": last_seen }),
                );
            }
        } else if online && notified != 0 {
            let r = sqlx::query(
                "UPDATE hosts SET offline_notified = 0 WHERE id = ? AND offline_notified = 1",
            )
            .bind(&id)
            .execute(&st.db)
            .await?;
            if r.rows_affected() > 0 {
                db::audit(
                    &st.db,
                    "system",
                    "host.online",
                    &name,
                    "de nouveau en ligne",
                )
                .await;
                crate::notify::host_event(
                    st,
                    "host.online",
                    &id,
                    &name,
                    &format!("🟢 Homeostat — {name} de nouveau en ligne"),
                    json!({}),
                );
            }
        }
    }
    Ok(())
}

/// Services Windows en échec par nature : `MapsBroker` (cartes hors connexion), à démarrage
/// automatique différé, s'arrête sur « non pris en charge » dès qu'il n'a rien à faire.
const HARMLESS_UNITS: [&str; 1] = ["MapsBroker"];

/// Services en échec à signaler : ni anodins, ni ignorés sur ce host.
pub fn reported_units(units: &[String], ignored: &[String]) -> Vec<String> {
    units
        .iter()
        .filter(|u| {
            !HARMLESS_UNITS
                .iter()
                .copied()
                .chain(ignored.iter().map(String::as_str))
                .any(|i| i.eq_ignore_ascii_case(u))
        })
        .cloned()
        .collect()
}

/// `reboot_late_notified` : rien encore, scan de contrôle demandé, alerte envoyée.
const LATE_NONE: i64 = 0;
const LATE_SCAN: i64 = 1;
pub const LATE_ALERTED: i64 = 2;

/// Un job vient de programmer un redémarrage : la machine est attendue. On retient son
/// heure de démarrage et ses services déjà en échec, pour comparer à son retour.
/// Sans heure de démarrage connue (agent antérieur à 0.1.3), rien n'est vérifiable.
pub async fn watch_reboot(
    db: &Db,
    host_id: &str,
    job_id: i64,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE hosts SET reboot_pending_since = ?, reboot_job_id = ?, reboot_prev_boot = boot_time,
         reboot_prev_failed = failed_units, reboot_late_notified = 0
         WHERE id = ? AND boot_time IS NOT NULL",
    )
    .bind(db::fmt(now))
    .bind(job_id)
    .bind(host_id)
    .execute(db)
    .await?;
    Ok(())
}

/// Bilan d'un redémarrage vérifié.
#[derive(Debug, PartialEq)]
pub struct RebootReturn {
    pub job_id: Option<i64>,
    pub minutes: i64,
    /// Services en échec après le redémarrage.
    pub failed: Vec<String>,
    /// Ceux qui ne l'étaient pas avant.
    pub new_failed: Vec<String>,
    /// L'alerte « pas revenue » avait été envoyée.
    pub was_late: bool,
}

type PendingReboot = (
    Option<String>,
    Option<String>,
    Option<i64>,
    String,
    i64,
    String,
);

/// Si la machine était attendue et qu'elle a bien redémarré (heure de démarrage
/// différente, comparée à la précédente donc insensible à l'écart d'horloge avec le
/// serveur), clôt l'attente et enregistre le contrôle sur le host et dans le job.
pub async fn record_return(
    db: &Db,
    host_id: &str,
    inv: &Inventory,
    now: DateTime<Utc>,
) -> sqlx::Result<Option<RebootReturn>> {
    let Some(boot) = inv.boot_time else {
        return Ok(None);
    };
    let (since, prev, job_id, prev_failed, late, ignored): PendingReboot = sqlx::query_as(
        "SELECT reboot_pending_since, reboot_prev_boot, reboot_job_id, reboot_prev_failed, reboot_late_notified, ignored_units
         FROM hosts WHERE id = ?",
    )
    .bind(host_id)
    .fetch_one(db)
    .await?;
    let (Some(since), Some(prev)) = (
        since.as_deref().and_then(db::parse),
        prev.as_deref().and_then(db::parse),
    ) else {
        return Ok(None);
    };
    // Tolérance : l'heure de démarrage bouge de quelques secondes quand NTP recale l'horloge.
    if (boot - prev).num_seconds() <= 30 {
        return Ok(None);
    }
    let before: Vec<String> = serde_json::from_str(&prev_failed).unwrap_or_default();
    let failed = reported_units(
        &inv.failed_units,
        &serde_json::from_str::<Vec<String>>(&ignored).unwrap_or_default(),
    );
    let r = RebootReturn {
        job_id,
        minutes: (now - since).num_minutes().max(0),
        new_failed: failed
            .iter()
            .filter(|u| !before.contains(u))
            .cloned()
            .collect(),
        failed,
        was_late: late == LATE_ALERTED,
    };
    let check = json!({
        "at": db::fmt(now), "job_id": job_id, "boot_time": db::fmt(boot), "minutes": r.minutes,
        "kernel": inv.os_info.kernel, "failed_units": r.failed, "new_failed_units": r.new_failed,
    });
    let done = sqlx::query(
        "UPDATE hosts SET reboot_pending_since = NULL, reboot_late_notified = 0, reboot_check = ?
         WHERE id = ? AND reboot_pending_since IS NOT NULL",
    )
    .bind(check.to_string())
    .bind(host_id)
    .execute(db)
    .await?;
    if done.rows_affected() == 0 {
        return Ok(None);
    }
    let units = if r.failed.is_empty() {
        "aucun".to_string()
    } else {
        r.failed
            .iter()
            .map(|u| {
                if before.contains(u) {
                    format!("{u} (déjà en échec avant)")
                } else {
                    u.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    sqlx::query("UPDATE jobs SET output = COALESCE(output, '') || ? WHERE id = ? AND host_id = ?")
        .bind(format!(
            "\n=== Vérification après redémarrage ===\nMachine revenue et contrôlée en {} min (noyau {}).\nServices en échec : {units}\n",
            r.minutes,
            inv.os_info.kernel,
        ))
        .bind(job_id)
        .bind(host_id)
        .execute(db)
        .await?;
    Ok(Some(r))
}

/// Après un inventaire : contrôle du retour d'un redémarrage, alerte si des services
/// sont tombés (`host.reboot_failed_units`) ou si le retour est tardif (`host.rebooted`).
pub async fn check_reboot(
    st: &AppState,
    host_id: &str,
    name: &str,
    inv: &Inventory,
) -> sqlx::Result<()> {
    let Some(r) = record_return(&st.db, host_id, inv, Utc::now()).await? else {
        return Ok(());
    };
    crate::hooks::check_after(st, host_id).await?;
    db::audit(
        &st.db,
        "system",
        "host.rebooted",
        name,
        format!(
            "revenue en {} min, {} service(s) en échec {}",
            r.minutes,
            r.failed.len(),
            r.failed.join(", ")
        ),
    )
    .await;
    let extra = json!({ "job_id": r.job_id, "minutes": r.minutes, "failed_units": r.failed });
    if !r.new_failed.is_empty() && !crate::maintenance::active(&st.db, host_id).await? {
        crate::notify::host_event(
            st,
            "host.reboot_failed_units",
            host_id,
            name,
            &format!(
                "⚠️ Homeostat — {name} : service(s) en échec après le redémarrage : {}",
                r.new_failed.join(", ")
            ),
            extra,
        );
    } else if r.was_late {
        crate::notify::host_event(
            st,
            "host.rebooted",
            host_id,
            name,
            &format!(
                "🟢 Homeostat — {name} revenue {} min après le redémarrage",
                r.minutes
            ),
            extra,
        );
    }
    Ok(())
}

/// Suite à donner à un redémarrage en attente.
#[derive(Debug, PartialEq)]
enum Late {
    Wait,
    /// Machine joignable : redemander un inventaire avant de conclure.
    Rescan,
    Alert,
}

fn late_step(minutes: i64, timeout: i64, online: bool, notified: i64) -> Late {
    match notified {
        LATE_NONE if minutes >= timeout && online => Late::Rescan,
        LATE_NONE if minutes >= timeout => Late::Alert,
        // 10 min pour que le scan de contrôle réponde ; si la machine tombe, alerte aussitôt.
        LATE_SCAN if minutes >= timeout + 10 || !online => Late::Alert,
        _ => Late::Wait,
    }
}

/// Machines pas revenues dans le délai après un redémarrage (`host.reboot_timeout`).
pub async fn check_late_reboots(st: &AppState) -> anyhow::Result<()> {
    let now = Utc::now();
    let offline_after = st.cfg.agents.offline_after_secs;
    // Serveur tout juste démarré : laisser aux agents le temps de rappeler.
    if now - st.started_at < Duration::seconds(offline_after) {
        return Ok(());
    }
    let timeout = st.cfg.agents.reboot_timeout_minutes.max(1);
    let rows: Vec<(String, String, String, Option<String>, Option<i64>, i64)> = sqlx::query_as(
        "SELECT id, name, reboot_pending_since, last_seen, reboot_job_id, reboot_late_notified FROM hosts
         WHERE status = 'active' AND reboot_pending_since IS NOT NULL AND reboot_late_notified < 2
           AND COALESCE(maintenance_until, '') <= ?",
    )
    .bind(db::fmt(now))
    .fetch_all(&st.db)
    .await?;
    for (id, name, since, last_seen, job_id, notified) in rows {
        let Some(since) = db::parse(&since) else {
            continue;
        };
        let minutes = (now - since).num_minutes();
        let online = last_seen
            .as_deref()
            .and_then(db::parse)
            .is_some_and(|t| (now - t).num_seconds() < offline_after);
        let step = late_step(minutes, timeout, online, notified);
        let next = match step {
            Late::Wait => continue,
            Late::Rescan => LATE_SCAN,
            Late::Alert => LATE_ALERTED,
        };
        let r = sqlx::query(
            "UPDATE hosts SET reboot_late_notified = ? WHERE id = ? AND reboot_late_notified = ?
             AND reboot_pending_since IS NOT NULL",
        )
        .bind(next)
        .bind(&id)
        .bind(notified)
        .execute(&st.db)
        .await?;
        if r.rows_affected() == 0 {
            continue; // revenue entre-temps
        }
        if step == Late::Rescan {
            // Un scan déjà actif convient aussi : l'erreur « doublon » est sans importance.
            let _ = crate::policy::create_job(st, &id, &JobKind::Scan, "system", "system").await;
            continue;
        }
        let text = if online {
            format!("joignable mais n'a pas redémarré, {minutes} min après la demande")
        } else {
            format!("pas revenue {minutes} min après le redémarrage")
        };
        db::audit(&st.db, "system", "host.reboot_timeout", &name, &text).await;
        crate::notify::host_event(
            st,
            "host.reboot_timeout",
            &id,
            &name,
            &format!("🚨 Homeostat — {name} : {text}"),
            json!({ "job_id": job_id, "minutes": minutes, "online": online }),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Point 10 : seuils par point de montage et par OS.
    #[test]
    fn disk_thresholds() {
        let cfg = AgentsSection::default();
        let d = |m: &str, free_mb: u64| DiskUsage {
            mount: m.into(),
            total_bytes: 20 * 1024 * MIB,
            free_bytes: free_mb * MIB,
        };
        let disks = [d("/", 5000), d("/boot", 150), d("/var", 900)];
        let a = disk_alerts(&cfg, "debian", &disks);
        assert_eq!(a.len(), 2, "{a:?}");
        assert!(
            a[0].starts_with("/boot : 150 Mio libres sur 20 Gio (minimum 200 Mio)"),
            "{a:?}"
        );
        assert!(a[1].starts_with("/var : 900 Mio"));
        assert!(disk_alerts(&cfg, "debian", &[d("/boot", 300), d("/", 2048)]).is_empty());
        // Windows : 10 Gio par défaut.
        assert_eq!(disk_alerts(&cfg, "windows", &[d("C:", 5000)]).len(), 1);
        assert!(disk_alerts(&cfg, "windows", &[d("C:", 12000)]).is_empty());
    }

    fn inv(boot: &str, failed: &[&str]) -> Inventory {
        serde_json::from_value(json!({
            "hostname": "h1", "os": "debian", "os_info": {"name": "Debian", "version": "13", "kernel": "6.12.1", "arch": "x86_64"},
            "ip_addresses": [], "packages": [], "updates": [], "reboot_required": false,
            "agent_version": "0.1.3", "collected_at": boot, "warnings": [],
            "boot_time": boot, "failed_units": failed,
        }))
        .unwrap()
    }

    /// Vérification après redémarrage : l'inventaire d'avant le redémarrage ne compte pas,
    /// seuls les services tombés depuis sont signalés, et le job garde le bilan.
    #[tokio::test]
    async fn reboot_return_is_checked() {
        let db = crate::policy::test_db::new("reboot-check").await;
        let t = |s: &str| db::parse(s).unwrap();
        let job = crate::policy::test_db::job(&db, "success", "manual", None).await;
        let old = inv("2026-12-01T08:00:00Z", &["vieux.service"]);

        // Agent antérieur : heure de démarrage inconnue, aucune attente ouverte.
        watch_reboot(&db, "h1", job, t("2026-12-22T03:00:00Z"))
            .await
            .unwrap();
        let since: Option<String> = sqlx::query_scalar("SELECT reboot_pending_since FROM hosts")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(since, None);

        crate::agent_api::save_inventory(&db, "h1", &old)
            .await
            .unwrap();
        watch_reboot(&db, "h1", job, t("2026-12-22T03:00:00Z"))
            .await
            .unwrap();
        // Inventaire envoyé après le patch, avant l'arrêt (démarrage recalé de 2 s par NTP).
        let same = inv("2026-12-01T08:00:02Z", &["vieux.service"]);
        crate::agent_api::save_inventory(&db, "h1", &same)
            .await
            .unwrap();
        let r = record_return(&db, "h1", &same, t("2026-12-22T03:00:30Z")).await;
        assert_eq!(r.unwrap(), None);

        let back = inv("2026-12-22T03:01:20Z", &["vieux.service", "nginx.service"]);
        crate::agent_api::save_inventory(&db, "h1", &back)
            .await
            .unwrap();
        let r = record_return(&db, "h1", &back, t("2026-12-22T03:03:00Z"))
            .await
            .unwrap()
            .expect("retour contrôlé");
        assert_eq!(r.minutes, 3);
        assert_eq!(r.failed, ["vieux.service", "nginx.service"]);
        assert_eq!(r.new_failed, ["nginx.service"]);
        assert!(!r.was_late);
        let out: String = sqlx::query_scalar("SELECT output FROM jobs WHERE id = ?")
            .bind(job)
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(
            out.contains("vieux.service (déjà en échec avant), nginx.service"),
            "{out}"
        );
        // Une seule fois.
        let again = record_return(&db, "h1", &back, t("2026-12-22T04:03:00Z")).await;
        assert_eq!(again.unwrap(), None);
    }

    #[test]
    fn late_reboot_steps() {
        assert_eq!(late_step(14, 15, false, LATE_NONE), Late::Wait);
        assert_eq!(late_step(15, 15, false, LATE_NONE), Late::Alert);
        // Joignable : on revérifie avant d'alerter.
        assert_eq!(late_step(15, 15, true, LATE_NONE), Late::Rescan);
        assert_eq!(late_step(20, 15, true, LATE_SCAN), Late::Wait);
        assert_eq!(late_step(20, 15, false, LATE_SCAN), Late::Alert);
        assert_eq!(late_step(25, 15, true, LATE_SCAN), Late::Alert);
        assert_eq!(late_step(99, 15, false, LATE_ALERTED), Late::Wait);
    }
}
