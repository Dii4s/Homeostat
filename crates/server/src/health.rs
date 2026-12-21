//! Surveillance des hosts : présence (hors ligne / de retour) et espace disque.

use crate::config::AgentsSection;
use crate::db;
use crate::state::AppState;
use chrono::Utc;
use homeostat_common::DiskUsage;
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
                    &name,
                    &format!("🟢 Homeostat — {name} de nouveau en ligne"),
                    json!({}),
                );
            }
        }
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
}
