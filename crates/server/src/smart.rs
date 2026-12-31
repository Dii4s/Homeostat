//! Santé des disques physiques : verdict, texte à montrer, notification.

use crate::db;
use crate::state::AppState;
use homeostat_common::smart::{DiskHealth, DiskState, SmartReport, WEAR_LIMIT};
use serde_json::{json, Value};

/// Ce qui ne va pas sur ce disque.
fn faults(d: &DiskHealth) -> Vec<String> {
    let mut v = vec![];
    if d.passed == Some(false) {
        v.push("le disque annonce sa propre panne".to_string());
    }
    if d.critical_warning.is_some_and(|w| w & !0b10 != 0) {
        v.push("alerte critique du disque".into());
    }
    if d.warning {
        v.push("Windows signale un avertissement".into());
    }
    match d.reallocated {
        None | Some(0) => {}
        Some(1) => v.push("1 secteur réalloué".into()),
        Some(n) => v.push(format!("{n} secteurs réalloués")),
    }
    match d.pending {
        None | Some(0) => {}
        Some(1) => v.push("1 secteur en attente".into()),
        Some(n) => v.push(format!("{n} secteurs en attente")),
    }
    match d.uncorrectable {
        None | Some(0) => {}
        Some(1) => v.push("1 erreur non corrigée".into()),
        Some(n) => v.push(format!("{n} erreurs non corrigées")),
    }
    match d.media_errors {
        None | Some(0) => {}
        Some(1) => v.push("1 erreur de support".into()),
        Some(n) => v.push(format!("{n} erreurs de support")),
    }
    if let Some(w) = d.wear.filter(|w| *w >= WEAR_LIMIT) {
        v.push(format!("usé à {w} %"));
    }
    v
}

fn name(d: &DiskHealth) -> String {
    // Windows ne donne qu'un numéro.
    let device = match d.device.parse::<u32>() {
        Ok(n) => format!("Disque {n}"),
        Err(_) => d.device.clone(),
    };
    match d.model.as_str() {
        "" => device,
        m => format!("{device} ({m})"),
    }
}

/// Relevé enregistré, avec le verdict et ses raisons.
pub fn describe(report: &SmartReport) -> Value {
    let disks: Vec<Value> = report
        .disks
        .iter()
        .map(|d| {
            let mut v = json!(d);
            v["state"] = json!(d.state());
            v["why"] = json!(faults(d));
            v
        })
        .collect();
    json!({ "tool_missing": report.tool_missing, "checked_at": report.checked_at, "disks": disks })
}

/// Disques à signaler : (critique, clé, phrase).
#[derive(Debug, Default, PartialEq)]
pub struct Bad {
    pub critical: bool,
    /// Ce qui rend l'occurrence différente : un disque de plus, ou son état qui empire.
    pub key: String,
    pub message: String,
}

pub fn bad(report: &SmartReport) -> Option<Bad> {
    let bad: Vec<&DiskHealth> = report
        .disks
        .iter()
        .filter(|d| d.state() >= DiskState::Worn)
        .collect();
    if bad.is_empty() {
        return None;
    }
    let id = |d: &DiskHealth| match d.serial.as_str() {
        "" => d.device.clone(),
        s => s.to_string(),
    };
    Some(Bad {
        critical: bad.iter().any(|d| d.state() == DiskState::Failing),
        key: bad
            .iter()
            .map(|d| format!("{}:{:?}", id(d), d.state()))
            .collect::<Vec<_>>()
            .join(","),
        message: bad
            .iter()
            .map(|d| format!("{} : {}", name(d), faults(d).join(", ")))
            .collect::<Vec<_>>()
            .join(" ; "),
    })
}

/// Après un inventaire : prévient une fois par disque et par état.
pub async fn check(
    st: &AppState,
    host_id: &str,
    host: &str,
    report: &SmartReport,
) -> sqlx::Result<()> {
    let known: String = sqlx::query_scalar("SELECT smart_notified FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_one(&st.db)
        .await?;
    let found = bad(report);
    let key = found.as_ref().map_or("", |b| b.key.as_str());
    if known == key || (found.is_some() && crate::maintenance::active(&st.db, host_id).await?) {
        return Ok(());
    }
    sqlx::query("UPDATE hosts SET smart_notified = ? WHERE id = ?")
        .bind(key)
        .bind(host_id)
        .execute(&st.db)
        .await?;
    if let Some(b) = found {
        db::audit(&st.db, "system", "host.disk_failing", host, &b.message).await;
        crate::notify::host_event(
            st,
            "host.disk_failing",
            host_id,
            host,
            &format!(
                "💽 Homeostat — {host} : disque en mauvais état — {}",
                b.message
            ),
            json!({ "critical": b.critical }),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_disks_are_named_with_their_reasons() {
        let ok = DiskHealth {
            device: "/dev/sda".into(),
            passed: Some(true),
            ..Default::default()
        };
        let worn = DiskHealth {
            device: "/dev/sdb".into(),
            model: "WDC".into(),
            serial: "S1".into(),
            passed: Some(true),
            reallocated: Some(1),
            pending: Some(8),
            ..Default::default()
        };
        let report = |disks| SmartReport {
            disks,
            ..Default::default()
        };
        assert_eq!(bad(&report(vec![ok.clone()])), None);
        let b = bad(&report(vec![ok, worn.clone()])).unwrap();
        assert!(!b.critical);
        assert_eq!(b.key, "S1:Worn");
        assert_eq!(
            b.message,
            "/dev/sdb (WDC) : 1 secteur réalloué, 8 secteurs en attente"
        );
        let b = bad(&report(vec![DiskHealth {
            passed: Some(false),
            ..worn
        }]))
        .unwrap();
        assert!(b.critical && b.key == "S1:Failing", "{b:?}");
    }
}
