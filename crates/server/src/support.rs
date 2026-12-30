//! Fin de support du système de chaque machine, d'après les dates publiées par Debian et
//! Microsoft. La table est dans le programme : elle suit les versions d'Homeostat.

use crate::db;
use crate::state::AppState;
use crate::web::api::HostRow;
use chrono::{NaiveDate, Utc};
use serde::Serialize;
use serde_json::json;

/// Une fin de support plus proche que cela est signalée.
const WARN_DAYS: i64 = 90;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Support {
    /// « Debian 12 », « Windows Server 2019 »…
    pub name: String,
    /// Dernier jour des correctifs de sécurité gratuits.
    pub end: NaiveDate,
    /// Debian : relais pris par l'équipe LTS à cette date, toujours sans frais.
    pub lts_from: Option<NaiveDate>,
    /// Windows : correctifs payants (ESU) jusqu'à cette date.
    pub paid_until: Option<NaiveDate>,
    /// `ok`, `lts`, `soon` ou `ended`.
    pub state: &'static str,
}

/// « 2028-06-30 » : les dates de la table sont vérifiées par un test.
fn day(s: &str) -> NaiveDate {
    s.parse().unwrap_or_default()
}

/// Version, fin du support complet, fin du LTS.
const DEBIAN: [(&str, &str, &str); 4] = [
    ("10", "2022-09-10", "2024-06-30"),
    ("11", "2024-08-14", "2026-08-31"),
    ("12", "2026-07-11", "2028-06-30"),
    ("13", "2028-08-09", "2030-06-30"),
];

/// Build, nom, fin de support, fin des correctifs payants.
const SERVER: [(u32, &str, &str, &str); 8] = [
    (7601, "2008 R2", "2020-01-14", ""),
    (9200, "2012", "2023-10-10", "2026-10-13"),
    (9600, "2012 R2", "2023-10-10", "2026-10-13"),
    (14393, "2016", "2027-01-12", "2030-01-08"),
    (17763, "2019", "2029-01-09", ""),
    (20348, "2022", "2031-10-14", ""),
    (25398, "23H2", "2026-05-12", ""),
    (26100, "2025", "2034-11-14", ""),
];

/// Build, nom, fin pour Famille et Professionnel, fin pour Entreprise et Éducation, correctifs
/// payants.
const CLIENT: [(u32, &str, &str, &str, &str); 13] = [
    (18363, "10 1909", "2021-05-11", "2022-05-10", ""),
    (19041, "10 2004", "2021-12-14", "2021-12-14", ""),
    (19042, "10 20H2", "2022-05-10", "2023-05-09", ""),
    (19043, "10 21H1", "2022-12-13", "2022-12-13", ""),
    (19044, "10 21H2", "2023-06-13", "2024-06-11", ""),
    (19045, "10 22H2", "2025-10-14", "2025-10-14", "2028-10-10"),
    (22000, "11 21H2", "2023-10-10", "2024-10-08", ""),
    (22621, "11 22H2", "2024-10-08", "2025-10-14", ""),
    (22631, "11 23H2", "2025-11-11", "2026-11-10", ""),
    (26100, "11 24H2", "2026-10-13", "2027-10-12", ""),
    (26200, "11 25H2", "2027-10-12", "2028-10-10", ""),
    (26300, "11 26H2", "2028-10-10", "2029-10-09", ""),
    (28000, "11 26H1", "2028-03-14", "2029-03-13", ""),
];

/// Build, nom, fin de LTSC, fin de l'édition IoT, correctifs payants de LTSC.
const LTSC: [(u32, &str, &str, &str, &str); 4] = [
    (
        14393,
        "10 LTSB 2016",
        "2026-10-13",
        "2026-10-13",
        "2029-10-09",
    ),
    (17763, "10 LTSC 2019", "2029-01-09", "2029-01-09", ""),
    (
        19044,
        "10 LTSC 2021",
        "2027-01-12",
        "2032-01-13",
        "2030-01-08",
    ),
    (26100, "11 LTSC 2024", "2029-10-09", "2034-10-10", ""),
];

/// Numéro de version dans « Debian GNU/Linux 13 (trixie) ».
pub fn debian_release(os_name: &str) -> Option<&str> {
    let rest = os_name.strip_prefix("Debian")?;
    rest.split_whitespace()
        .find(|w| w.bytes().all(|b| b.is_ascii_digit()))
}

/// `None` : système inconnu de la table (version de test, dérivée de Debian…).
pub fn of(os: &str, os_name: &str, os_version: &str, today: NaiveDate) -> Option<Support> {
    let opt = |s: &str| (!s.is_empty()).then(|| day(s));
    let (name, end, lts_from, paid) = if os == "windows" {
        let build: u32 = os_version.split('.').next()?.parse().ok()?;
        let has = |w: &str| os_name.contains(w);
        if has("Server") {
            let (_, n, end, paid) = SERVER.iter().find(|v| v.0 == build)?;
            (format!("Windows Server {n}"), day(end), None, opt(paid))
        } else if has("LTSC") || has("LTSB") {
            let (_, n, ltsc, iot, paid) = LTSC.iter().find(|v| v.0 == build)?;
            if has("IoT") {
                (format!("Windows {n} IoT"), day(iot), None, None)
            } else {
                (format!("Windows {n}"), day(ltsc), None, opt(paid))
            }
        } else {
            let (_, n, home, business, paid) = CLIENT.iter().find(|v| v.0 == build)?;
            // « Pro Education » suit les dates de Professionnel.
            let long = has("Enterprise") || (has("Education") && !has("Pro"));
            let end = day(if long { business } else { home });
            (format!("Windows {n}"), end, None, opt(paid))
        }
    } else {
        let v = debian_release(os_name)?;
        let (_, full, lts) = DEBIAN.iter().find(|d| d.0 == v)?;
        (format!("Debian {v}"), day(lts), Some(day(full)), None)
    };
    let left = (end - today).num_days();
    let state = if left < 0 {
        "ended"
    } else if left <= WARN_DAYS {
        "soon"
    } else if lts_from.is_some_and(|d| d < today) {
        "lts"
    } else {
        "ok"
    };
    Some(Support {
        name,
        end,
        lts_from,
        paid_until: paid,
        state,
    })
}

impl Support {
    /// Phrase à signaler, si la fin est proche ou passée.
    pub fn warning(&self) -> Option<String> {
        let (name, end) = (&self.name, self.end);
        match self.state {
            "ended" => Some(format!(
                "{name} n'a plus de correctifs de sécurité depuis le {end}"
            )),
            "soon" => Some(format!(
                "{name} n'aura plus de correctifs de sécurité après le {end}"
            )),
            _ => None,
        }
    }
}

/// Prévient une fois à l'approche de la fin de support, puis une fois quand elle est passée.
pub async fn notify(st: &AppState, hosts: &[HostRow]) -> sqlx::Result<()> {
    for h in hosts {
        let Some((s, text)) = h
            .support
            .as_ref()
            .and_then(|s| Some((s, s.warning()?)))
            .filter(|_| h.status == "active" && h.maintenance_until.is_none())
        else {
            continue;
        };
        let key = format!("{} {}", s.state, s.end);
        if h.support_notified == key {
            continue;
        }
        sqlx::query("UPDATE hosts SET support_notified = ? WHERE id = ?")
            .bind(&key)
            .bind(&h.id)
            .execute(&st.db)
            .await?;
        db::audit(&st.db, "system", "host.support", &h.name, &text).await;
        crate::notify::host_event(
            st,
            "host.support",
            &h.id,
            &h.name,
            &format!("📅 Homeostat — {text}"),
            json!({ "system": s.name, "end": s.end }),
        );
    }
    Ok(())
}

pub fn today() -> NaiveDate {
    Utc::now().date_naive()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_date_is_readable() {
        let ok = |s: &str| assert!(s.is_empty() || s.parse::<NaiveDate>().is_ok(), "{s}");
        DEBIAN
            .iter()
            .for_each(|d| [d.1, d.2].map(ok).into_iter().collect());
        SERVER
            .iter()
            .for_each(|d| [d.2, d.3].map(ok).into_iter().collect());
        CLIENT
            .iter()
            .for_each(|d| [d.2, d.3, d.4].map(ok).into_iter().collect());
        LTSC.iter()
            .for_each(|d| [d.2, d.3, d.4].map(ok).into_iter().collect());
    }

    #[test]
    fn the_end_follows_the_edition() {
        let t = day("2026-12-30");
        let s = |os: &str, name: &str, v: &str| {
            of(os, name, v, t).map(|s| (s.name, s.end.to_string(), s.state))
        };
        let is = |n: &str, e: &str, st: &'static str| Some((n.to_string(), e.to_string(), st));
        assert_eq!(
            s("debian", "Debian GNU/Linux 13 (trixie)", "13.2"),
            is("Debian 13", "2030-06-30", "ok")
        );
        assert_eq!(
            s("debian", "Debian GNU/Linux 12 (bookworm)", "12.12"),
            is("Debian 12", "2028-06-30", "lts")
        );
        assert_eq!(
            s("debian", "Debian GNU/Linux 11 (bullseye)", "11.11"),
            is("Debian 11", "2026-08-31", "ended")
        );
        assert_eq!(s("debian", "Ubuntu 24.04.5 LTS", "trixie/sid"), None);
        assert_eq!(s("debian", "Debian GNU/Linux trixie/sid", "x"), None);
        assert_eq!(
            s("windows", "Windows Server 2016 Standard", "14393.1"),
            is("Windows Server 2016", "2027-01-12", "soon")
        );
        assert_eq!(
            s("windows", "Windows 11 Pro 24H2", "26100.7"),
            is("Windows 11 24H2", "2026-10-13", "ended")
        );
        assert_eq!(
            s("windows", "Windows 11 Pro Education 24H2", "26100.7"),
            is("Windows 11 24H2", "2026-10-13", "ended")
        );
        assert_eq!(
            s("windows", "Windows 11 Enterprise 24H2", "26100.7"),
            is("Windows 11 24H2", "2027-10-12", "ok")
        );
        assert_eq!(
            s("windows", "Windows 11 Enterprise LTSC 2024 24H2", "26100.7"),
            is("Windows 11 LTSC 2024", "2029-10-09", "ok")
        );
        assert_eq!(s("windows", "Windows 12", "30000.1"), None);
        assert_eq!(
            of("windows", "Windows 10 Pro 22H2", "19045.1", t)
                .and_then(|s| s.warning())
                .as_deref(),
            Some("Windows 10 22H2 n'a plus de correctifs de sécurité depuis le 2025-10-14")
        );
    }
}
