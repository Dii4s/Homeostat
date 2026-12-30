//! Santé des disques (SMART). L'agent envoie les compteurs lus, le serveur juge.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Un disque physique. Une valeur que le disque ne donne pas reste absente.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskHealth {
    /// `/dev/sda` ; numéro du disque sous Windows.
    pub device: String,
    pub model: String,
    pub serial: String,
    /// `hdd`, `ssd`, `nvme`, ou vide.
    pub kind: String,
    pub size_bytes: u64,
    /// Verdict du disque lui-même.
    pub passed: Option<bool>,
    pub temperature: Option<i64>,
    pub hours: Option<u64>,
    /// Secteurs réalloués, en attente, illisibles.
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrectable: Option<u64>,
    /// Usure en pourcentage (100 : durée de vie prévue atteinte).
    pub wear: Option<u32>,
    pub media_errors: Option<u64>,
    /// Avertissement du système (Windows), sans autre détail.
    pub warning: bool,
    /// NVMe : champ « critical warning ».
    pub critical_warning: Option<u32>,
    /// Le disque dormait : valeurs du relevé précédent, ou aucune.
    pub asleep: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SmartReport {
    /// `smartctl` n'est pas installé sur cette machine physique.
    pub tool_missing: bool,
    pub disks: Vec<DiskHealth>,
    pub checked_at: Option<DateTime<Utc>>,
}

/// Usure à partir de laquelle un disque est signalé.
pub const WEAR_LIMIT: u32 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskState {
    /// Aucun verdict ni compteur lisible.
    Unknown,
    Ok,
    /// Des secteurs défectueux, ou un disque usé.
    Worn,
    /// Le disque annonce lui-même sa panne.
    Failing,
}

impl DiskHealth {
    pub fn state(&self) -> DiskState {
        // Bit 1 : température hors limites, passagère ; elle n'annonce pas une panne.
        if self.passed == Some(false) || self.critical_warning.is_some_and(|w| w & !0b10 != 0) {
            return DiskState::Failing;
        }
        let some = |v: Option<u64>| v.is_some_and(|n| n > 0);
        if self.warning
            || some(self.reallocated)
            || some(self.pending)
            || some(self.uncorrectable)
            || some(self.media_errors)
            || self.wear.is_some_and(|w| w >= WEAR_LIMIT)
        {
            return DiskState::Worn;
        }
        if self.passed.is_none() && self.critical_warning.is_none() {
            return DiskState::Unknown;
        }
        DiskState::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_is_judged_on_its_counters() {
        let ok = DiskHealth {
            passed: Some(true),
            reallocated: Some(0),
            ..Default::default()
        };
        assert_eq!(ok.state(), DiskState::Ok);
        assert_eq!(DiskHealth::default().state(), DiskState::Unknown);
        let with = |f: fn(&mut DiskHealth)| {
            let mut d = ok.clone();
            f(&mut d);
            d.state()
        };
        assert_eq!(with(|d| d.reallocated = Some(3)), DiskState::Worn);
        assert_eq!(with(|d| d.pending = Some(1)), DiskState::Worn);
        assert_eq!(with(|d| d.wear = Some(89)), DiskState::Ok);
        assert_eq!(with(|d| d.wear = Some(90)), DiskState::Worn);
        assert_eq!(with(|d| d.passed = Some(false)), DiskState::Failing);
        assert_eq!(with(|d| d.critical_warning = Some(0b10)), DiskState::Ok);
        assert_eq!(
            with(|d| d.critical_warning = Some(0b100)),
            DiskState::Failing
        );
    }
}
