//! Santé des disques : `smartctl` sous Linux, compteurs de stockage sous Windows.

use crate::config::Paths;
use chrono::Utc;
use homeostat_common::smart::{DiskHealth, SmartReport};
use serde_json::Value;
use tokio::sync::Mutex;

/// Relevé gardé entre deux lectures : interroger les disques à chaque scan ne sert à rien.
pub type Cache = Mutex<Option<SmartReport>>;
const EVERY_HOURS: i64 = 6;

/// `force` : relire sans attendre (scan demandé à la main).
pub async fn report(paths: &Paths, cache: &Cache, force: bool) -> Option<SmartReport> {
    let mut last = cache.lock().await;
    let fresh = last
        .as_ref()
        .and_then(|r| r.checked_at)
        .is_some_and(|t| Utc::now() - t < chrono::Duration::hours(EVERY_HOURS));
    if !fresh || force {
        let old = last.take();
        *last = read(paths, old.as_ref()).await.map(|mut r| {
            r.checked_at = Some(Utc::now());
            r
        });
    }
    last.clone()
}

/// Disque émulé par un hyperviseur : ce qu'il annonce ne veut rien dire.
fn emulated(model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    // « Red Hat VirtIO » : disque VirtIO vu par Windows.
    ["qemu", "vbox", "vmware", "virtual", "virtio", "msft"]
        .iter()
        .any(|k| m.contains(k))
}

#[cfg(windows)]
async fn read(paths: &Paths, _old: Option<&SmartReport>) -> Option<SmartReport> {
    match crate::windows::physical_disks(paths).await {
        Ok(v) => {
            let disks: Vec<DiskHealth> = v
                .iter()
                .map(parse_windows)
                .filter(|d| !emulated(&d.model))
                .collect();
            (!disks.is_empty()).then(|| SmartReport {
                disks,
                ..Default::default()
            })
        }
        Err(e) => {
            tracing::warn!("santé des disques : {e:#}");
            None
        }
    }
}

/// Un disque tel que le décrit `physical_disks.ps1`.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows(d: &Value) -> DiskHealth {
    let text = |k: &str| d[k].as_str().unwrap_or("").trim().to_string();
    let some = |k: &str| d[k].as_u64();
    // HealthStatus : 0 sain, 1 avertissement, 2 défaillant, 5 inconnu.
    let health = d["health"].as_u64();
    DiskHealth {
        device: text("device"),
        model: text("model"),
        serial: text("serial"),
        kind: match (d["bus"].as_u64(), d["media"].as_u64()) {
            (Some(17), _) => "nvme",
            (_, Some(3)) => "hdd",
            (_, Some(4)) => "ssd",
            _ => "",
        }
        .into(),
        size_bytes: some("size").unwrap_or(0),
        passed: match health {
            Some(0 | 1) => Some(true),
            Some(2) => Some(false),
            _ => None,
        },
        warning: health == Some(1),
        temperature: d["temperature"].as_i64().filter(|t| *t > 0),
        hours: some("hours").filter(|h| *h > 0),
        uncorrectable: some("uncorrected"),
        wear: some("wear").map(|w| w as u32),
        ..Default::default()
    }
}

#[cfg(not(windows))]
async fn read(_paths: &Paths, old: Option<&SmartReport>) -> Option<SmartReport> {
    use crate::linux::APT_ENV;
    use crate::sysinfo::run;
    use std::time::Duration;
    const WAIT: Duration = Duration::from_secs(60);

    // Vide sans systemd ; « none » sur une machine physique.
    let virt = match run("systemd-detect-virt", &[], APT_ENV, WAIT).await {
        Ok(o) => o.stdout.trim().to_string(),
        Err(_) => String::new(),
    };
    if matches!(
        virt.as_str(),
        "lxc" | "lxc-libvirt" | "docker" | "podman" | "systemd-nspawn" | "openvz" | "wsl"
    ) {
        return None;
    }
    let physical = virt == "none";
    let scan = match run("smartctl", &["--scan", "-j"], APT_ENV, WAIT).await {
        Ok(o) => serde_json::from_str::<Value>(&o.stdout).unwrap_or_default(),
        Err(_) => {
            let any = has_disk(std::path::Path::new("/sys/block"));
            return (physical && any).then(|| SmartReport {
                tool_missing: true,
                ..Default::default()
            });
        }
    };
    let mut disks: Vec<DiskHealth> = vec![];
    for d in scan["devices"].as_array().into_iter().flatten() {
        let (Some(name), kind) = (d["name"].as_str(), d["type"].as_str().unwrap_or("")) else {
            continue;
        };
        // `-n standby` : ne pas réveiller un disque qui dort.
        let mut args = vec!["-n", "standby", "-j", "-i", "-H", "-A"];
        // Un disque SATA est annoncé « scsi » : sans précision, smartctl le reconnaît.
        if !matches!(kind, "" | "scsi" | "ata") {
            args.extend(["-d", kind]);
        }
        args.push(name);
        let json = match run("smartctl", &args, APT_ENV, WAIT).await {
            Ok(o) => serde_json::from_str::<Value>(&o.stdout).unwrap_or_default(),
            Err(e) => {
                tracing::warn!("smartctl {name} : {e:#}");
                continue;
            }
        };
        let device = match kind.split_once(',') {
            // Plusieurs disques derrière une carte RAID portent le même nom.
            Some(_) => format!("{name} ({kind})"),
            None => name.to_string(),
        };
        let disk = if asleep(&json) {
            let known = old.and_then(|r| r.disks.iter().find(|o| o.device == device));
            DiskHealth {
                asleep: true,
                device,
                ..known.cloned().unwrap_or_default()
            }
        } else {
            parse_smartctl(&json, device)
        };
        let silent = disk.passed.is_none() && !disk.asleep;
        if emulated(&disk.model) || (silent && !physical) {
            continue;
        }
        disks.push(disk);
    }
    (physical || !disks.is_empty()).then(|| SmartReport {
        disks,
        ..Default::default()
    })
}

/// Un disque que SMART peut lire : ni carte SD, ni clé USB, ni disque virtuel.
#[cfg(not(windows))]
fn has_disk(sys: &std::path::Path) -> bool {
    let read = |p: std::path::PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    std::fs::read_dir(sys)
        .into_iter()
        .flatten()
        .flatten()
        .any(|d| {
            let name = d.file_name();
            let name = name.to_string_lossy();
            (name.starts_with("sd") || name.starts_with("nvme") || name.starts_with("hd"))
                && read(d.path().join("removable")).trim() != "1"
                && read(d.path().join("size")).trim() != "0"
        })
}

#[cfg_attr(windows, allow(dead_code))]
fn asleep(j: &Value) -> bool {
    j["smartctl"]["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["string"].as_str())
        .any(|m| m.contains("STANDBY") || m.contains("SLEEP"))
}

/// Attributs ATA dont la valeur normalisée est la durée de vie restante, en pourcentage.
#[cfg_attr(windows, allow(dead_code))]
const LIFE_LEFT: &[&str] = &[
    "Wear_Leveling_Count",
    "Percent_Lifetime_Remain",
    "SSD_Life_Left",
    "Media_Wearout_Indicator",
    "Remaining_Lifetime_Perc",
];

#[cfg_attr(windows, allow(dead_code))]
fn parse_smartctl(j: &Value, device: String) -> DiskHealth {
    let text = |v: &Value| v.as_str().unwrap_or("").trim().to_string();
    let attrs: Vec<&Value> = j["ata_smart_attributes"]["table"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    // Le texte d'abord : certains disques rangent plusieurs compteurs dans la valeur brute.
    let raw = |id: u64| {
        let a = attrs.iter().find(|a| a["id"].as_u64() == Some(id))?;
        a["raw"]["string"]
            .as_str()
            .and_then(|s| s.split_whitespace().next()?.parse().ok())
            .or_else(|| a["raw"]["value"].as_u64())
    };
    let nvme = &j["nvme_smart_health_information_log"];
    // Hors de sa base, smartctl devine le sens de ces attributs : mieux vaut ne rien dire.
    let life = || {
        if j["in_smartctl_database"] == false {
            return None;
        }
        let a = attrs
            .iter()
            .find(|a| a["name"].as_str().is_some_and(|n| LIFE_LEFT.contains(&n)))?;
        a["value"].as_u64().filter(|v| *v <= 100).map(|v| 100 - v)
    };
    let model = match text(&j["model_name"]) {
        m if m.is_empty() => text(&j["scsi_model_name"]),
        m => m,
    };
    DiskHealth {
        device,
        model,
        serial: text(&j["serial_number"]),
        kind: match (
            j["device"]["protocol"].as_str(),
            j["rotation_rate"].as_u64(),
        ) {
            (Some("NVMe"), _) => "nvme",
            (_, Some(0)) => "ssd",
            (_, Some(_)) => "hdd",
            _ => "",
        }
        .into(),
        size_bytes: j["user_capacity"]["bytes"].as_u64().unwrap_or(0),
        passed: j["smart_status"]["passed"].as_bool(),
        temperature: j["temperature"]["current"].as_i64().filter(|t| *t > 0),
        hours: j["power_on_time"]["hours"].as_u64(),
        reallocated: raw(5).or_else(|| j["scsi_grown_defect_list"].as_u64()),
        pending: raw(197),
        uncorrectable: raw(198),
        wear: j["endurance_used"]["current_percent"]
            .as_u64()
            .or_else(|| nvme["percentage_used"].as_u64())
            .or_else(life)
            .map(|w| w as u32),
        media_errors: nvme["media_errors"].as_u64(),
        critical_warning: nvme["critical_warning"].as_u64().map(|w| w as u32),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homeostat_common::smart::DiskState;
    use serde_json::json;

    #[test]
    fn smartctl_reports() {
        // Extraits de rapports réels.
        let bad = parse_smartctl(
            &json!({
                "device": {"name": "/dev/sdc", "protocol": "ATA"},
                "model_name": "Hitachi HDS721050DLE630", "serial_number": "MSK",
                "rotation_rate": 7200, "user_capacity": {"bytes": 500107862016u64},
                "smart_status": {"passed": false}, "temperature": {"current": 25},
                "power_on_time": {"hours": 65592},
                "ata_smart_attributes": {"table": [
                    {"id": 5, "name": "Reallocated_Sector_Ct", "value": 1, "raw": {"value": 1975, "string": "1975"}},
                    {"id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": {"value": 8, "string": "8"}},
                    {"id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": {"value": 0, "string": "0"}}
                ]}
            }),
            "/dev/sdc".into(),
        );
        assert_eq!(
            (bad.kind.as_str(), bad.reallocated, bad.pending, bad.hours),
            ("hdd", Some(1975), Some(8), Some(65592))
        );
        assert_eq!(bad.state(), DiskState::Failing);
        let ssd = parse_smartctl(
            &json!({
                "device": {"protocol": "ATA"}, "model_name": "Samsung SSD 860", "rotation_rate": 0,
                "smart_status": {"passed": true},
                "ata_smart_attributes": {"table": [
                    {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": {"value": 0, "string": "0"}},
                    {"id": 177, "name": "Wear_Leveling_Count", "value": 7, "raw": {"value": 1800, "string": "1800"}}
                ]}
            }),
            "/dev/sda".into(),
        );
        assert_eq!((ssd.kind.as_str(), ssd.wear), ("ssd", Some(93)));
        assert_eq!(ssd.state(), DiskState::Worn);
        let nvme = parse_smartctl(
            &json!({
                "device": {"protocol": "NVMe"}, "model_name": "INTEL SSDPEKNW010T8",
                "smart_status": {"passed": true, "nvme": {"value": 0}},
                "temperature": {"current": 36},
                "nvme_smart_health_information_log": {"critical_warning": 0, "percentage_used": 2, "media_errors": 0}
            }),
            "/dev/nvme0".into(),
        );
        assert_eq!((nvme.kind.as_str(), nvme.wear), ("nvme", Some(2)));
        assert_eq!(nvme.state(), DiskState::Ok);
        assert!(asleep(&json!({"smartctl": {"exit_status": 2, "messages": [
            {"string": "Device is in STANDBY mode, exit(2)", "severity": "information"}]}})));
        assert!(!asleep(&json!({"smartctl": {"exit_status": 0}})));
        assert!(
            emulated("QEMU HARDDISK")
                && emulated("Msft Virtual Disk")
                && !emulated("WDC WD140EDFZ")
        );
        assert!(emulated("Red Hat VirtIO"));
        // Modèle inconnu de smartctl : l'usure n'est pas sûre, le reste est gardé.
        let unknown = parse_smartctl(
            &json!({
                "device": {"protocol": "ATA"}, "model_name": "SSD 256GB", "rotation_rate": 0,
                "in_smartctl_database": false, "smart_status": {"passed": true},
                "ata_smart_attributes": {"table": [
                    {"id": 5, "value": 100, "raw": {"value": 0, "string": "0"}},
                    {"id": 177, "value": 3, "raw": {"value": 1800, "string": "1800"}}
                ]}
            }),
            "/dev/sda".into(),
        );
        assert_eq!((unknown.wear, unknown.reallocated), (None, Some(0)));
    }

    #[cfg(not(windows))]
    #[test]
    fn a_sd_card_or_a_usb_stick_is_not_a_readable_disk() {
        let sys = std::env::temp_dir().join(format!("homeostat-block-{}", std::process::id()));
        let disk = |name: &str, removable: &str, size: &str| {
            std::fs::create_dir_all(sys.join(name)).unwrap();
            std::fs::write(sys.join(name).join("removable"), removable).unwrap();
            std::fs::write(sys.join(name).join("size"), size).unwrap();
        };
        assert!(!has_disk(&sys));
        disk("mmcblk0", "0\n", "62333952\n");
        disk("sda", "1\n", "30000000\n"); // clé USB
        disk("sdb", "0\n", "0\n"); // lecteur de cartes vide
        assert!(!has_disk(&sys));
        disk("nvme0n1", "0\n", "1000215216\n");
        assert!(has_disk(&sys));
        std::fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn windows_disks() {
        let d = parse_windows(&json!({
            "device": "0", "model": "Samsung SSD 990 PRO", "serial": " S6Z ", "bus": 17, "media": 4,
            "size": 1000204886016u64, "health": 1, "temperature": 41, "hours": 1200, "wear": 3, "uncorrected": 0
        }));
        assert_eq!((d.kind.as_str(), d.serial.as_str()), ("nvme", "S6Z"));
        assert_eq!(d.state(), DiskState::Worn);
        let d = parse_windows(
            &json!({"device": "1", "model": "x", "health": 5, "temperature": 0, "wear": null}),
        );
        assert_eq!((d.passed, d.temperature, d.wear), (None, None, None));
    }
}
