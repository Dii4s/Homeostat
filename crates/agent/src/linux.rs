//! Debian (13 « Trixie » et versions récentes) : dpkg / apt.

use crate::sysinfo::{natural_cmp, run};
use crate::Collected;
use anyhow::{bail, Result};
use homeostat_common::*;
use std::collections::HashMap;
use std::time::Duration;

const APT_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("NEEDRESTART_MODE", "l"),
    ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
];

const APT_OPTS: &[&str] = &[
    "-q",
    "-y",
    "-o", "DPkg::Lock::Timeout=600",
    "-o", "Dpkg::Use-Pty=0",
    "-o", "APT::Color=0",
    "-o", "Dpkg::Options::=--force-confdef",
    "-o", "Dpkg::Options::=--force-confold",
];

pub fn os_info() -> OsInfo {
    let rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |k: &str| {
        rel.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let debian_version = std::fs::read_to_string("/etc/debian_version").map(|s| s.trim().to_string()).unwrap_or_default();
    OsInfo {
        name: if get("PRETTY_NAME").is_empty() { "Linux".into() } else { get("PRETTY_NAME") },
        version: if debian_version.is_empty() { get("VERSION_ID") } else { debian_version },
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

async fn installed() -> Result<Vec<InstalledPackage>> {
    let out = run(
        "dpkg-query",
        &["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${Maintainer}\n"],
        APT_ENV,
        Duration::from_secs(120),
    )
    .await?;
    if !out.ok() {
        bail!("dpkg-query: {}", out.stderr);
    }
    Ok(out
        .stdout
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 4 || !f[0].starts_with("ii") {
                return None;
            }
            Some(InstalledPackage {
                name: f[1].to_string(),
                version: f[2].to_string(),
                source: PackageSource::Apt,
                arch: Some(f[3].to_string()),
                publisher: f.get(4).map(|s| s.to_string()).filter(|s| !s.is_empty()),
            })
        })
        .collect())
}

/// Analyse une ligne `Inst` de `apt-get -s` :
/// `Inst openssl [3.5.0-1] (3.5.1-1 Debian-Security:13/stable-security [amd64])`
pub fn parse_inst(line: &str) -> Option<AvailableUpdate> {
    let rest = line.strip_prefix("Inst ")?;
    let (name, rest) = rest.split_once(' ')?;
    let rest = rest.trim_start();
    // Nouvelle dépendance (pas de version installée) : ignorée.
    let (cur, rest) = rest.strip_prefix('[')?.split_once(']')?;
    let (current, rest) = (Some(cur.to_string()), rest.trim_start());
    let inner = rest.strip_prefix('(')?.trim_end_matches(')');
    let mut it = inner.splitn(2, ' ');
    let new_version = it.next()?.to_string();
    let origin = it.next().unwrap_or("");
    let origin = origin.split(" [").next().unwrap_or(origin);
    let security = origin.to_ascii_lowercase().contains("security");
    Some(AvailableUpdate {
        id: name.to_string(),
        name: name.to_string(),
        current_version: current,
        new_version: Some(new_version),
        source: PackageSource::Apt,
        security,
        kb: None,
        severity: if security { Some(origin.to_string()) } else { None },
        origin: Some(origin.to_string()).filter(|o| !o.is_empty()),
        category: None,
    })
}

async fn apt_update(log: &mut String) -> Result<()> {
    let out = run("apt-get", &["-q", "-o", "DPkg::Lock::Timeout=600", "update"], APT_ENV, Duration::from_secs(900)).await?;
    log.push_str(&out.combined());
    if !out.ok() {
        bail!("apt-get update a échoué (code {})", out.code);
    }
    Ok(())
}

async fn pending(log: &mut String) -> Result<Vec<AvailableUpdate>> {
    let out = run("apt-get", &["-s", "-q", "-o", "Debug::NoLocking=1", "dist-upgrade"], APT_ENV, Duration::from_secs(300)).await?;
    if !out.ok() {
        log.push_str(&out.combined());
        bail!("simulation apt-get dist-upgrade échouée (code {})", out.code);
    }
    Ok(out.stdout.lines().filter_map(parse_inst).collect())
}

pub async fn reboot_required() -> bool {
    if std::path::Path::new("/run/reboot-required").exists() || std::path::Path::new("/var/run/reboot-required").exists() {
        return true;
    }
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default();
    // Noyau plus récent installé dans /boot ?
    if let Ok(rd) = std::fs::read_dir("/boot") {
        let newest = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_string_lossy().strip_prefix("vmlinuz-").map(String::from))
            .max_by(|a, b| natural_cmp(a, b));
        if let Some(n) = newest {
            if !running.is_empty() && n != running {
                return true;
            }
        }
    }
    // Même ABI mais paquet noyau mis à jour depuis le démarrage.
    let proc_version = std::fs::read_to_string("/proc/version").unwrap_or_default();
    if let Some(built) = proc_version.split("Debian ").nth(1).and_then(|s| s.split_whitespace().next()) {
        if let Ok(o) = run("dpkg-query", &["-W", "-f", "${Version}", &format!("linux-image-{running}")], APT_ENV, Duration::from_secs(30)).await {
            if o.ok() && !o.stdout.trim().is_empty() && o.stdout.trim() != built {
                return true;
            }
        }
    }
    false
}

pub async fn collect(refresh: bool) -> Result<Collected> {
    let mut warnings = vec![];
    let mut log = String::new();
    if refresh {
        if let Err(e) = apt_update(&mut log).await {
            tracing::warn!("{e}");
            warnings.push(format!("{e}: {}", log.lines().rev().take(3).collect::<Vec<_>>().join(" | ")));
        }
    }
    let packages = installed().await?;
    let updates = pending(&mut log).await?;
    Ok(Collected { os_info: os_info(), packages, updates, reboot_required: reboot_required().await, warnings })
}

fn versions(pkgs: &[InstalledPackage]) -> HashMap<String, String> {
    pkgs.iter().map(|p| (p.name.clone(), p.version.clone())).collect()
}

pub async fn upgrade(eligible: &[AvailableUpdate], full: bool, log: &mut String) -> Result<(Vec<String>, Vec<String>)> {
    if eligible.is_empty() {
        log.push_str("Aucune mise à jour éligible.\n");
        return Ok((vec![], vec![]));
    }
    let before = versions(&installed().await?);
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    let names: Vec<String> = eligible.iter().map(|u| u.id.clone()).collect();
    if full {
        args.push("dist-upgrade");
    } else {
        args.extend(["install", "--only-upgrade"]);
        args.extend(names.iter().map(|s| s.as_str()));
    }
    log.push_str(&format!("$ apt-get {}\n", args.join(" ")));
    let mut out = run("apt-get", &args, APT_ENV, Duration::from_secs(3 * 3600)).await?;
    log.push_str(&out.combined());
    if !out.ok() && out.combined().contains("dpkg --configure -a") {
        log.push_str("\n$ dpkg --configure -a (réparation d'une installation interrompue)\n");
        let fix = run("dpkg", &["--configure", "-a", "--force-confdef", "--force-confold"], APT_ENV, Duration::from_secs(3600)).await?;
        log.push_str(&fix.combined());
        out = run("apt-get", &args, APT_ENV, Duration::from_secs(3 * 3600)).await?;
        log.push_str(&out.combined());
    }
    let after = versions(&installed().await?);
    let mut applied = vec![];
    let mut failed = vec![];
    for u in eligible {
        if after.get(&u.id) != before.get(&u.id) {
            applied.push(u.id.clone());
        } else {
            failed.push(u.id.clone());
        }
    }
    if !out.ok() {
        bail!("apt-get a échoué (code {}) — {} paquet(s) mis à jour avant l'erreur", out.code, applied.len());
    }
    Ok((applied, failed))
}

pub async fn schedule_reboot(log: &mut String) -> Result<()> {
    let out = run("shutdown", &["-r", "+1", "Homeostat : redémarrage après mises à jour"], APT_ENV, Duration::from_secs(30)).await?;
    log.push_str(&out.combined());
    if !out.ok() {
        let out = run("systemctl", &["reboot", "--when=+60"], APT_ENV, Duration::from_secs(30)).await?;
        if !out.ok() {
            bail!("impossible de programmer le redémarrage: {}", out.combined());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inst_lines() {
        let u = parse_inst("Inst openssl [3.5.0-1] (3.5.1-1 Debian-Security:13/stable-security [amd64])").unwrap();
        assert_eq!(u.id, "openssl");
        assert_eq!(u.current_version.as_deref(), Some("3.5.0-1"));
        assert_eq!(u.new_version.as_deref(), Some("3.5.1-1"));
        assert!(u.security);
        let u = parse_inst("Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian:13.2/stable [amd64]) []").unwrap();
        assert!(!u.security);
        assert_eq!(u.new_version.as_deref(), Some("8.14.1-2+deb13u1"));
        assert!(parse_inst("Inst linux-image-6.12.48+deb13-amd64 (6.12.48-1 Debian-Security:13/stable-security [amd64])").is_none());
        assert!(parse_inst("Conf openssl (3.5.1-1 Debian:13/stable [amd64])").is_none());
    }
}
