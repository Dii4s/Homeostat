//! Debian (13 « Trixie » et versions récentes) : dpkg / apt.

use crate::sysinfo::{natural_cmp, run, Output};
use crate::{ApplyOutcome, Collected};
use anyhow::{bail, Result};
use homeostat_common::*;
use std::collections::{HashMap, HashSet};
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

const DPKG_CONFIGURE: &[&str] = &["--configure", "-a", "--force-confdef", "--force-confold"];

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

// ---------------------------------------------------------------------------
// Exécution d'apt / dpkg hors du service de l'agent
// ---------------------------------------------------------------------------

/// `true` si systemd gère la machine : apt et dpkg sont alors lancés dans une unité
/// transitoire, hors du cgroup de l'agent. Un `systemctl restart homeostat-agent`
/// pendant un patch ne tue plus dpkg en plein milieu (paquets laissés « dépaquetés »).
fn has_systemd() -> bool {
    std::path::Path::new("/run/systemd/system").is_dir()
}

/// Nom de l'unité transitoire d'un job.
pub fn patch_unit(job: i64, step: &str) -> String {
    format!("homeostat-{step}-{job}")
}

/// Ligne de commande `systemd-run` qui exécute `program args` dans l'unité `unit`,
/// avec l'environnement apt, en attendant la fin et en relayant la sortie.
pub fn systemd_run_args(unit: &str, program: &str, args: &[&str]) -> Vec<String> {
    let mut v = vec![
        format!("--unit={unit}"),
        "--description=Homeostat : mise à jour des paquets".to_string(),
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        "--service-type=exec".into(),
    ];
    v.extend(APT_ENV.iter().map(|(k, val)| format!("--setenv={k}={val}")));
    v.push(program.to_string());
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

/// Lance une commande qui modifie le système de paquets, dans une unité à part
/// quand c'est possible (`unit = None` : exécution directe, ex. lecture seule).
async fn run_pkg(unit: Option<&str>, program: &str, args: &[&str], timeout: Duration) -> Result<Output> {
    match unit {
        Some(u) if has_systemd() => {
            let a = systemd_run_args(u, program, args);
            let a: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run("systemd-run", &a, APT_ENV, timeout).await
        }
        _ => run(program, args, APT_ENV, timeout).await,
    }
}

/// `true` si l'unité transitoire tourne encore (agent redémarré pendant un patch).
pub async fn unit_active(unit: &str) -> bool {
    if !has_systemd() {
        return false;
    }
    matches!(run("systemctl", &["is-active", "--quiet", unit], APT_ENV, Duration::from_secs(15)).await, Ok(o) if o.ok())
}

// ---------------------------------------------------------------------------
// Rafraîchissement et calcul des MAJ
// ---------------------------------------------------------------------------

/// Erreurs de téléchargement relevées dans la sortie d'`apt-get update`.
/// `apt-get update` rend 0 même quand tous les dépôts échouent : seul le texte le dit.
/// Seuls les messages FINAUX comptent : une ligne `Err:` peut n'être qu'un essai
/// (variante compressée de l'index absente) suivi d'un téléchargement réussi.
pub fn apt_update_errors(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("E: ") || l.starts_with("W: Failed to fetch") || l.starts_with("W: Some index files failed"))
        .map(String::from)
        .collect()
}

/// Message d'erreur d'apt à afficher : les lignes `E:`, sinon les dernières lignes.
pub fn apt_error_message(output: &str) -> String {
    let e: Vec<&str> = output.lines().map(str::trim).filter(|l| l.starts_with("E: ")).collect();
    let lines: Vec<&str> = if e.is_empty() {
        let all: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        all[all.len().saturating_sub(3)..].to_vec()
    } else {
        e
    };
    let msg = lines.join(" | ");
    if msg.chars().count() > 600 {
        format!("{}…", msg.chars().take(600).collect::<String>())
    } else {
        msg
    }
}

async fn apt_update(log: &mut String) -> Result<()> {
    // Error-Mode=any (apt ≥ 2.7) : code ≠ 0 si un dépôt échoue ; ignoré par les apt plus
    // anciens, d'où l'analyse du texte en plus.
    let out = run(
        "apt-get",
        &["-q", "-o", "DPkg::Lock::Timeout=600", "-o", "APT::Update::Error-Mode=any", "update"],
        APT_ENV,
        Duration::from_secs(900),
    )
    .await?;
    let text = out.combined();
    log.push_str(&text);
    let errs = apt_update_errors(&text);
    if !out.ok() || !errs.is_empty() {
        let detail = if errs.is_empty() { apt_error_message(&text) } else { errs.iter().take(4).cloned().collect::<Vec<_>>().join(" | ") };
        bail!("dépôts injoignables ou en erreur (apt-get update, code {}) : {detail}", out.code);
    }
    Ok(())
}

async fn pending(log: &mut String) -> Result<Vec<AvailableUpdate>> {
    let out = run("apt-get", &["-s", "-q", "-o", "Debug::NoLocking=1", "dist-upgrade"], APT_ENV, Duration::from_secs(300)).await?;
    if !out.ok() {
        log.push_str(&out.combined());
        bail!(
            "simulation apt-get dist-upgrade échouée (code {}) : {} — utilisez « Réparer » sur le host",
            out.code,
            apt_error_message(&out.combined())
        );
    }
    Ok(out.stdout.lines().filter_map(parse_inst).collect())
}

/// Paquets dans un état incohérent (`dpkg --audit`) : texte vide si tout va bien.
pub async fn dpkg_audit() -> String {
    match run("dpkg", &["--audit"], APT_ENV, Duration::from_secs(60)).await {
        Ok(o) => o.stdout.trim().to_string(),
        Err(_) => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Redémarrage requis
// ---------------------------------------------------------------------------

/// Version Debian du paquet noyau qui a servi à construire le noyau en cours, lue
/// dans `/proc/version`. La ligne contient AUSSI la version du compilateur
/// (`gcc-14 (Debian 14.2.0-19)`) : la version du noyau est la DERNIÈRE occurrence.
pub fn kernel_build_version(proc_version: &str) -> Option<&str> {
    let (_, rest) = proc_version.rsplit_once("Debian ")?;
    rest.split_whitespace().next().filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// Marqueur explicite posé par certains paquets (`/run/reboot-required`).
pub fn reboot_marker() -> bool {
    std::path::Path::new("/run/reboot-required").exists() || std::path::Path::new("/var/run/reboot-required").exists()
}

pub async fn reboot_required() -> bool {
    if reboot_marker() {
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
    if let Some(built) = kernel_build_version(&proc_version) {
        if let Ok(o) = run("dpkg-query", &["-W", "-f", "${Version}", &format!("linux-image-{running}")], APT_ENV, Duration::from_secs(30)).await {
            if o.ok() && !o.stdout.trim().is_empty() && o.stdout.trim() != built {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Collecte
// ---------------------------------------------------------------------------

pub async fn collect(refresh: bool) -> Result<Collected> {
    let mut warnings = vec![];
    let mut update_error = None;
    let mut log = String::new();
    if refresh {
        if let Err(e) = apt_update(&mut log).await {
            tracing::warn!("{e}");
            update_error = Some(e.to_string());
        }
    }
    let packages = installed().await?;
    let updates = match pending(&mut log).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("{e}");
            update_error = Some(match update_error {
                Some(prev) => format!("{prev} ; {e}"),
                None => e.to_string(),
            });
            vec![]
        }
    };
    let audit = dpkg_audit().await;
    if !audit.is_empty() {
        warnings.push(format!(
            "paquets dans un état incohérent (dpkg --audit) : {} — utilisez « Réparer »",
            audit.lines().filter(|l| l.starts_with(' ')).map(str::trim).take(10).collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(Collected { os_info: os_info(), packages, updates, reboot_required: reboot_required().await, warnings, update_error })
}

/// État dpkg réel : version de chaque paquet présent (même mal installé), et
/// ensemble des paquets qui ne sont pas correctement installés (`iU`, `iF`, `iH`…).
async fn pkg_states() -> Result<(HashMap<String, String>, HashSet<String>)> {
    let out = run("dpkg-query", &["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"], APT_ENV, Duration::from_secs(120)).await?;
    if !out.ok() {
        bail!("dpkg-query: {}", out.stderr);
    }
    Ok(parse_pkg_states(&out.stdout))
}

pub fn parse_pkg_states(text: &str) -> (HashMap<String, String>, HashSet<String>) {
    let mut versions = HashMap::new();
    let mut broken = HashSet::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 3 {
            continue;
        }
        // 2e lettre : état réel (n = absent, c = fichiers de conf seuls).
        let state = f[0].chars().nth(1).unwrap_or('n');
        if state == 'n' || state == 'c' {
            continue;
        }
        versions.insert(f[1].to_string(), f[2].to_string());
        if !f[0].starts_with("ii") {
            broken.insert(f[1].to_string());
        }
    }
    (versions, broken)
}

/// Bilan réel d'un patch, à partir de l'état dpkg avant/après (et non du code de
/// retour d'apt) : (MAJ demandées appliquées, MAJ demandées non appliquées,
/// autres paquets modifiés ou ajoutés, paquets disparus).
pub fn diff_versions(
    before: &HashMap<String, String>,
    after: &HashMap<String, String>,
    broken: &HashSet<String>,
    eligible: &[AvailableUpdate],
) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let mut applied = vec![];
    let mut failed = vec![];
    for u in eligible {
        let now = after.get(&u.id);
        // Dépaqueté mais non configuré : PAS appliqué.
        let done = !broken.contains(&u.id) && now.is_some() && (now == u.new_version.as_ref() || now != before.get(&u.id));
        if done {
            applied.push(u.id.clone());
        } else {
            failed.push(u.id.clone());
        }
    }
    let mut extra: Vec<String> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v) && !eligible.iter().any(|u| &u.id == *k))
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    extra.sort();
    let mut removed: Vec<String> = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
    removed.sort();
    (applied, failed, extra, removed)
}

/// Termine une installation interrompue (paquets dépaquetés mais non configurés).
async fn configure_pending(unit: Option<&str>, log: &mut String) -> Result<()> {
    let audit = dpkg_audit().await;
    if audit.is_empty() {
        return Ok(());
    }
    log.push_str(&format!("\n$ dpkg --configure -a (installation précédente inachevée)\n{audit}\n"));
    let fix = run_pkg(unit.map(|u| format!("{u}-configure")).as_deref(), "dpkg", DPKG_CONFIGURE, Duration::from_secs(3600)).await?;
    log.push_str(&fix.combined());
    if !fix.ok() {
        bail!("dpkg --configure -a a échoué (code {}) : {}", fix.code, apt_error_message(&fix.combined()));
    }
    Ok(())
}

pub async fn upgrade(eligible: &[AvailableUpdate], full: bool, unit: Option<&str>, log: &mut String) -> Result<ApplyOutcome> {
    // Toujours terminer d'abord une installation inachevée : un paquet déjà à la
    // nouvelle version mais non configuré n'apparaît plus dans les MAJ.
    let mut error = configure_pending(unit, log).await.err().map(|e| format!("{e:#}"));
    if eligible.is_empty() {
        log.push_str("Aucune mise à jour éligible.\n");
        return Ok(ApplyOutcome { error, ..Default::default() });
    }
    let (before, _) = pkg_states().await?;
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    let names: Vec<String> = eligible.iter().map(|u| u.id.clone()).collect();
    if full {
        args.push("dist-upgrade");
    } else {
        args.extend(["install", "--only-upgrade"]);
        args.extend(names.iter().map(|s| s.as_str()));
    }
    if error.is_none() {
        log.push_str(&format!("$ apt-get {}\n", args.join(" ")));
        match run_pkg(unit, "apt-get", &args, Duration::from_secs(3 * 3600)).await {
            Ok(out) => {
                log.push_str(&out.combined());
                if !out.ok() {
                    error = Some(format!("apt-get a échoué (code {}) : {}", out.code, apt_error_message(&out.combined())));
                }
            }
            Err(e) => error = Some(format!("apt-get : {e:#}")),
        }
    }
    let (after, broken) = pkg_states().await?;
    let (applied, failed, extra, removed) = diff_versions(&before, &after, &broken, eligible);
    if !extra.is_empty() {
        log.push_str(&format!("\nAutres paquets installés ou mis à jour ({}) : {}\n", extra.len(), extra.join(", ")));
    }
    if !removed.is_empty() {
        log.push_str(&format!("Paquets supprimés ({}) : {}\n", removed.len(), removed.join(", ")));
    }
    Ok(ApplyOutcome { applied, failed, removed, reboot_required: false, error })
}

// ---------------------------------------------------------------------------
// Réparation
// ---------------------------------------------------------------------------

/// Actions prévues par `apt-get -s -f install` : (installations/mises à jour, suppressions).
pub fn parse_fix_simulation(output: &str) -> (Vec<String>, Vec<String>) {
    let mut inst = vec![];
    let mut remv = vec![];
    for l in output.lines() {
        if let Some(r) = l.strip_prefix("Inst ") {
            inst.push(r.split_whitespace().next().unwrap_or(r).to_string());
        } else if let Some(r) = l.strip_prefix("Remv ") {
            remv.push(r.split_whitespace().next().unwrap_or(r).to_string());
        }
    }
    (inst, remv)
}

/// Réparation : aperçu (`apply = false`) ou application. Renvoie (journal, supprimés, erreur).
pub async fn repair(apply: bool, allow_remove: &[String], unit: Option<&str>, log: &mut String) -> (Vec<String>, Option<String>) {
    let audit = dpkg_audit().await;
    log.push_str(&format!(
        "État dpkg (dpkg --audit) : {}\n",
        if audit.is_empty() { "cohérent".to_string() } else { format!("\n{audit}") }
    ));
    let sim = match run("apt-get", &["-s", "-q", "-o", "Debug::NoLocking=1", "-f", "install"], APT_ENV, Duration::from_secs(300)).await {
        Ok(o) => o,
        Err(e) => return (vec![], Some(format!("simulation impossible : {e:#}"))),
    };
    let (inst, remv) = parse_fix_simulation(&sim.stdout);
    log.push_str("\n$ apt-get -s -f install\n");
    log.push_str(&sim.combined());
    log.push_str(&format!(
        "\nRéparation prévue : {} paquet(s) à installer/configurer, {} à SUPPRIMER{}\n",
        inst.len(),
        remv.len(),
        if remv.is_empty() { String::new() } else { format!(" : {}", remv.join(", ")) }
    ));
    if !sim.ok() {
        return (remv, Some(format!("apt ne sait pas réparer automatiquement : {}", apt_error_message(&sim.combined()))));
    }
    if !apply {
        if audit.is_empty() && inst.is_empty() && remv.is_empty() {
            log.push_str("Rien à réparer.\n");
        }
        return (remv, None);
    }
    let unexpected: Vec<&String> = remv.iter().filter(|r| !allow_remove.contains(r)).collect();
    if !unexpected.is_empty() {
        return (
            vec![],
            Some(format!(
                "réparation refusée : elle supprimerait des paquets absents de l'aperçu validé ({}) ; relancez un aperçu",
                unexpected.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            )),
        );
    }
    log.push_str("\n$ dpkg --configure -a\n");
    match run_pkg(unit.map(|u| format!("{u}-configure")).as_deref(), "dpkg", DPKG_CONFIGURE, Duration::from_secs(3600)).await {
        Ok(o) => log.push_str(&o.combined()),
        Err(e) => return (vec![], Some(format!("dpkg --configure -a : {e:#}"))),
    }
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    args.extend(["-f", "install"]);
    log.push_str(&format!("\n$ apt-get {}\n", args.join(" ")));
    let out = match run_pkg(unit, "apt-get", &args, Duration::from_secs(3 * 3600)).await {
        Ok(o) => o,
        Err(e) => return (vec![], Some(format!("apt-get -f install : {e:#}"))),
    };
    log.push_str(&out.combined());
    let left = dpkg_audit().await;
    if !out.ok() {
        return (remv, Some(format!("apt-get -f install a échoué (code {}) : {}", out.code, apt_error_message(&out.combined()))));
    }
    if !left.is_empty() {
        return (remv, Some(format!("paquets toujours incohérents après réparation : {left}")));
    }
    log.push_str("\nRéparation terminée : système de paquets cohérent.\n");
    (remv, None)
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

    /// Bug 1 : la première occurrence de « Debian » est celle de gcc, pas du noyau.
    #[test]
    fn kernel_version_from_proc_version() {
        let line = "Linux version 6.12.94+deb13-amd64 (debian-kernel@lists.debian.org) (x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, \
                    GNU ld (GNU Binutils for Debian) 2.44) #1 SMP PREEMPT_DYNAMIC Debian 6.12.94-1 (2026-06-20)";
        assert_eq!(kernel_build_version(line), Some("6.12.94-1"));
        // Noyau non Debian : pas de version exploitable.
        assert_eq!(kernel_build_version("Linux version 6.8.0 (gcc (GCC) 13.2.0) #1 SMP"), None);
        assert_eq!(kernel_build_version("Linux version 6.8.0 (Debian clang) #1 SMP"), None);
    }

    /// Bug 2 : `apt-get update` rend 0 alors que tous les dépôts ont échoué.
    #[test]
    fn update_errors_detected() {
        let out = "Ign:1 http://deb.debian.org/debian trixie InRelease\n\
                   Err:1 http://deb.debian.org/debian trixie InRelease\n  Temporary failure resolving 'deb.debian.org'\n\
                   Reading package lists...\n\
                   W: Failed to fetch http://deb.debian.org/debian/dists/trixie/InRelease  Temporary failure resolving 'deb.debian.org'\n\
                   W: Some index files failed to download. They have been ignored, or old ones used instead.\n";
        let e = apt_update_errors(out);
        assert_eq!(e.len(), 2);
        assert!(e[0].starts_with("W: Failed to fetch"));
        // Avec APT::Update::Error-Mode=any (apt ≥ 2.7), les mêmes messages en « E: ».
        let any = "Err:1 http://x.invalid/debian trixie InRelease\n  Could not resolve 'x.invalid'\n\
                   E: Failed to fetch http://x.invalid/debian/dists/trixie/InRelease  Could not resolve 'x.invalid'\n\
                   E: Some index files failed to download. They have been ignored, or old ones used instead.\n";
        assert_eq!(apt_update_errors(any).len(), 2);
        // Essais intermédiaires suivis d'un succès (vu sur un dépôt local) : pas une erreur.
        let retry = "Get:3 file:/srv/repo ./ Packages\nErr:3 file:/srv/repo ./ Packages\nGet:3 file:/srv/repo ./ Packages [692 B]\nReading package lists...\n";
        assert!(apt_update_errors(retry).is_empty());
        let ok = "Hit:1 http://deb.debian.org/debian trixie InRelease\nGet:2 http://security.debian.org trixie-security InRelease [43.4 kB]\n\
                  Reading package lists...\nW: http://repo.example/dists/x/InRelease: Key is stored in legacy trusted.gpg keyring\n";
        assert!(apt_update_errors(ok).is_empty());
    }

    /// Bug 5 : le vrai message d'apt est remonté.
    #[test]
    fn apt_error_lines() {
        let out = "Reading package lists...\nBuilding dependency tree...\nYou might want to run 'apt --fix-broken install' to correct these.\n\
                   The following packages have unmet dependencies:\n libfoo1 : Depends: libbar (>= 2) but 1 is installed\n\
                   E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).\n";
        assert_eq!(apt_error_message(out), "E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).");
        assert_eq!(apt_error_message("a\nb\nc\nd\n"), "b | c | d");
    }

    /// Bug 5 : aperçu de la réparation, suppressions comprises.
    #[test]
    fn fix_simulation() {
        let out = "NOTE: This is only a simulation!\nRemv libold1 [1.0-1]\nInst libbar [1-1] (2-1 Debian:13/stable [amd64])\n\
                   Conf libbar (2-1 Debian:13/stable [amd64])\nConf libfoo1 (3-1 Debian:13/stable [amd64])\n";
        let (inst, remv) = parse_fix_simulation(out);
        assert_eq!(inst, ["libbar"]);
        assert_eq!(remv, ["libold1"]);
    }

    /// Bug 4 : apt tourne dans une unité systemd à part, avec l'environnement apt.
    #[test]
    fn systemd_run_command() {
        let unit = patch_unit(42, "patch");
        assert_eq!(unit, "homeostat-patch-42");
        let a = systemd_run_args(&unit, "apt-get", &["-y", "dist-upgrade"]);
        assert_eq!(a[0], "--unit=homeostat-patch-42");
        assert!(a.contains(&"--wait".to_string()) && a.contains(&"--pipe".to_string()));
        assert!(a.contains(&"--setenv=DEBIAN_FRONTEND=noninteractive".to_string()));
        let p = a.iter().position(|x| x == "apt-get").unwrap();
        assert_eq!(&a[p..], ["apt-get", "-y", "dist-upgrade"]);
    }

    /// Point 8 : le bilan vient de l'état réel des paquets, même si apt a échoué.
    #[test]
    fn diff_after_partial_failure() {
        let up = |id: &str, new: &str| AvailableUpdate {
            id: id.into(),
            name: id.into(),
            current_version: Some("1".into()),
            new_version: Some(new.into()),
            source: PackageSource::Apt,
            security: false,
            kb: None,
            severity: None,
            origin: None,
            category: None,
        };
        let m = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<HashMap<_, _>>();
        let before = m(&[("a", "1"), ("b", "1"), ("c", "1"), ("old", "1")]);
        let after = m(&[("a", "2"), ("b", "1"), ("c", "2"), ("dep", "5")]);
        let none = HashSet::new();
        let (applied, failed, extra, removed) = diff_versions(&before, &after, &none, &[up("a", "2"), up("b", "2"), up("c", "2")]);
        assert_eq!(applied, ["a", "c"]);
        assert_eq!(failed, ["b"]);
        assert_eq!(extra, ["dep 5"]);
        assert_eq!(removed, ["old"]);

        // Cas réel : postinst en échec → paquet en « iF » à la nouvelle version.
        let (after, broken) = parse_pkg_states(
            "ii \thomeostat-test-ok\t2.0\niF \thomeostat-test-postinst\t2.0\nrc \tvieux-paquet\t0.9\nun \tjamais-installe\t\n",
        );
        assert_eq!(after.len(), 2);
        let before = m(&[("homeostat-test-ok", "1.0"), ("homeostat-test-postinst", "1.0")]);
        let (applied, failed, _, removed) =
            diff_versions(&before, &after, &broken, &[up("homeostat-test-ok", "2.0"), up("homeostat-test-postinst", "2.0")]);
        assert_eq!(applied, ["homeostat-test-ok"]);
        assert_eq!(failed, ["homeostat-test-postinst"]);
        assert!(removed.is_empty(), "un paquet mal configuré n'est pas supprimé");
    }
}
