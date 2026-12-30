//! Windows : Windows Update (API WUA via PowerShell), winget et inventaire registre.

use crate::config::Paths;
use crate::live;
use crate::sysinfo::{run, run_live, Output};
use crate::winget_parse::parse_upgrade_table;
use crate::Collected;
use anyhow::{bail, Context, Result};
use homeostat_common::*;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use winreg::enums::*;
use winreg::RegKey;

const WU_SCAN: &str = include_str!("scripts/wu_scan.ps1");
const WU_INSTALL: &str = include_str!("scripts/wu_install.ps1");
const PHYSICAL_DISKS: &str = include_str!("scripts/physical_disks.ps1");
const JSON_MARK: &str = "##PW_JSON##";

fn powershell() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Écrit un script PowerShell dans le dossier de l'agent et l'exécute.
pub async fn run_file(
    paths: &Paths,
    name: &str,
    body: &str,
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output> {
    let dir = paths.tmp();
    std::fs::create_dir_all(&dir)?;
    // Nom imprévisible + création exclusive : un fichier déposé à l'avance ne peut pas
    // être exécuté à la place du script (le dossier est de plus réservé à SYSTEM/Admins).
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file = dir.join(format!("{name}-{}-{nonce:x}.ps1", std::process::id()));
    // BOM UTF-8 : indispensable pour que Windows PowerShell 5.1 lise les accents.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(body.as_bytes());
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)?;
        f.write_all(&bytes)?;
    }
    let f = file.to_string_lossy().to_string();
    let out = run_live(
        &powershell(),
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &f,
        ],
        envs,
        timeout,
    )
    .await;
    let _ = std::fs::remove_file(&file);
    out
}

/// Exécute un script PowerShell embarqué ; `params` est exposé dans `$PW`.
async fn run_ps(
    paths: &Paths,
    name: &str,
    script: &str,
    params: &serde_json::Value,
    timeout: Duration,
) -> Result<(String, serde_json::Value)> {
    let body = format!(
        "$PW = ConvertFrom-Json @'\n{}\n'@\n{}",
        serde_json::to_string(params)?,
        script
    );
    let out = run_file(paths, name, &body, &[], timeout).await?;
    let mut log = String::new();
    let mut json = None;
    for l in out.stdout.lines() {
        if let Some(j) = l.trim().strip_prefix(JSON_MARK) {
            json = Some(serde_json::from_str(j).with_context(|| format!("JSON {name} invalide"))?);
        } else {
            log.push_str(l);
            log.push('\n');
        }
    }
    if !out.stderr.trim().is_empty() {
        log.push_str(&out.stderr);
    }
    match json {
        Some(j) => Ok((log, j)),
        None => bail!("{name} a échoué (code {}) : {}", out.code, log.trim()),
    }
}

// ---------------------------------------------------------------------------
// Inventaire
// ---------------------------------------------------------------------------

pub fn os_info() -> OsInfo {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let cv = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .ok();
    let get = |k: &str| {
        cv.as_ref()
            .and_then(|c| c.get_value::<String, _>(k).ok())
            .unwrap_or_default()
    };
    let ubr: u32 = cv
        .as_ref()
        .and_then(|c| c.get_value("UBR").ok())
        .unwrap_or(0);
    let build = get("CurrentBuild");
    let mut name = get("ProductName");
    if build.parse::<u32>().unwrap_or(0) >= 22000 && name.contains("Windows 10") {
        name = name.replace("Windows 10", "Windows 11");
    }
    let display = get("DisplayVersion");
    let major: u32 = cv
        .as_ref()
        .and_then(|c| c.get_value("CurrentMajorVersionNumber").ok())
        .unwrap_or(10);
    let minor: u32 = cv
        .as_ref()
        .and_then(|c| c.get_value("CurrentMinorVersionNumber").ok())
        .unwrap_or(0);
    OsInfo {
        name: if display.is_empty() {
            name
        } else {
            format!("{name} {display}")
        },
        version: format!("{build}.{ubr}"),
        kernel: format!("NT {major}.{minor}.{build}"),
        arch: std::env::consts::ARCH.to_string(),
    }
}

fn read_uninstall(
    root: &RegKey,
    flag: u32,
    arch: &str,
    user: Option<&str>,
    seen: &mut HashSet<(String, String)>,
    out: &mut Vec<InstalledPackage>,
) {
    for sub in root.enum_keys().filter_map(|k| k.ok()) {
        let Ok(k) = root.open_subkey_with_flags(&sub, KEY_READ | flag) else {
            continue;
        };
        let Ok(name) = k.get_value::<String, _>("DisplayName") else {
            continue;
        };
        let sys: u32 = k.get_value("SystemComponent").unwrap_or(0);
        let parent: Result<String, _> = k.get_value("ParentKeyName");
        if name.trim().is_empty() || sys == 1 || parent.is_ok() {
            continue;
        }
        let version: String = k.get_value("DisplayVersion").unwrap_or_default();
        if !seen.insert((name.clone(), version.clone())) {
            continue;
        }
        out.push(InstalledPackage {
            name,
            version,
            source: PackageSource::Registry,
            publisher: k
                .get_value::<String, _>("Publisher")
                .ok()
                .filter(|s| !s.is_empty()),
            arch: Some(arch.into()),
            user: user.map(String::from),
            homepage: None,
            origin: None,
        });
    }
}

/// Applications installées : pour la machine (`HKLM`, vues 64 et 32 bits) et pour
/// chaque utilisateur dont la ruche est chargée (`HKEY_USERS\<SID>`, session ouverte).
fn registry_apps() -> Vec<InstalledPackage> {
    let mut out = vec![];
    let mut seen = HashSet::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let Ok(root) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | flag,
        ) else {
            continue;
        };
        read_uninstall(
            &root,
            flag,
            if flag == KEY_WOW64_32KEY {
                "x86"
            } else {
                "x64"
            },
            None,
            &mut seen,
            &mut out,
        );
    }
    let hku = RegKey::predef(HKEY_USERS);
    let profiles = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
        .ok();
    for sid in hku
        .enum_keys()
        .filter_map(|k| k.ok())
        .filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes"))
    {
        let Ok(root) = hku.open_subkey(format!(
            r"{sid}\Software\Microsoft\Windows\CurrentVersion\Uninstall"
        )) else {
            continue;
        };
        let user = profiles
            .as_ref()
            .and_then(|p| p.open_subkey(&sid).ok())
            .and_then(|k| k.get_value::<String, _>("ProfileImagePath").ok())
            .and_then(|p| p.rsplit('\\').next().map(String::from))
            .unwrap_or_else(|| sid.clone());
        read_uninstall(&root, 0, "x64", Some(&user), &mut seen, &mut out);
    }
    out.sort_by_key(|p| p.name.to_lowercase());
    out
}

/// Avertissement : applications par utilisateur, que le winget de SYSTEM ne voit pas.
pub fn per_user_warning(packages: &[InstalledPackage]) -> Option<String> {
    let user_apps: Vec<&InstalledPackage> = packages.iter().filter(|p| p.user.is_some()).collect();
    if user_apps.is_empty() {
        return None;
    }
    let mut users: Vec<&str> = user_apps.iter().filter_map(|p| p.user.as_deref()).collect();
    users.sort();
    users.dedup();
    Some(format!(
        "{} application(s) installée(s) pour un seul utilisateur ({}) : non mises à jour par Homeostat (winget tourne en SYSTEM)",
        user_apps.len(),
        users.join(", ")
    ))
}

pub fn reboot_pending_registry() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired").is_ok()
        || hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending").is_ok()
}

#[derive(Deserialize)]
struct WuScan {
    #[serde(default)]
    updates: Vec<WuUpdate>,
    #[serde(default)]
    reboot_required: bool,
}

#[derive(Deserialize)]
struct WuUpdate {
    id: String,
    title: String,
    #[serde(default)]
    kb: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    security: bool,
    /// driver | preview | upgrade | ""
    #[serde(default)]
    category: String,
}

async fn wu_scan(paths: &Paths) -> Result<(Vec<AvailableUpdate>, bool)> {
    let (_log, j) = run_ps(
        paths,
        "wu_scan",
        WU_SCAN,
        &serde_json::json!({}),
        Duration::from_secs(1800),
    )
    .await?;
    let s: WuScan = serde_json::from_value(j)?;
    let ups = s
        .updates
        .into_iter()
        .map(|u| AvailableUpdate {
            id: u.id,
            name: u.title,
            current_version: None,
            new_version: None,
            source: PackageSource::WindowsUpdate,
            security: u.security,
            kb: Some(u.kb).filter(|k| !k.is_empty()),
            severity: Some(u.severity).filter(|s| !s.is_empty()),
            origin: None,
            category: Some(u.category).filter(|c| !c.is_empty()),
            held: false,
            ..Default::default()
        })
        .collect();
    Ok((ups, s.reboot_required))
}

/// winget.exe n'est pas dans le PATH du compte SYSTEM : on le cherche dans WindowsApps.
pub fn winget_path() -> Option<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let apps = PathBuf::from(pf).join("WindowsApps");
    let mut cands: Vec<PathBuf> = std::fs::read_dir(&apps)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("Microsoft.DesktopAppInstaller_")
                && (n.contains("_x64__") || n.contains("_arm64__"))
        })
        .map(|e| e.path().join("winget.exe"))
        .filter(|p| p.exists())
        .collect();
    cands.sort_by(|a, b| crate::sysinfo::natural_cmp(&a.to_string_lossy(), &b.to_string_lossy()));
    cands.pop().or_else(|| {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        let p = PathBuf::from(local).join(r"Microsoft\WindowsApps\winget.exe");
        p.exists().then_some(p)
    })
}

async fn winget_scan() -> Result<Vec<AvailableUpdate>> {
    let Some(w) = winget_path() else {
        bail!("winget introuvable (App Installer non installé)")
    };
    let out = run(
        &w.to_string_lossy(),
        &[
            "upgrade",
            "--include-unknown",
            "--accept-source-agreements",
            "--disable-interactivity",
        ],
        &[],
        Duration::from_secs(600),
    )
    .await?;
    Ok(parse_upgrade_table(&out.stdout)
        .into_iter()
        .filter(|r| {
            r.source.is_empty()
                || r.source.eq_ignore_ascii_case("winget")
                || r.source.eq_ignore_ascii_case("msstore")
        })
        .map(|r| AvailableUpdate {
            id: r.id,
            name: r.name,
            current_version: Some(r.version),
            new_version: Some(r.available),
            source: PackageSource::Winget,
            security: false,
            kb: None,
            severity: None,
            origin: Some(r.source).filter(|s| !s.is_empty()),
            category: None,
            held: false,
            ..Default::default()
        })
        .collect())
}

pub async fn collect(paths: &Paths) -> Result<Collected> {
    let mut warnings = vec![];
    let mut updates = vec![];
    let mut update_error = None;
    let mut reboot = reboot_pending_registry();
    match wu_scan(paths).await {
        Ok((u, r)) => {
            updates.extend(u);
            reboot |= r;
        }
        Err(e) => {
            tracing::warn!("Windows Update: {e:#}");
            update_error = Some(format!("Windows Update : {e}"));
        }
    }
    match winget_scan().await {
        Ok(u) => updates.extend(u),
        Err(e) => {
            tracing::warn!("winget: {e:#}");
            warnings.push(format!("winget: {e}"));
        }
    }
    let packages = registry_apps();
    warnings.extend(per_user_warning(&packages));
    let boot = boot_state().await;
    Ok(Collected {
        os_info: os_info(),
        packages,
        updates,
        reboot_required: reboot,
        warnings,
        update_error,
        disks: disk_usage().await,
        hardware: hardware().await,
        boot_time: boot.as_ref().and_then(|b| b.boot_time()),
        failed_units: boot.map(|b| b.failed).unwrap_or_default(),
        repos: None,
    })
}

/// Heure de démarrage et services automatiques arrêtés sur une erreur
/// (code de sortie ≠ 0 ; 1077 = « jamais démarré depuis le boot », normal).
#[derive(Deserialize, Default)]
pub struct BootState {
    #[serde(default)]
    boot: String,
    #[serde(default, deserialize_with = "one_or_many")]
    failed: Vec<String>,
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        One(String),
        Many(Vec<String>),
        None(()),
    }
    Ok(match Option::<V>::deserialize(d)? {
        Some(V::One(s)) => vec![s],
        Some(V::Many(v)) => v,
        _ => vec![],
    })
}

impl BootState {
    pub fn boot_time(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        chrono::DateTime::parse_from_rfc3339(&self.boot)
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc))
    }
}

async fn boot_state() -> Option<BootState> {
    // Juste après un démarrage, laisser aux services automatiques (différés compris,
    // ~2 min) le temps de démarrer ou d'échouer.
    let cmd = "$o = Get-CimInstance Win32_OperatingSystem; \
$up = ((Get-Date) - $o.LastBootUpTime).TotalSeconds; if ($up -ge 0 -and $up -lt 240) { Start-Sleep -Seconds (240 - $up) }; \
$f = @(Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State='Stopped' AND ExitCode<>0 AND ExitCode<>1077\" | ForEach-Object { $_.Name }); \
@{ boot = $o.LastBootUpTime.ToUniversalTime().ToString('o'); failed = $f } | ConvertTo-Json -Compress";
    match run(
        &powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", cmd],
        &[],
        Duration::from_secs(330),
    )
    .await
    {
        Ok(o) if o.ok() => serde_json::from_str(o.stdout.trim()).ok(),
        Ok(o) => {
            tracing::warn!("démarrage / services : {}", o.combined().trim());
            None
        }
        Err(e) => {
            tracing::warn!("démarrage / services : {e:#}");
            None
        }
    }
}

/// Processeurs et mémoire. WMI compte la mémoire en Kio.
async fn hardware() -> Option<Hardware> {
    let cmd =
        "$c = @(Get-CimInstance Win32_Processor); $o = Get-CimInstance Win32_OperatingSystem; \
@{ cpu = [string]$c[0].Name; sockets = $c.Count; \
cores = [int]($c | Measure-Object NumberOfCores -Sum).Sum; \
threads = [int]($c | Measure-Object NumberOfLogicalProcessors -Sum).Sum; \
memory_bytes = [uint64]$o.TotalVisibleMemorySize * 1024; \
memory_available_bytes = [uint64]$o.FreePhysicalMemory * 1024 } | ConvertTo-Json -Compress";
    match run(
        &powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", cmd],
        &[],
        Duration::from_secs(60),
    )
    .await
    {
        Ok(o) if o.ok() => match serde_json::from_str::<Hardware>(o.stdout.trim()) {
            Ok(mut hw) => {
                hw.cpu = hw.cpu.split_whitespace().collect::<Vec<_>>().join(" ");
                Some(hw)
            }
            Err(e) => {
                tracing::warn!("processeur et mémoire : {e}");
                None
            }
        },
        Ok(o) => {
            tracing::warn!("processeur et mémoire : {}", o.combined().trim());
            None
        }
        Err(e) => {
            tracing::warn!("processeur et mémoire : {e:#}");
            None
        }
    }
}

/// Disques locaux fixes (Win32_LogicalDisk, DriveType 3).
async fn disk_usage() -> Vec<DiskUsage> {
    let cmd = "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,Size,FreeSpace | ConvertTo-Json -Compress";
    match run(
        &powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", cmd],
        &[],
        Duration::from_secs(60),
    )
    .await
    {
        Ok(o) if o.ok() => parse_logical_disks(&o.stdout),
        Ok(o) => {
            tracing::warn!("espace disque : {}", o.combined().trim());
            vec![]
        }
        Err(e) => {
            tracing::warn!("espace disque : {e:#}");
            vec![]
        }
    }
}

/// Sortie JSON de `Win32_LogicalDisk` : un objet (un seul disque) ou un tableau.
pub fn parse_logical_disks(json: &str) -> Vec<DiskUsage> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct D {
        #[serde(rename = "DeviceID")]
        device_id: String,
        size: Option<u64>,
        free_space: Option<u64>,
    }
    let v: Vec<D> = match serde_json::from_str::<serde_json::Value>(json.trim()) {
        Ok(serde_json::Value::Array(a)) => a
            .into_iter()
            .filter_map(|x| serde_json::from_value(x).ok())
            .collect(),
        Ok(x @ serde_json::Value::Object(_)) => {
            serde_json::from_value(x).ok().into_iter().collect()
        }
        _ => vec![],
    };
    v.into_iter()
        .filter_map(|d| {
            Some(DiskUsage {
                mount: d.device_id,
                total_bytes: d.size?,
                free_bytes: d.free_space?,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct WuInstall {
    #[serde(default)]
    results: Vec<WuResult>,
    #[serde(default)]
    reboot_required: bool,
}

#[derive(Deserialize)]
struct WuResult {
    id: String,
    code: i32,
}

/// Retourne (appliquées, en échec, redémarrage requis).
pub async fn upgrade(
    paths: &Paths,
    eligible: &[AvailableUpdate],
    log: &mut String,
) -> Result<(Vec<String>, Vec<String>, bool)> {
    let mut applied = vec![];
    let mut failed = vec![];
    let mut reboot = false;
    live::expect(eligible.len(), vec![]);
    live::step(JobStep::Download);

    let wu_ids: Vec<&str> = eligible
        .iter()
        .filter(|u| u.source == PackageSource::WindowsUpdate)
        .map(|u| u.id.as_str())
        .collect();
    if !wu_ids.is_empty() {
        log.push_str(&format!(
            "== Windows Update : {} mise(s) à jour ==\n",
            wu_ids.len()
        ));
        live::sync(log);
        match run_ps(
            paths,
            "wu_install",
            WU_INSTALL,
            &serde_json::json!({ "ids": wu_ids }),
            Duration::from_secs(4 * 3600),
        )
        .await
        {
            Ok((l, j)) => {
                log.push_str(&l);
                let r: WuInstall = serde_json::from_value(j)?;
                reboot |= r.reboot_required;
                for x in r.results {
                    if x.code == 2 || x.code == 3 {
                        applied.push(x.id);
                    } else {
                        failed.push(x.id);
                    }
                }
            }
            Err(e) => {
                log.push_str(&format!("ERREUR Windows Update : {e:#}\n"));
                failed.extend(wu_ids.iter().map(|s| s.to_string()));
            }
        }
    }

    let wg: Vec<&AvailableUpdate> = eligible
        .iter()
        .filter(|u| u.source == PackageSource::Winget)
        .collect();
    if !wg.is_empty() {
        log.push_str(&format!("== winget : {} application(s) ==\n", wg.len()));
        live::step(JobStep::Install);
        match winget_path() {
            None => {
                log.push_str("winget introuvable\n");
                failed.extend(wg.iter().map(|u| u.id.clone()));
            }
            Some(w) => {
                for u in wg {
                    log.push_str(&format!(
                        "$ winget upgrade --id {} --exact --silent\n",
                        u.id
                    ));
                    live::sync(log);
                    live::done(applied.len() + failed.len());
                    let out = run_live(
                        &w.to_string_lossy(),
                        &[
                            "upgrade",
                            "--id",
                            &u.id,
                            "--exact",
                            "--silent",
                            "--include-unknown",
                            "--accept-package-agreements",
                            "--accept-source-agreements",
                            "--disable-interactivity",
                        ],
                        &[],
                        Duration::from_secs(3600),
                    )
                    .await;
                    match out {
                        Ok(o) => {
                            let text = o.combined();
                            log.push_str(
                                &text
                                    .lines()
                                    .map(|l| l.rsplit('\r').next().unwrap_or(l))
                                    .filter(|l| !l.trim().is_empty())
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                            log.push('\n');
                            // 0x8A150109 = redémarrage requis pour terminer
                            if o.code == 0 || o.code as u32 == 0x8A15_0109 {
                                applied.push(u.id.clone());
                                reboot |= o.code as u32 == 0x8A15_0109;
                            } else {
                                log.push_str(&format!("échec (code 0x{:08X})\n", o.code as u32));
                                failed.push(u.id.clone());
                            }
                        }
                        Err(e) => {
                            log.push_str(&format!("ERREUR : {e:#}\n"));
                            failed.push(u.id.clone());
                        }
                    }
                }
            }
        }
    }
    live::sync(log);
    live::done(applied.len() + failed.len());
    reboot |= reboot_pending_registry();
    Ok((applied, failed, reboot))
}

pub async fn schedule_reboot(log: &mut String) -> Result<()> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let out = run(
        &format!(r"{root}\System32\shutdown.exe"),
        &[
            "/r",
            "/t",
            "60",
            "/d",
            "p:2:17",
            "/c",
            "Homeostat : redemarrage apres mises a jour",
        ],
        &[],
        Duration::from_secs(30),
    )
    .await?;
    log.push_str(&out.combined());
    if !out.ok() {
        bail!("shutdown.exe a échoué (code {})", out.code);
    }
    Ok(())
}

pub async fn physical_disks(paths: &Paths) -> Result<Vec<serde_json::Value>> {
    let (_, j) = run_ps(
        paths,
        "physical_disks",
        PHYSICAL_DISKS,
        &serde_json::json!({}),
        Duration::from_secs(120),
    )
    .await?;
    Ok(j["disks"].as_array().cloned().unwrap_or_default())
}

/// Service démarré ? Sinon, pourquoi.
pub fn service_running(name: &str) -> Result<(), String> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| e.to_string())?;
    let s = m
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .map_err(|_| "service introuvable".to_string())?;
    match s.query_status().map_err(|e| e.to_string())?.current_state {
        ServiceState::Running => Ok(()),
        s => Err(format!("service non démarré ({s:?})")),
    }
}
