//! Debian (13 « Trixie » et versions récentes) : dpkg / apt.

use crate::live;
use crate::sysinfo::{natural_cmp, run, run_live, Output};
use crate::{ApplyOutcome, Collected};
use anyhow::{bail, Result};
use homeostat_common::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const APT_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("NEEDRESTART_MODE", "l"),
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
];

const APT_OPTS: &[&str] = &[
    "-q",
    "-y",
    "-o",
    "DPkg::Lock::Timeout=600",
    "-o",
    "Dpkg::Use-Pty=0",
    "-o",
    "APT::Color=0",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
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
    let debian_version = std::fs::read_to_string("/etc/debian_version")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    OsInfo {
        name: if get("PRETTY_NAME").is_empty() {
            "Linux".into()
        } else {
            get("PRETTY_NAME")
        },
        version: if debian_version.is_empty() {
            get("VERSION_ID")
        } else {
            debian_version
        },
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

const GITHUB: &str = "https://github.com/";

async fn installed() -> Result<Vec<InstalledPackage>> {
    let out = run(
        "dpkg-query",
        &[
            "-W",
            "-f",
            "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${Homepage}\n",
        ],
        APT_ENV,
        Duration::from_secs(120),
    )
    .await?;
    if !out.ok() {
        bail!("dpkg-query: {}", out.stderr);
    }
    let mut list = parse_installed(&out.stdout);
    // L'origine ne sert qu'à proposer des projets GitHub à suivre : sans elle, rien ne casse.
    let names: Vec<String> = list
        .iter()
        .filter(|p| p.homepage.is_some())
        .map(|p| p.name.clone())
        .collect();
    if !names.is_empty() {
        match origins(&names).await {
            Ok(found) => {
                for p in list.iter_mut().filter(|p| p.homepage.is_some()) {
                    p.origin = found.get(&p.name).cloned();
                }
            }
            Err(e) => tracing::warn!("origine des paquets : {e:#}"),
        }
    }
    Ok(list)
}

fn parse_installed(text: &str) -> Vec<InstalledPackage> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            // « ii » installé, « hi » installé et retenu (apt-mark hold).
            if f.len() < 4 || !(f[0].starts_with("ii") || f[0].starts_with("hi")) {
                return None;
            }
            Some(InstalledPackage {
                name: f[1].to_string(),
                version: f[2].to_string(),
                source: PackageSource::Apt,
                arch: Some(f[3].to_string()),
                publisher: f.get(4).map(|s| s.to_string()).filter(|s| !s.is_empty()),
                user: None,
                homepage: f
                    .get(5)
                    .filter(|h| h.starts_with(GITHUB))
                    .map(|h| h.to_string()),
                origin: None,
            })
        })
        .collect()
}

/// Dépôt de chaque paquet, d'après `apt-cache policy` (lecture seule, sans réseau).
async fn origins(names: &[String]) -> Result<HashMap<String, String>> {
    let policy = |args: Vec<String>| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run("apt-cache", &args, APT_ENV, Duration::from_secs(60)).await?;
        if !out.ok() {
            bail!("apt-cache policy: {}", out.stderr);
        }
        Ok(out.stdout)
    };
    let sources = policy(vec!["policy".into()]).await?;
    let mut text = String::new();
    for chunk in names.chunks(500) {
        let mut args = vec!["policy".to_string(), "--".into()];
        args.extend_from_slice(chunk);
        text += &policy(args).await?;
    }
    Ok(parse_origins(&sources, &text))
}

/// `sources` : `apt-cache policy` ; `packages` : `apt-cache policy <paquets>`. Un paquet
/// connu d'aucun dépôt a une origine vide.
fn parse_origins(sources: &str, packages: &str) -> HashMap<String, String> {
    // « 500 http://deb.debian.org/debian trixie/main amd64 Packages », sans la priorité, qui
    // peut différer d'un paquet à l'autre.
    let source = |l: &str| {
        let (prio, rest) = l.trim().split_once(' ')?;
        let ok = prio.parse::<i32>().is_ok() && rest.contains("://");
        ok.then(|| rest.trim().to_string())
    };
    let mut known: HashMap<String, String> = HashMap::new();
    let mut current = None;
    for l in sources.lines() {
        if let Some(s) = source(l) {
            let host = s
                .split("://")
                .nth(1)
                .and_then(|r| r.split(['/', ' ']).next());
            known.insert(s.clone(), host.unwrap_or_default().to_string());
            current = Some(s);
        } else if let (Some(s), Some(r)) = (&current, l.trim().strip_prefix("release ")) {
            let field = |k: &str| {
                r.split(',')
                    .find_map(|f| f.strip_prefix(k))
                    .filter(|v| !v.is_empty())
            };
            if let Some(o) = field("o=").or_else(|| field("l=")) {
                known.insert(s.clone(), o.to_string());
            }
        }
    }
    let mut found: HashMap<String, String> = HashMap::new();
    let mut name = String::new();
    for l in packages.lines() {
        if !l.starts_with(' ') && l.ends_with(':') {
            name = l.trim_end_matches(':').to_string();
            found.insert(name.clone(), String::new());
        } else if let (Some(s), Some(o)) = (source(l), found.get_mut(&name)) {
            if o.is_empty() {
                *o = known.get(&s).cloned().unwrap_or_default();
            }
        }
    }
    found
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
        severity: if security {
            Some(origin.to_string())
        } else {
            None
        },
        origin: Some(origin.to_string()).filter(|o| !o.is_empty()),
        category: None,
        held: false,
        ..Default::default()
    })
}

// ---------------------------------------------------------------------------
// Exécution d'apt / dpkg hors du service de l'agent
// ---------------------------------------------------------------------------

/// `true` si systemd gère la machine : apt et dpkg sont alors lancés dans une unité
/// transitoire, hors du cgroup de l'agent. Un `systemctl restart homeostat-agent`
/// pendant un patch ne tue plus dpkg en plein milieu (paquets laissés « dépaquetés »).
/// Emplacement de l'agent installé par le paquet ou par install-agent.sh.
pub const AGENT_PROGRAM: &str = "/usr/bin/homeostat-agent";

pub fn has_systemd() -> bool {
    // Lancer une unité demande root : l'agent l'est toujours, les tests non.
    #[cfg(test)]
    if std::fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) != 0) {
        return false;
    }
    std::path::Path::new("/run/systemd/system").is_dir()
}

/// Nom de l'unité transitoire d'un job.
pub fn patch_unit(job: i64, step: &str) -> String {
    format!("homeostat-{step}-{job}")
}

/// Unité transitoire d'une étape d'un job, avec le dossier où vont sa sortie
/// (`<unité>.log`) et l'état du job (`<unité>.json`).
#[derive(Clone, Debug)]
pub struct UnitCtx {
    pub unit: String,
    pub dir: PathBuf,
}

impl UnitCtx {
    pub fn new(job: i64, step: &str, dir: &Path) -> Self {
        UnitCtx {
            unit: patch_unit(job, step),
            dir: dir.to_path_buf(),
        }
    }
    pub fn sub(&self, suffix: &str) -> UnitCtx {
        UnitCtx {
            unit: format!("{}-{suffix}", self.unit),
            dir: self.dir.clone(),
        }
    }
    pub fn log(&self) -> PathBuf {
        self.dir.join(format!("{}.log", self.unit))
    }
    pub fn state(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.unit))
    }
}

/// Ligne de commande `systemd-run` qui lance `program args` dans l'unité `unit`,
/// avec l'environnement `envs`, SANS attendre la fin.
///
/// La sortie va dans un fichier (`log`) et non dans un tube vers l'agent (`--pipe`) :
/// avec un tube, la mort de l'agent fermait le lecteur et la première écriture
/// suivante de dpkg échouait (« Sub-process /usr/bin/dpkg exited unexpectedly »).
/// `RemainAfterExit` garde l'unité chargée après la fin pour lire son vrai code
/// (`systemctl show`) ; l'agent la nettoie ensuite.
pub fn systemd_run_args(
    unit: &str,
    log: &str,
    envs: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Vec<String> {
    let mut v = vec![
        format!("--unit={unit}"),
        "--description=Homeostat : mise à jour".to_string(),
        "--quiet".into(),
        "--service-type=exec".into(),
        "--property=RemainAfterExit=yes".into(),
        format!("--property=StandardOutput=append:{log}"),
        format!("--property=StandardError=append:{log}"),
    ];
    v.extend(envs.iter().map(|(k, val)| format!("--setenv={k}={val}")));
    v.push(program.to_string());
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

/// État d'une unité transitoire, lu par `systemctl show`.
#[derive(Debug, PartialEq)]
pub enum UnitState {
    /// En cours d'exécution.
    Running,
    /// Terminée : code de sortie (128 + n si tuée par le signal n) et `Result` systemd.
    Exited { code: i32, result: String },
    /// Inconnue de systemd (jamais lancée, nettoyée, machine redémarrée).
    Gone,
    /// Pas de réponse exploitable (bus systemd indisponible, pendant une mise à
    /// jour du paquet systemd par exemple) : ne permet de rien conclure.
    Unknown,
}

const UNIT_PROPS: &str =
    "--property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus";

pub fn parse_unit_show(text: &str) -> UnitState {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
    };
    let Some(load) = get("LoadState") else {
        return UnitState::Unknown;
    };
    if load == "not-found" {
        return UnitState::Gone;
    }
    let result = get("Result").unwrap_or("").to_string();
    let status: i32 = get("ExecMainStatus")
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);
    // ExecMainCode : 1 = terminé normalement, 2/3 = tué / core dump, 0 = pas lancé.
    let main_code = get("ExecMainCode").unwrap_or("0");
    let code = match main_code {
        "1" => status,
        "2" | "3" => 128 + status,
        _ => -1,
    };
    match (
        get("ActiveState").unwrap_or(""),
        get("SubState").unwrap_or(""),
    ) {
        ("failed", _) => UnitState::Exited {
            code: if code == 0 { -1 } else { code },
            result,
        },
        ("active", "exited") => UnitState::Exited { code, result },
        ("inactive", _) if main_code != "0" || (!result.is_empty() && result != "success") => {
            UnitState::Exited { code, result }
        }
        ("inactive", _) => UnitState::Gone,
        ("", _) => UnitState::Unknown,
        _ => UnitState::Running,
    }
}

pub async fn unit_state(unit: &str) -> UnitState {
    if !has_systemd() {
        return UnitState::Gone;
    }
    match run(
        "systemctl",
        &["show", UNIT_PROPS, unit],
        APT_ENV,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(o) if o.ok() => parse_unit_show(&o.stdout),
        _ => UnitState::Unknown,
    }
}

/// Fin d'une unité : code de sortie (`None` : inconnu, l'unité a disparu) et `Result`.
#[derive(Debug)]
pub struct UnitEnd {
    pub code: Option<i32>,
    pub result: String,
}

/// Réponses « inconnue de systemd » consécutives exigées avant de conclure que
/// l'unité a disparu : une seule réponse négative ne prouve rien.
const GONE_CONFIRMATIONS: u32 = 3;
const UNIT_POLL: Duration = Duration::from_secs(2);

/// Attend la fin d'une unité. Les erreurs de connexion au bus ne comptent pas
/// comme « terminée » ; une unité absente doit l'être plusieurs fois de suite.
async fn wait_unit(c: &UnitCtx, timeout: Duration) -> Result<UnitEnd> {
    let unit = c.unit.as_str();
    let start = std::time::Instant::now();
    let mut gone = 0;
    loop {
        match unit_state(unit).await {
            UnitState::Exited { code, result } => {
                return Ok(UnitEnd {
                    code: Some(code),
                    result,
                })
            }
            UnitState::Gone => {
                gone += 1;
                if gone >= GONE_CONFIRMATIONS {
                    return Ok(UnitEnd {
                        code: None,
                        result: "unité disparue".into(),
                    });
                }
            }
            UnitState::Running => gone = 0,
            UnitState::Unknown => tracing::debug!(
                unit,
                "état de l'unité illisible (bus systemd indisponible ?)"
            ),
        }
        if start.elapsed() > timeout {
            bail!(
                "unité {unit} : délai de {}s dépassé (elle continue de tourner)",
                timeout.as_secs()
            );
        }
        // Journal en direct : la sortie de l'unité jusqu'ici.
        if let Ok(b) = std::fs::read(c.log()) {
            live::tail(&String::from_utf8_lossy(&b));
        }
        tokio::time::sleep(UNIT_POLL).await;
    }
}

/// Arrête une unité qui n'en finit pas, et retire son journal.
pub async fn stop_unit(c: &UnitCtx) {
    if has_systemd() {
        collect_unit(
            c,
            &UnitEnd {
                code: None,
                result: String::new(),
            },
        )
        .await;
    }
}

/// Lit la sortie d'une unité terminée, puis la retire (unité et journal).
async fn collect_unit(c: &UnitCtx, end: &UnitEnd) -> Output {
    let text = std::fs::read(c.log())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let _ = run(
        "systemctl",
        &["stop", &c.unit],
        APT_ENV,
        Duration::from_secs(60),
    )
    .await;
    let _ = run(
        "systemctl",
        &["reset-failed", &c.unit],
        APT_ENV,
        Duration::from_secs(30),
    )
    .await;
    let _ = std::fs::remove_file(c.log());
    let stderr = match end.code {
        None => format!("unité {} : code de sortie inconnu ({})", c.unit, end.result),
        Some(_) if !matches!(end.result.as_str(), "" | "success" | "exit-code") => {
            format!("unité {} : {}", c.unit, end.result)
        }
        _ => String::new(),
    };
    Output {
        code: end.code.unwrap_or(-1),
        stdout: text,
        stderr,
    }
}

async fn run_in_unit(
    c: &UnitCtx,
    envs: &[(&str, &str)],
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output> {
    std::fs::create_dir_all(&c.dir)?;
    // Créé avant le lancement : après un redémarrage, sa présence dit que l'unité a été lancée.
    std::fs::write(c.log(), b"")?;
    let a = systemd_run_args(&c.unit, &c.log().to_string_lossy(), envs, program, args);
    let a: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    let started = run("systemd-run", &a, APT_ENV, Duration::from_secs(120)).await?;
    if !started.ok() {
        let _ = std::fs::remove_file(c.log());
        bail!(
            "systemd-run (unité {}) : {}",
            c.unit,
            started.combined().trim()
        );
    }
    let end = wait_unit(c, timeout).await?;
    Ok(collect_unit(c, &end).await)
}

/// Lance une commande qui modifie le système de paquets, dans une unité à part
/// quand c'est possible (`ctx = None` : exécution directe).
async fn run_pkg(
    ctx: Option<&UnitCtx>,
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output> {
    match ctx {
        Some(c) => run_detached(c, APT_ENV, program, args, timeout).await,
        None => run_live(program, args, APT_ENV, timeout).await,
    }
}

/// Lance une commande qui doit aller au bout même si l'agent s'arrête : dans son unité
/// systemd, ou directement sur une machine sans systemd.
pub async fn run_detached(
    c: &UnitCtx,
    envs: &[(&str, &str)],
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output> {
    if has_systemd() {
        run_in_unit(c, envs, program, args, timeout).await
    } else {
        run_live(program, args, envs, timeout).await
    }
}

/// Après un redémarrage de l'agent : attend la fin d'une commande lancée par
/// [`run_detached`], si elle l'a été, et rend sa sortie.
pub async fn finish_detached(c: &UnitCtx, timeout: Duration) -> Option<Output> {
    if !c.log().exists() {
        return None;
    }
    let end = if has_systemd() {
        wait_unit(c, timeout).await.ok()?
    } else {
        UnitEnd {
            code: None,
            result: "interrompue avec l'agent".into(),
        }
    };
    Some(collect_unit(c, &end).await)
}

/// État d'un patch ou d'une réparation, écrit avant de toucher aux paquets pour
/// établir le bilan réel même si l'agent redémarre entre-temps.
#[derive(serde::Serialize, serde::Deserialize)]
struct JobState {
    before: HashMap<String, String>,
    eligible: Vec<AvailableUpdate>,
    /// Réparation : suppressions validées dans l'aperçu (pour la reprendre après un arrêt).
    #[serde(default)]
    allow_remove: Vec<String>,
}

/// État d'un job, relu à la reprise : il doit survivre à une coupure de la machine.
pub fn write_state(c: &UnitCtx, state: &impl serde::Serialize) -> Result<()> {
    std::fs::create_dir_all(&c.dir)?;
    crate::config::write_private(&c.state(), &serde_json::to_vec(state)?)
}

fn save_state(
    ctx: Option<&UnitCtx>,
    before: &HashMap<String, String>,
    eligible: &[AvailableUpdate],
    allow_remove: &[String],
) {
    let Some(c) = ctx else { return };
    let st = JobState {
        before: before.clone(),
        eligible: eligible.to_vec(),
        allow_remove: allow_remove.to_vec(),
    };
    if let Err(e) = write_state(c, &st) {
        tracing::warn!("état du job {} : {e:#}", c.unit);
    }
}

/// Étapes qui touchent aux paquets : un patch, une réparation, l'outil des disques.
const STEPS: [&str; 3] = ["patch", "repair", "disks"];

/// Supprime les fichiers d'un job (état, journaux) une fois son résultat envoyé.
pub fn clear_job_files(job: i64, dir: &Path) {
    for step in STEPS {
        let c = UnitCtx::new(job, step, dir);
        let _ = std::fs::remove_file(c.state());
        let _ = std::fs::remove_file(c.log());
        let _ = std::fs::remove_file(c.sub("configure").log());
        let _ = std::fs::remove_file(c.sub("autoremove").log());
    }
    for stage in [crate::hooks::BEFORE, crate::hooks::AFTER] {
        let c = UnitCtx::new(job, stage, dir);
        let _ = std::fs::remove_file(c.log());
        let _ = std::fs::remove_file(crate::hooks::script_file(&c));
    }
    let c = UnitCtx::new(job, "containers", dir);
    let _ = std::fs::remove_file(c.state());
    for step in crate::docker::STEPS {
        let _ = std::fs::remove_file(c.sub(step).log());
    }
}

/// Reprise d'un job interrompu par un arrêt de l'agent : attend la fin des unités
/// encore actives, récupère leur sortie et leur vrai code, puis établit le bilan
/// d'après l'état dpkg. `None` si le job n'avait encore rien lancé.
pub async fn resume(job: i64, dir: &Path, log: &mut String) -> Option<ApplyOutcome> {
    let mut outcome: Option<ApplyOutcome> = None;
    for step in STEPS {
        let main = UnitCtx::new(job, step, dir);
        let state: Option<JobState> = std::fs::read(main.state())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let mut error: Option<String> = None;
        let mut seen = false;
        let mut main_seen = false;
        for c in [main.sub("configure"), main.clone(), main.sub("autoremove")] {
            if !c.log().exists() {
                continue;
            }
            seen = true;
            main_seen |= c.unit == main.unit;
            let configure = c.unit.ends_with("-configure");
            let cleanup = c.unit.ends_with("-autoremove");
            let end = if has_systemd() {
                if matches!(
                    unit_state(&c.unit).await,
                    UnitState::Running | UnitState::Unknown
                ) {
                    log.push_str(&format!(
                        "L'unité {} a continué sans l'agent ; attente de sa fin…\n",
                        c.unit
                    ));
                }
                live::sync(log);
                match wait_unit(&c, Duration::from_secs(3 * 3600)).await {
                    Ok(e) => e,
                    Err(e) => {
                        error.get_or_insert(format!("{e:#}"));
                        continue;
                    }
                }
            } else {
                // Sans systemd, la commande est morte avec l'agent.
                UnitEnd {
                    code: None,
                    result: "interrompue avec l'agent".into(),
                }
            };
            let out = collect_unit(&c, &end).await;
            log.push_str(&format!("\n$ (unité {})\n{}", c.unit, out.combined()));
            live::sync(log);
            match end.code {
                Some(0) => {}
                // Nettoyage en échec : avertissement seulement, le patch a réussi.
                Some(code) if cleanup => log.push_str(&format!(
                    "AVERTISSEMENT : nettoyage (apt-get autoremove) en échec, code {code}\n"
                )),
                // La réparation enchaîne `apt-get -f install` même si `dpkg --configure -a` échoue.
                Some(_) if configure && step == "repair" => {}
                Some(code) => {
                    let what = if configure {
                        "dpkg --configure -a"
                    } else {
                        "apt-get"
                    };
                    error.get_or_insert(format!(
                        "{what} a échoué (code {code}) : {}",
                        apt_error_message(&out.combined())
                    ));
                }
                None => {
                    log.push_str(
                        "Code de sortie inconnu : bilan établi d'après l'état des paquets.\n",
                    );
                    if !has_systemd() {
                        error.get_or_insert("apt/dpkg interrompu par l'arrêt de l'agent".into());
                    }
                }
            }
        }
        if !seen && state.is_none() {
            continue;
        }
        let mut extra_removed = vec![];
        if step == "repair" {
            // Arrêt pendant `dpkg --configure -a` : `apt-get -f install` n'a jamais été
            // lancé. On reprend la réparation (avec les suppressions validées dans l'aperçu).
            if let (Some(st), false, None) = (&state, main_seen, &error) {
                log.push_str("\nRéparation interrompue avant apt-get -f install : reprise de la réparation.\n");
                let (removed, e) = repair(true, &st.allow_remove, Some(&main), log).await;
                extra_removed = removed;
                error = e;
            }
            // Une réparation n'est réussie que si dpkg ET apt sont cohérents.
            if error.is_none() {
                if let Some(e) = verify_packages().await {
                    error = Some(format!(
                        "réparation incomplète : {e} — relancez « Réparer »"
                    ));
                }
            }
        }
        let mut o = ApplyOutcome {
            error,
            removed: extra_removed,
            ..Default::default()
        };
        if let Some(st) = state {
            match pkg_states().await {
                Ok((after, broken)) => {
                    let (applied, failed, extra, removed) =
                        diff_versions(&st.before, &after, &broken, &st.eligible);
                    if !extra.is_empty() {
                        log.push_str(&format!(
                            "\nAutres paquets installés ou mis à jour ({}) : {}\n",
                            extra.len(),
                            extra.join(", ")
                        ));
                    }
                    if !removed.is_empty() {
                        log.push_str(&format!(
                            "Paquets supprimés ({}) : {}\n",
                            removed.len(),
                            removed.join(", ")
                        ));
                    }
                    o.removed.extend(removed);
                    o.removed.sort();
                    o.removed.dedup();
                    (o.applied, o.failed) = (applied, failed);
                }
                Err(e) => {
                    o.failed = st.eligible.iter().map(|u| u.id.clone()).collect();
                    o.error
                        .get_or_insert(format!("état des paquets illisible : {e:#}"));
                }
            }
        }
        outcome = Some(o);
    }
    outcome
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
        .filter(|l| {
            l.starts_with("E: ")
                || l.starts_with("W: Failed to fetch")
                || l.starts_with("W: Some index files failed")
        })
        .map(String::from)
        .collect()
}

/// Message d'erreur d'apt à afficher : les erreurs de dpkg qui nomment le paquet
/// en cause (`dpkg: error processing …` et la ligne de détail qui suit), puis les
/// lignes `E:` ; à défaut, les dernières lignes.
pub fn apt_error_message(output: &str) -> String {
    let all: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut lines: Vec<String> = vec![];
    for (i, l) in all.iter().enumerate() {
        if l.starts_with("dpkg: error processing") {
            let detail = all.get(i + 1).filter(|d| {
                !d.starts_with("dpkg: ")
                    && !d.starts_with("E: ")
                    && !d.starts_with("Errors were encountered")
            });
            let entry = match detail {
                Some(d) => format!("{l} {d}"),
                None => l.to_string(),
            };
            if !lines.contains(&entry) {
                lines.push(entry);
            }
        }
    }
    lines.extend(
        all.iter()
            .filter(|l| l.starts_with("E: "))
            .map(|l| l.to_string()),
    );
    if lines.is_empty() {
        lines = all[all.len().saturating_sub(3)..]
            .iter()
            .map(|l| l.to_string())
            .collect();
    }
    let msg = lines.join(" | ");
    if msg.chars().count() > 600 {
        format!("{}…", msg.chars().take(600).collect::<String>())
    } else {
        msg
    }
}

/// Un autre apt tient le verrou des listes. `DPkg::Lock::Timeout` ne fait attendre que pour
/// les verrous de dpkg et des archives, pas pour celui-là.
fn lists_locked(output: &str) -> bool {
    output.lines().map(str::trim).any(|l| {
        l.starts_with("E: ")
            && l.contains("lock")
            && l.contains("/lists")
            && (l.contains("Could not get lock") || l.contains("Unable to lock"))
    })
}

async fn apt_update(log: &mut String) -> Result<()> {
    const WAIT: Duration = Duration::from_secs(600);
    let start = std::time::Instant::now();
    loop {
        let out = run_apt_update().await?;
        let text = out.combined();
        if lists_locked(&text) {
            if start.elapsed() < WAIT {
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
            log.push_str(&text);
            bail!(
                "apt est utilisé par un autre programme depuis plus de 10 min : {}",
                apt_error_message(&text)
            );
        }
        return check_apt_update(&out, log);
    }
}

async fn run_apt_update() -> Result<Output> {
    // Error-Mode=any (apt ≥ 2.7) : code ≠ 0 si un dépôt échoue ; ignoré par les apt plus
    // anciens, d'où l'analyse du texte en plus.
    run(
        "apt-get",
        &[
            "-q",
            "-o",
            "DPkg::Lock::Timeout=600",
            "-o",
            "APT::Update::Error-Mode=any",
            "update",
        ],
        APT_ENV,
        Duration::from_secs(900),
    )
    .await
}

fn check_apt_update(out: &Output, log: &mut String) -> Result<()> {
    let text = out.combined();
    log.push_str(&text);
    let errs = apt_update_errors(&text);
    if !out.ok() || !errs.is_empty() {
        let detail = if errs.is_empty() {
            apt_error_message(&text)
        } else {
            errs.iter().take(4).cloned().collect::<Vec<_>>().join(" | ")
        };
        bail!(
            "dépôts injoignables ou en erreur (apt-get update, code {}) : {detail}",
            out.code
        );
    }
    Ok(())
}

async fn pending(log: &mut String) -> Result<Vec<AvailableUpdate>> {
    let out = run(
        "apt-get",
        &["-s", "-q", "-o", "Debug::NoLocking=1", "dist-upgrade"],
        APT_ENV,
        Duration::from_secs(300),
    )
    .await?;
    if !out.ok() {
        log.push_str(&out.combined());
        bail!(
            "simulation apt-get dist-upgrade échouée (code {}) : {} — utilisez « Réparer » sur le host",
            out.code,
            apt_error_message(&out.combined())
        );
    }
    let mut updates: Vec<AvailableUpdate> = out.stdout.lines().filter_map(parse_inst).collect();
    // Paquets retenus (apt-mark hold) : absents de la simulation normale. Une seconde
    // simulation qui ignore les retenues donne leur MAJ, affichée « retenue sur la machine ».
    let held = held_packages().await;
    if !held.is_empty() {
        match run(
            "apt-get",
            &[
                "-s",
                "-q",
                "-o",
                "Debug::NoLocking=1",
                "-o",
                "APT::Ignore-Hold=1",
                "dist-upgrade",
            ],
            APT_ENV,
            Duration::from_secs(300),
        )
        .await
        {
            Ok(o) if o.ok() => updates.extend(held_updates(&o.stdout, &held)),
            Ok(o) => tracing::warn!(
                "simulation sans retenues : {}",
                apt_error_message(&o.combined())
            ),
            Err(e) => tracing::warn!("simulation sans retenues : {e:#}"),
        }
    }
    Ok(updates)
}

/// Paquets retenus sur la machine (`apt-mark showhold`).
async fn held_packages() -> HashSet<String> {
    match run("apt-mark", &["showhold"], APT_ENV, Duration::from_secs(60)).await {
        Ok(o) if o.ok() => o
            .stdout
            .lines()
            .map(|l| l.trim().split(':').next().unwrap_or("").to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => HashSet::new(),
    }
}

/// MAJ des paquets retenus, extraites d'une simulation `APT::Ignore-Hold=1`.
pub fn held_updates(simulation: &str, held: &HashSet<String>) -> Vec<AvailableUpdate> {
    simulation
        .lines()
        .filter_map(parse_inst)
        .filter(|u| held.contains(&u.id))
        .map(|u| AvailableUpdate { held: true, ..u })
        .collect()
}

/// Espace libre de `/`, `/boot` et `/var` (un seul relevé par système de fichiers).
pub async fn disk_usage() -> Vec<DiskUsage> {
    let paths: Vec<&str> = ["/", "/boot", "/var"]
        .into_iter()
        .filter(|p| Path::new(p).exists())
        .collect();
    let mut args = vec!["-P", "-B1"];
    args.extend(&paths);
    match run("df", &args, APT_ENV, Duration::from_secs(30)).await {
        Ok(o) => parse_df(&o.stdout, &paths),
        Err(e) => {
            tracing::warn!("df : {e:#}");
            vec![]
        }
    }
}

/// Sortie de `df -P -B1 <chemins>` : une ligne par chemin demandé, dans l'ordre.
/// Un chemin sur le même système de fichiers qu'un précédent n'est pas répété.
pub fn parse_df(out: &str, paths: &[&str]) -> Vec<DiskUsage> {
    let mut v: Vec<DiskUsage> = vec![];
    let mut seen: Vec<String> = vec![];
    for (line, path) in out.lines().skip(1).zip(paths) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let mount = f[5..].join(" ");
        if seen.contains(&mount) {
            continue;
        }
        seen.push(mount);
        let (Ok(total), Ok(free)) = (f[1].parse::<u64>(), f[3].parse::<u64>()) else {
            continue;
        };
        v.push(DiskUsage {
            mount: path.to_string(),
            total_bytes: total,
            free_bytes: free,
        });
    }
    v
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
    rest.split_whitespace()
        .next()
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// Marqueur explicite posé par certains paquets (`/run/reboot-required`).
pub fn reboot_marker() -> bool {
    std::path::Path::new("/run/reboot-required").exists()
        || std::path::Path::new("/var/run/reboot-required").exists()
}

/// Variante d'un noyau, sans son numéro : `6.12.94+deb13-amd64` → `-amd64`,
/// `6.12.34+rpt-rpi-v8` → `-rpi-v8`, `6.1.0-28-cloud-amd64` → `-cloud-amd64`.
fn kernel_flavour(release: &str) -> &str {
    let mut r = release.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    loop {
        // Morceaux du numéro : `+deb13`, `-28`, `-rc3`.
        let end = r
            .char_indices()
            .skip(1)
            .find(|(_, c)| "-+".contains(*c))
            .map_or(r.len(), |(i, _)| i);
        let part = &r[..end];
        let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        let number = part.strip_prefix('-').is_some_and(|p| {
            // `-2712` à la fin est un modèle de processeur, pas un numéro.
            (digits(p) && end < r.len()) || p.strip_prefix("rc").is_some_and(digits)
        });
        if !number && !(part.len() > 1 && part.starts_with('+')) {
            return r;
        }
        r = &r[end..];
    }
}

/// Un noyau installé attend-il un redémarrage ? `boot` : versions des `vmlinuz-*` ;
/// `modules` : contenu de `/lib/modules`.
fn kernel_waiting(running: &str, boot: &[String], modules: &[String]) -> bool {
    if running.is_empty() {
        return false;
    }
    let same = |v: &&String| kernel_flavour(v) == kernel_flavour(running);
    // Raspberry Pi OS installe côte à côte un noyau par modèle (`-v8`, `-2712`) : seuls ceux de
    // la variante en marche comptent. S'il n'y en a aucun, la variante a été remplacée.
    let newest = boot
        .iter()
        .filter(same)
        .max_by(|a, b| natural_cmp(a, b))
        .or_else(|| boot.iter().max_by(|a, b| natural_cmp(a, b)));
    if let Some(n) = newest {
        return n != running;
    }
    // Sans `vmlinuz` (paquet `raspberrypi-kernel`) : ses modules ont été remplacés par ceux du
    // nouveau noyau.
    !modules.iter().any(|m| m == running) && modules.iter().any(|m| same(&m))
}

pub async fn reboot_required() -> bool {
    if reboot_marker() {
        return true;
    }
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let list = |dir: &str| -> Vec<String> {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
            .collect()
    };
    let boot: Vec<String> = list("/boot")
        .iter()
        .filter_map(|f| f.strip_prefix("vmlinuz-").map(String::from))
        .collect();
    if kernel_waiting(&running, &boot, &list("/lib/modules")) {
        return true;
    }
    // Même ABI mais paquet noyau mis à jour depuis le démarrage.
    let proc_version = std::fs::read_to_string("/proc/version").unwrap_or_default();
    if let Some(built) = kernel_build_version(&proc_version) {
        if let Ok(o) = run(
            "dpkg-query",
            &["-W", "-f", "${Version}", &format!("linux-image-{running}")],
            APT_ENV,
            Duration::from_secs(30),
        )
        .await
        {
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
    // Avant la simulation, qui ajoute sa propre sortie au journal.
    let repos = crate::repos::list(&log).await;
    let mut updates = match pending(&mut log).await {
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
    crate::repos::describe(&mut updates).await;
    let audit = dpkg_audit().await;
    if !audit.is_empty() {
        warnings.push(format!(
            "paquets dans un état incohérent (dpkg --audit) : {} — utilisez « Réparer »",
            audit
                .lines()
                .filter(|l| l.starts_with(' '))
                .map(str::trim)
                .take(10)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(Collected {
        os_info: os_info(),
        packages,
        updates,
        reboot_required: reboot_required().await,
        warnings,
        update_error,
        disks: disk_usage().await,
        hardware: hardware().await,
        boot_time: boot_time(),
        failed_units: failed_units().await,
        repos: Some(repos),
    })
}

async fn hardware() -> Option<Hardware> {
    let lscpu = |args: &'static [&'static str]| async move {
        match run("lscpu", args, APT_ENV, Duration::from_secs(30)).await {
            Ok(o) => o.stdout,
            Err(e) => {
                tracing::warn!("lscpu : {e:#}");
                String::new()
            }
        }
    };
    let hw = parse_hardware(
        &lscpu(&[]).await,
        &lscpu(&["-p=CORE,SOCKET"]).await,
        &std::fs::read_to_string("/proc/meminfo").unwrap_or_default(),
    );
    (hw != Hardware::default()).then_some(hw)
}

/// `lscpu` donne le modèle, `lscpu -p=CORE,SOCKET` une ligne « cœur,processeur » par thread.
pub fn parse_hardware(lscpu: &str, topology: &str, meminfo: &str) -> Hardware {
    // Plusieurs modèles sur certaines cartes ARM (cœurs rapides et économes).
    let mut models: Vec<String> = vec![];
    for m in lscpu
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Model name:"))
    {
        let m = m.split_whitespace().collect::<Vec<_>>().join(" ");
        if !matches!(m.as_str(), "" | "-") && !models.contains(&m) {
            models.push(m);
        }
    }
    let threads: Vec<(&str, &str)> = topology
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(','))
        .collect();
    let distinct = |v: Vec<&(&str, &str)>| {
        v.into_iter()
            .collect::<std::collections::HashSet<_>>()
            .len() as u32
    };
    let kib = |k: &str| {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    Hardware {
        cpu: models.join(" + "),
        sockets: threads
            .iter()
            .map(|(_, s)| *s)
            .filter(|s| !s.is_empty())
            .collect::<std::collections::HashSet<_>>()
            .len() as u32,
        cores: distinct(threads.iter().filter(|(c, _)| !c.is_empty()).collect()),
        threads: threads.len() as u32,
        memory_bytes: kib("MemTotal:"),
        memory_available_bytes: kib("MemAvailable:"),
    }
}

/// Heure de démarrage : ligne `btime` (secondes depuis l'époque) de `/proc/stat`.
pub fn parse_btime(stat: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let secs: i64 = stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    chrono::DateTime::from_timestamp(secs, 0)
}

fn boot_time() -> Option<chrono::DateTime<chrono::Utc>> {
    first_process_start().or_else(|| parse_btime(&std::fs::read_to_string("/proc/stat").ok()?))
}

/// Démarrage du premier processus : celui de la machine, ou du conteneur. Dans un conteneur
/// LXC, `/proc/stat` donne l'heure de l'hôte, qui ne change pas quand le conteneur redémarre.
fn first_process_start() -> Option<chrono::DateTime<chrono::Utc>> {
    let ticks = parse_start_ticks(&std::fs::read_to_string("/proc/1/stat").ok()?)?;
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY : l'horloge existe depuis Linux 2.6.39 et `t` est un `timespec` valide.
    let (got, hz) = unsafe {
        (
            libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t),
            libc::sysconf(libc::_SC_CLK_TCK),
        )
    };
    if got != 0 || hz <= 0 {
        return None;
    }
    // Les deux partent du démarrage de l'hôte.
    #[allow(clippy::unnecessary_cast)]
    let age = t.tv_sec as i64 * 1000 + t.tv_nsec as i64 / 1_000_000 - ticks * 1000 / hz as i64;
    Some(chrono::Utc::now() - chrono::Duration::milliseconds(age.max(0)))
}

/// Champ 22 de `/proc/<pid>/stat` : démarrage du processus, en battements d'horloge. Le nom
/// du programme, entre parenthèses, peut contenir des espaces.
fn parse_start_ticks(stat: &str) -> Option<i64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Unités systemd en échec (`systemctl list-units --state=failed --plain --no-legend`).
pub fn parse_failed_units(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            l.split_whitespace()
                .find(|w| *w != "●" && *w != "*")
                .map(String::from)
        })
        .collect()
}

async fn failed_units() -> Vec<String> {
    // Juste après un démarrage, un service peut encore échouer : attendre la fin du boot
    // (réponse immédiate s'il est terminé ; code ≠ 0 en état « degraded », sans importance).
    if boot_time().is_some_and(|b| (chrono::Utc::now() - b).num_minutes() < 10) {
        let _ = run(
            "systemctl",
            &["is-system-running", "--wait"],
            APT_ENV,
            Duration::from_secs(120),
        )
        .await;
    }
    match run(
        "systemctl",
        &[
            "list-units",
            "--state=failed",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        APT_ENV,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(o) if o.ok() => parse_failed_units(&o.stdout),
        _ => vec![], // sans systemd (conteneur)
    }
}

/// État dpkg réel : version de chaque paquet présent (même mal installé), et
/// ensemble des paquets qui ne sont pas correctement installés (`iU`, `iF`, `iH`…).
async fn pkg_states() -> Result<(HashMap<String, String>, HashSet<String>)> {
    let out = run(
        "dpkg-query",
        &["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"],
        APT_ENV,
        Duration::from_secs(120),
    )
    .await?;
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
        let done = !broken.contains(&u.id)
            && now.is_some()
            && (now == u.new_version.as_ref() || now != before.get(&u.id));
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
    let mut removed: Vec<String> = before
        .keys()
        .filter(|k| !after.contains_key(*k))
        .cloned()
        .collect();
    removed.sort();
    (applied, failed, extra, removed)
}

/// Termine une installation interrompue (paquets dépaquetés mais non configurés).
async fn configure_pending(ctx: Option<&UnitCtx>, log: &mut String) -> Result<()> {
    let audit = dpkg_audit().await;
    if audit.is_empty() {
        return Ok(());
    }
    log.push_str(&format!(
        "\n$ dpkg --configure -a (installation précédente inachevée)\n{audit}\n"
    ));
    live::sync(log);
    let fix = run_pkg(
        ctx.map(|c| c.sub("configure")).as_ref(),
        "dpkg",
        DPKG_CONFIGURE,
        Duration::from_secs(3600),
    )
    .await?;
    log.push_str(&fix.combined());
    live::sync(log);
    if !fix.ok() {
        bail!(
            "dpkg --configure -a a échoué (code {}) : {}",
            fix.code,
            apt_error_message(&fix.combined())
        );
    }
    Ok(())
}

pub async fn upgrade(
    eligible: &[AvailableUpdate],
    full: bool,
    ctx: Option<&UnitCtx>,
    log: &mut String,
) -> Result<ApplyOutcome> {
    let (before, _) = pkg_states().await?;
    save_state(ctx, &before, eligible, &[]);
    // Toujours terminer d'abord une installation inachevée : un paquet déjà à la
    // nouvelle version mais non configuré n'apparaît plus dans les MAJ.
    let mut error = configure_pending(ctx, log)
        .await
        .err()
        .map(|e| format!("{e:#}"));
    if eligible.is_empty() {
        log.push_str("Aucune mise à jour éligible.\n");
        return Ok(ApplyOutcome {
            error,
            ..Default::default()
        });
    }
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
        live::sync(log);
        live::expect(names.len(), names.clone());
        live::step(JobStep::Download);
        match run_pkg(ctx, "apt-get", &args, Duration::from_secs(3 * 3600)).await {
            Ok(out) => {
                live::tail(&out.stdout);
                log.push_str(&out.combined());
                live::sync(log);
                if !out.ok() {
                    error = Some(format!(
                        "apt-get a échoué (code {}) : {}",
                        out.code,
                        apt_error_message(&out.combined())
                    ));
                }
            }
            Err(e) => error = Some(format!("apt-get : {e:#}")),
        }
    }
    let (after, broken) = pkg_states().await?;
    let (applied, failed, extra, removed) = diff_versions(&before, &after, &broken, eligible);
    if !extra.is_empty() {
        log.push_str(&format!(
            "\nAutres paquets installés ou mis à jour ({}) : {}\n",
            extra.len(),
            extra.join(", ")
        ));
    }
    if !removed.is_empty() {
        log.push_str(&format!(
            "Paquets supprimés ({}) : {}\n",
            removed.len(),
            removed.join(", ")
        ));
    }
    Ok(ApplyOutcome {
        applied,
        failed,
        removed,
        reboot_required: false,
        error,
    })
}

/// Installe `smartmontools`. Rend l'erreur, s'il y en a une.
pub async fn disk_tools(ctx: Option<&UnitCtx>, log: &mut String) -> Option<String> {
    // Un dépôt en panne n'empêche pas d'installer depuis les autres.
    log.push_str("$ apt-get update\n");
    if let Err(e) = apt_update(log).await {
        log.push_str(&format!("AVERTISSEMENT : {e:#}\n"));
    }
    if let Ok((before, _)) = pkg_states().await {
        save_state(ctx, &before, &[], &[]);
    }
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    args.extend(["install", "--no-install-recommends", "smartmontools"]);
    log.push_str(&format!("\n$ apt-get {}\n", args.join(" ")));
    live::sync(log);
    match run_pkg(ctx, "apt-get", &args, Duration::from_secs(1800)).await {
        Ok(out) => {
            log.push_str(&out.combined());
            if !out.ok() {
                return Some(format!(
                    "apt-get a échoué (code {}) : {}",
                    out.code,
                    apt_error_message(&out.combined())
                ));
            }
            quiet_smartd(log).await
        }
        Err(e) => Some(format!("apt-get : {e:#}")),
    }
}

/// Le paquet lance aussi un service de surveillance, qui s'arrête en erreur quand il ne trouve
/// aucun disque à suivre. Homeostat ne se sert que de `smartctl` : ne pas laisser derrière soi
/// un service en échec. Rend l'erreur s'il le reste.
async fn quiet_smartd(log: &mut String) -> Option<String> {
    const SERVICE: &str = "smartmontools.service";
    const WAIT: Duration = Duration::from_secs(60);
    if !has_systemd() {
        return None;
    }
    let systemctl = |args: &'static [&'static str]| run("systemctl", args, APT_ENV, WAIT);
    let mut state = String::new();
    for _ in 0..10 {
        state = match systemctl(&["is-active", SERVICE]).await {
            Ok(o) => o.stdout.trim().to_string(),
            Err(_) => return None,
        };
        if state != "activating" {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if state != "failed" {
        return None;
    }
    log.push_str(
        "\nLe service smartmontools ne trouve aucun disque à surveiller et s'arrête en erreur : il est désactivé. Homeostat ne se sert que de la commande smartctl.\n",
    );
    for args in [
        &["disable", "--now", SERVICE] as &[&str],
        &["reset-failed", SERVICE],
    ] {
        match run("systemctl", args, APT_ENV, WAIT).await {
            Ok(o) if o.ok() => log.push_str(&o.combined()),
            Ok(o) => {
                log.push_str(&o.combined());
                return Some("smartmontools est installé, mais son service reste en échec".into());
            }
            Err(e) => return Some(format!("systemctl : {e:#}")),
        }
    }
    None
}

/// Nettoyage après un patch réussi : `apt-get autoremove` (paquets devenus inutiles,
/// dont les anciens noyaux ; apt garde toujours le noyau en cours et le plus récent).
/// Renvoie les paquets supprimés, d'après l'état dpkg avant/après.
pub async fn autoremove(ctx: Option<&UnitCtx>, log: &mut String) -> Result<Vec<String>> {
    let (before, _) = pkg_states().await?;
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    args.push("autoremove");
    log.push_str(&format!("\n$ apt-get {}\n", args.join(" ")));
    live::sync(log);
    live::step(JobStep::Cleanup);
    let out = run_pkg(
        ctx.map(|c| c.sub("autoremove")).as_ref(),
        "apt-get",
        &args,
        Duration::from_secs(3600),
    )
    .await?;
    log.push_str(&out.combined());
    let (after, _) = pkg_states().await?;
    let mut removed: Vec<String> = before
        .keys()
        .filter(|k| !after.contains_key(*k))
        .cloned()
        .collect();
    removed.sort();
    if !out.ok() {
        bail!(
            "apt-get autoremove a échoué (code {}) : {}",
            out.code,
            apt_error_message(&out.combined())
        );
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Réparation
// ---------------------------------------------------------------------------

/// Actions prévues par `apt-get -s -f install` : (installations/mises à jour,
/// configurations, suppressions).
pub fn parse_fix_simulation(output: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut inst = vec![];
    let mut conf = vec![];
    let mut remv = vec![];
    for l in output.lines() {
        let name = |r: &str| r.split_whitespace().next().unwrap_or(r).to_string();
        if let Some(r) = l.strip_prefix("Inst ") {
            inst.push(name(r));
        } else if let Some(r) = l.strip_prefix("Conf ") {
            conf.push(name(r));
        } else if let Some(r) = l.strip_prefix("Remv ") {
            remv.push(name(r));
        }
    }
    (inst, conf, remv)
}

/// Paquets en souffrance d'après dpkg (`${db:Status-Abbrev}\t${Package}`) :
/// (à configurer : dépaquetés, à moitié configurés, en attente de triggers ;
///  à réinstaller : à moitié installés ou marqués « réinstallation requise »,
///  que `dpkg --configure -a` ne sait pas finir).
pub fn parse_dpkg_problems(text: &str) -> (Vec<String>, Vec<String>) {
    let mut configure = vec![];
    let mut reinstall = vec![];
    for l in text.lines() {
        let Some((abbrev, name)) = l.split_once('\t') else {
            continue;
        };
        let c: Vec<char> = abbrev.chars().collect();
        let (status, err) = (
            c.get(1).copied().unwrap_or(' '),
            c.get(2).copied().unwrap_or(' '),
        );
        if status == 'H' || err == 'R' {
            reinstall.push(name.trim().to_string());
        } else if matches!(status, 'U' | 'F' | 'W' | 't') {
            configure.push(name.trim().to_string());
        }
    }
    (configure, reinstall)
}

async fn dpkg_problems() -> (Vec<String>, Vec<String>) {
    match run(
        "dpkg-query",
        &["-W", "-f", "${db:Status-Abbrev}\t${Package}\n"],
        APT_ENV,
        Duration::from_secs(120),
    )
    .await
    {
        Ok(o) => parse_dpkg_problems(&o.stdout),
        Err(_) => (vec![], vec![]),
    }
}

/// `None` si dpkg (`--audit`) et apt (`apt-get check`) sont cohérents, sinon le problème.
async fn verify_packages() -> Option<String> {
    let audit = dpkg_audit().await;
    if !audit.is_empty() {
        return Some(format!(
            "paquets toujours incohérents (dpkg --audit) : {}",
            audit
                .lines()
                .filter(|l| l.starts_with(' '))
                .map(str::trim)
                .take(10)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    match run(
        "apt-get",
        &["-q", "-o", "Debug::NoLocking=1", "check"],
        APT_ENV,
        Duration::from_secs(300),
    )
    .await
    {
        Ok(o) if o.ok() => None,
        Ok(o) => Some(format!(
            "dépendances toujours cassées (apt-get check) : {}",
            apt_error_message(&o.combined())
        )),
        Err(e) => Some(format!("apt-get check impossible : {e:#}")),
    }
}

/// Arguments de `apt-get -f install`, avec la réinstallation des paquets à moitié installés.
fn fix_args(reinstall: &[String]) -> Vec<&str> {
    let mut a = vec!["-f", "install"];
    if !reinstall.is_empty() {
        a.push("--reinstall");
        a.extend(reinstall.iter().map(|s| s.as_str()));
    }
    a
}

/// Réparation : aperçu (`apply = false`) ou application. Renvoie (journal, supprimés, erreur).
pub async fn repair(
    apply: bool,
    allow_remove: &[String],
    ctx: Option<&UnitCtx>,
    log: &mut String,
) -> (Vec<String>, Option<String>) {
    let audit = dpkg_audit().await;
    log.push_str(&format!(
        "État dpkg (dpkg --audit) : {}\n",
        if audit.is_empty() {
            "cohérent".to_string()
        } else {
            format!("\n{audit}")
        }
    ));
    let (to_configure, reinstall) = dpkg_problems().await;
    let mut sim_args = vec!["-s", "-q", "-o", "Debug::NoLocking=1"];
    sim_args.extend(fix_args(&reinstall));
    let sim = match run("apt-get", &sim_args, APT_ENV, Duration::from_secs(300)).await {
        Ok(o) => o,
        Err(e) => return (vec![], Some(format!("simulation impossible : {e:#}"))),
    };
    let (inst, conf, remv) = parse_fix_simulation(&sim.stdout);
    let mut configure: Vec<String> = to_configure.iter().chain(conf.iter()).cloned().collect();
    configure.sort();
    configure.dedup();
    log.push_str(&format!("\n$ apt-get {}\n", sim_args.join(" ")));
    log.push_str(&sim.combined());
    let list = |v: &[String]| {
        if v.is_empty() {
            String::new()
        } else {
            format!(" ({})", v.join(", "))
        }
    };
    log.push_str(&format!(
        "\nRéparation prévue : {} paquet(s) à configurer, {} à réinstaller{}, {} à installer ou mettre à jour, {} à SUPPRIMER{}\n",
        configure.len(),
        reinstall.len(),
        list(&reinstall),
        inst.iter().filter(|i| !reinstall.contains(i)).count(),
        remv.len(),
        if remv.is_empty() { String::new() } else { format!(" : {}", remv.join(", ")) }
    ));
    if !sim.ok() {
        return (
            remv,
            Some(format!(
                "apt ne sait pas réparer automatiquement : {}",
                apt_error_message(&sim.combined())
            )),
        );
    }
    if !apply {
        if audit.is_empty()
            && configure.is_empty()
            && reinstall.is_empty()
            && inst.is_empty()
            && remv.is_empty()
        {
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
    if let Ok((before, _)) = pkg_states().await {
        save_state(ctx, &before, &[], allow_remove);
    }
    log.push_str("\n$ dpkg --configure -a\n");
    live::sync(log);
    match run_pkg(
        ctx.map(|c| c.sub("configure")).as_ref(),
        "dpkg",
        DPKG_CONFIGURE,
        Duration::from_secs(3600),
    )
    .await
    {
        Ok(o) => log.push_str(&o.combined()),
        Err(e) => return (vec![], Some(format!("dpkg --configure -a : {e:#}"))),
    }
    let mut args: Vec<&str> = APT_OPTS.to_vec();
    args.extend(fix_args(&reinstall));
    log.push_str(&format!("\n$ apt-get {}\n", args.join(" ")));
    live::sync(log);
    let out = match run_pkg(ctx, "apt-get", &args, Duration::from_secs(3 * 3600)).await {
        Ok(o) => o,
        Err(e) => return (vec![], Some(format!("apt-get -f install : {e:#}"))),
    };
    log.push_str(&out.combined());
    if !out.ok() {
        return (
            remv,
            Some(format!(
                "apt-get -f install a échoué (code {}) : {}",
                out.code,
                apt_error_message(&out.combined())
            )),
        );
    }
    // Réussie seulement si dpkg --audit est vide ET apt-get check rend 0.
    if let Some(e) = verify_packages().await {
        return (remv, Some(e));
    }
    log.push_str("\nRéparation terminée : système de paquets cohérent (dpkg --audit vide, apt-get check OK).\n");
    (remv, None)
}

pub async fn schedule_reboot(log: &mut String) -> Result<()> {
    let out = run(
        "shutdown",
        &["-r", "+1", "Homeostat : redémarrage après mises à jour"],
        APT_ENV,
        Duration::from_secs(30),
    )
    .await?;
    log.push_str(&out.combined());
    if !out.ok() {
        let out = run(
            "systemctl",
            &["reboot", "--when=+60"],
            APT_ENV,
            Duration::from_secs(30),
        )
        .await?;
        if !out.ok() {
            bail!(
                "impossible de programmer le redémarrage: {}",
                out.combined()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_projects_and_their_repository() {
        let p = parse_installed(
            "ii \tnexterm-server\t1.2.2\tamd64\tGN\thttps://github.com/gnmyt/Nexterm\n\
             ii \tjellyfin\t10.11\tall\tJ\thttps://jellyfin.org\n\
             ii \tsans\t1\tall\tM\t\n\
             rc \tretire\t1\tall\tM\thttps://github.com/a/b\n",
        );
        assert_eq!(p.len(), 3);
        assert_eq!(
            p[0].homepage.as_deref(),
            Some("https://github.com/gnmyt/Nexterm")
        );
        assert!(p[1].homepage.is_none() && p[2].homepage.is_none());

        let sources = "Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://apt.nexterm.dev stable/main amd64 Packages
     release c=main,b=amd64
     origin apt.nexterm.dev
 500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     release o=Docker,a=trixie,l=Docker CE,c=stable,b=amd64
     origin download.docker.com
 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.2,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
Pinned packages:
";
        let packages = "nexterm-server:
  Installed: 1.2.2
  Candidate: 1.2.2
  Version table:
 *** 1.2.2 500
        500 https://apt.nexterm.dev stable/main amd64 Packages
        100 /var/lib/dpkg/status
docker-buildx-plugin:
  Version table:
 *** 0.30.1-1 990
        990 https://download.docker.com/linux/debian trixie/stable amd64 Packages
jq:
  Version table:
     1.8.1-2 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
 *** 1.7.1-3 100
        100 /var/lib/dpkg/status
a-la-main:
  Version table:
 *** 3.0 100
        100 /var/lib/dpkg/status
";
        let o = parse_origins(sources, packages);
        assert_eq!(o["nexterm-server"], "apt.nexterm.dev");
        assert_eq!(o["docker-buildx-plugin"], "Docker");
        assert_eq!(o["jq"], "Debian");
        assert_eq!(o["a-la-main"], "");
    }

    #[test]
    fn inst_lines() {
        let u = parse_inst(
            "Inst openssl [3.5.0-1] (3.5.1-1 Debian-Security:13/stable-security [amd64])",
        )
        .unwrap();
        assert_eq!(u.id, "openssl");
        assert_eq!(u.current_version.as_deref(), Some("3.5.0-1"));
        assert_eq!(u.new_version.as_deref(), Some("3.5.1-1"));
        assert!(u.security);
        let u = parse_inst("Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian:13.2/stable [amd64]) []")
            .unwrap();
        assert!(!u.security);
        assert_eq!(u.new_version.as_deref(), Some("8.14.1-2+deb13u1"));
        assert!(parse_inst("Inst linux-image-6.12.48+deb13-amd64 (6.12.48-1 Debian-Security:13/stable-security [amd64])").is_none());
        assert!(parse_inst("Conf openssl (3.5.1-1 Debian:13/stable [amd64])").is_none());
    }

    /// Bug 1 : la première occurrence de « Debian » est celle de gcc, pas du noyau.
    #[test]
    fn kernel_waiting_for_a_reboot() {
        for (v, f) in [
            ("6.12.94+deb13-amd64", "-amd64"),
            ("6.1.0-28-cloud-amd64", "-cloud-amd64"),
            ("6.12.9+bpo-rt-amd64", "-rt-amd64"),
            ("6.8.12-4-pve", "-pve"),
            ("6.13-rc6-amd64", "-amd64"),
            ("6.12.34+rpt-rpi-v8", "-rpi-v8"),
            ("6.12.34+rpt-rpi-2712", "-rpi-2712"),
            ("6.1.21-v8+", "-v8+"),
            ("6.18.44", ""),
        ] {
            assert_eq!(kernel_flavour(v), f, "{v}");
        }
        let w = |run: &str, boot: &[&str], modules: &[&str]| {
            let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            kernel_waiting(run, &s(boot), &s(modules))
        };
        let (old, new) = ("6.12.90+deb13-amd64", "6.12.94+deb13-amd64");
        assert!(w(old, &[old, new], &[]));
        assert!(!w(new, &[old, new], &[]));
        // Raspberry Pi OS : le noyau de l'autre modèle n'attend rien.
        let (v8, pi5) = ("6.12.34+rpt-rpi-v8", "6.12.34+rpt-rpi-2712");
        assert!(!w(v8, &[v8, pi5], &[v8, pi5]));
        assert!(!w(pi5, &[v8, pi5], &[v8, pi5]));
        assert!(w(
            v8,
            &[v8, pi5, "6.12.47+rpt-rpi-v8", "6.12.47+rpt-rpi-2712"],
            &[]
        ));
        // Ancien paquet `raspberrypi-kernel` : pas de `vmlinuz`.
        assert!(!w(
            "6.1.21-v8+",
            &[],
            &["6.1.21-v8+", "6.1.21-v7l+", "6.1.21+"]
        ));
        assert!(w("6.1.21-v8+", &[], &["6.6.20-v8+", "6.6.20-v7l+"]));
        // Changement de variante.
        assert!(w(
            "6.12.94+deb13-amd64",
            &["6.12.94+deb13-cloud-amd64"],
            &[]
        ));
        // Conteneur : noyau de l'hyperviseur, rien d'installé.
        assert!(!w("6.8.12-4-pve", &[], &[]));
        assert!(!w("", &[new], &[]));
    }

    #[test]
    fn kernel_version_from_proc_version() {
        let line = "Linux version 6.12.94+deb13-amd64 (debian-kernel@lists.debian.org) (x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, \
                    GNU ld (GNU Binutils for Debian) 2.44) #1 SMP PREEMPT_DYNAMIC Debian 6.12.94-1 (2026-06-20)";
        assert_eq!(kernel_build_version(line), Some("6.12.94-1"));
        let pi = "Linux version 6.12.34+rpt-rpi-v8 (serge@raspberrypi.com) (aarch64-linux-gnu-gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0, \
                  GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT Debian 1:6.12.34-1+rpt1~bookworm (2025-06-26)";
        assert_eq!(kernel_build_version(pi), Some("1:6.12.34-1+rpt1~bookworm"));
        // Noyau non Debian : pas de version exploitable.
        assert_eq!(
            kernel_build_version("Linux version 6.8.0 (gcc (GCC) 13.2.0) #1 SMP"),
            None
        );
        assert_eq!(
            kernel_build_version("Linux version 6.8.0 (Debian clang) #1 SMP"),
            None
        );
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

    #[test]
    fn hardware_from_lscpu() {
        let mem = "MemTotal:       16473216 kB\nMemFree:  1 kB\nMemAvailable:   10485760 kB\n";
        // Deux processeurs de deux cœurs, deux threads par cœur.
        let topo = "# commentaire\n0,0\n1,0\n2,1\n3,1\n0,0\n1,0\n2,1\n3,1\n";
        let hw = parse_hardware(
            "BIOS Model name:  CPU @ 2.0GHz\nModel name:    Intel(R) Xeon(R)  CPU E5\nModel:  62\n",
            topo,
            mem,
        );
        assert_eq!(hw.cpu, "Intel(R) Xeon(R) CPU E5");
        assert_eq!((hw.sockets, hw.cores, hw.threads), (2, 4, 8));
        assert_eq!(hw.memory_bytes, 16473216 * 1024);
        assert_eq!(hw.memory_available_bytes, 10485760 * 1024);
        // Carte ARM à deux sortes de cœurs, sans numéro de processeur.
        let arm = "Model name:  Cortex-A55\n  Model name:  Cortex-A76\n";
        let hw = parse_hardware(arm, "0,\n1,\n", "");
        assert_eq!(hw.cpu, "Cortex-A55 + Cortex-A76");
        assert_eq!((hw.sockets, hw.cores, hw.threads), (0, 2, 2));
        // Machine virtuelle sans modèle, topologie inconnue : rien d'inventé.
        let hw = parse_hardware("Model name:  -\n", ",\n,\n", "");
        assert_eq!((hw.cpu.as_str(), hw.cores, hw.threads), ("", 0, 2));
        assert_eq!(parse_hardware("", "", ""), Hardware::default());
    }

    /// Retour 4, point O : un autre apt en cours n'est pas un dépôt injoignable.
    #[test]
    fn busy_lists_are_not_a_repository_error() {
        assert!(lists_locked(
            "Reading package lists...\nE: Could not get lock /var/lib/apt/lists/lock. It is held by process 812 (apt-get)\n\
             E: Unable to lock directory /var/lib/apt/lists/\n"
        ));
        assert!(!lists_locked(
            "E: Failed to fetch http://x.invalid/dists/lock/lists  Could not resolve 'x.invalid'\n"
        ));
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

    /// Retour 2, point C : le message nomme le paquet en cause (sortie réelle d'apt).
    #[test]
    fn apt_error_names_package() {
        let out = "Setting up homeostat-test-postinst (2.0) ...\npostinst va echouer\n\
                   dpkg: error processing package homeostat-test-postinst (--configure):\n \
                   installed homeostat-test-postinst package post-installation script subprocess returned error exit status 1\n\
                   Setting up homeostat-test-ok (2.0) ...\n\
                   dpkg: error processing archive /var/cache/apt/archives/libx_2_amd64.deb (--unpack):\n \
                   trying to overwrite '/usr/lib/x.so', which is also in package liby 1\n\
                   Errors were encountered while processing:\n homeostat-test-postinst\n /var/cache/apt/archives/libx_2_amd64.deb\n\
                   E: Sub-process /usr/bin/dpkg returned an error code (1)\n";
        assert_eq!(
            apt_error_message(out),
            "dpkg: error processing package homeostat-test-postinst (--configure): installed homeostat-test-postinst package \
             post-installation script subprocess returned error exit status 1 | \
             dpkg: error processing archive /var/cache/apt/archives/libx_2_amd64.deb (--unpack): \
             trying to overwrite '/usr/lib/x.so', which is also in package liby 1 | \
             E: Sub-process /usr/bin/dpkg returned an error code (1)"
        );
    }

    /// Point 11 : MAJ des paquets retenus (apt-mark hold), marquées comme telles.
    #[test]
    fn held_packages_listed() {
        let sim = "Inst openssl [3.5.0-1] (3.5.1-1 Debian-Security:13/stable-security [amd64])\n\
                   Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian:13.2/stable [amd64])\n\
                   Conf curl (8.14.1-2+deb13u1 Debian:13.2/stable [amd64])\n";
        let held: HashSet<String> = ["openssl".to_string()].into();
        let h = held_updates(sim, &held);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].id, "openssl");
        assert!(h[0].held && h[0].security);
    }

    /// Point 10 : espace disque, un relevé par système de fichiers.
    /// Vérification après redémarrage : heure de démarrage et unités en échec.
    #[test]
    fn boot_and_failed_units() {
        let stat = "cpu  1 2 3\nintr 5\nbtime 1766358000\nprocesses 42\n";
        assert_eq!(
            parse_btime(stat).unwrap().to_rfc3339(),
            "2025-12-21T23:00:00+00:00"
        );
        assert!(parse_btime("cpu 1\n").is_none());
        let pid1 = "1 (a) b (x) S 0 1 1 0 -1 4194560 9 8 7 6 5 4 3 2 20 0 1 0 13320000 169 3\n";
        assert_eq!(parse_start_ticks(pid1), Some(13320000));
        assert!(parse_start_ticks("").is_none());
        // Un processus ne démarre ni avant la machine, ni dans le futur.
        let start = first_process_start().unwrap();
        assert!(start <= chrono::Utc::now());
        assert!(
            start
                >= parse_btime(&std::fs::read_to_string("/proc/stat").unwrap()).unwrap()
                    - chrono::Duration::seconds(5)
        );
        let out = "● nginx.service loaded failed failed A high performance web server\n\
                   systemd-networkd-wait-online.service loaded failed failed Wait for Network\n";
        assert_eq!(
            parse_failed_units(out),
            ["nginx.service", "systemd-networkd-wait-online.service"]
        );
        assert!(parse_failed_units("").is_empty());
    }

    #[test]
    fn df_parsing() {
        let out = "Filesystem 1-blocks Used Available Capacity Mounted on\n\
                   /dev/sda1 20957446144 9000000000 10885967872 46% /\n\
                   /dev/sda2 499337216 160000000 313000000 34% /boot\n\
                   /dev/sda1 20957446144 9000000000 10885967872 46% /\n";
        let d = parse_df(out, &["/", "/boot", "/var"]);
        assert_eq!(d.len(), 2, "/var sur la racine : pas de doublon");
        assert_eq!(
            d[0],
            DiskUsage {
                mount: "/".into(),
                total_bytes: 20957446144,
                free_bytes: 10885967872
            }
        );
        assert_eq!(d[1].mount, "/boot");
        assert_eq!(d[1].free_bytes, 313000000);
    }

    /// Bug 5 : aperçu de la réparation, suppressions comprises.
    #[test]
    fn fix_simulation() {
        let out = "NOTE: This is only a simulation!\nRemv libold1 [1.0-1]\nInst libbar [1-1] (2-1 Debian:13/stable [amd64])\n\
                   Conf libbar (2-1 Debian:13/stable [amd64])\nConf libfoo1 (3-1 Debian:13/stable [amd64])\n";
        let (inst, conf, remv) = parse_fix_simulation(out);
        assert_eq!(inst, ["libbar"]);
        assert_eq!(
            conf,
            ["libbar", "libfoo1"],
            "retour 3, point I : les Conf comptent"
        );
        assert_eq!(remv, ["libold1"]);
    }

    /// Retour 3, point H : paquets à moitié installés repérés pour réinstallation.
    #[test]
    fn dpkg_problem_states() {
        let (configure, reinstall) = parse_dpkg_problems(
            "ii \tbash\niH \tpasswd\niUR\tlibfoo\niU \tlibc6\niF \tsystemd\niW \tman-db\nrc \told\n",
        );
        assert_eq!(reinstall, ["passwd", "libfoo"]);
        assert_eq!(configure, ["libc6", "systemd", "man-db"]);
        assert_eq!(
            fix_args(&reinstall),
            ["-f", "install", "--reinstall", "passwd", "libfoo"]
        );
        assert_eq!(fix_args(&[]), ["-f", "install"]);
    }

    /// Bug 4 : apt tourne dans une unité systemd à part, avec l'environnement apt.
    #[test]
    fn systemd_run_command() {
        let unit = patch_unit(42, "patch");
        assert_eq!(unit, "homeostat-patch-42");
        let a = systemd_run_args(
            &unit,
            "/var/lib/homeostat-agent/tmp/homeostat-patch-42.log",
            APT_ENV,
            "apt-get",
            &["-y", "dist-upgrade"],
        );
        assert_eq!(a[0], "--unit=homeostat-patch-42");
        // Retour 2, point A : jamais de tube vers l'agent (sa mort faisait échouer dpkg),
        // pas d'attente bloquante ni de nettoyage automatique (code de sortie perdu).
        for bad in ["--pipe", "--wait", "--collect", "-P", "-t", "--pty"] {
            assert!(!a.contains(&bad.to_string()), "{bad}");
        }
        assert!(a.contains(
            &"--property=StandardOutput=append:/var/lib/homeostat-agent/tmp/homeostat-patch-42.log"
                .to_string()
        ));
        assert!(a.contains(
            &"--property=StandardError=append:/var/lib/homeostat-agent/tmp/homeostat-patch-42.log"
                .to_string()
        ));
        assert!(a.contains(&"--property=RemainAfterExit=yes".to_string()));
        assert!(a.contains(&"--setenv=DEBIAN_FRONTEND=noninteractive".to_string()));
        let p = a.iter().position(|x| x == "apt-get").unwrap();
        assert_eq!(&a[p..], ["apt-get", "-y", "dist-upgrade"]);
    }

    /// Retour 2, point A : lecture du vrai résultat de l'unité ; une erreur de bus
    /// n'est pas une unité terminée.
    #[test]
    fn unit_show_parsing() {
        let show = |a: &str, s: &str, r: &str, c: &str, st: &str| {
            parse_unit_show(&format!("LoadState=loaded\nActiveState={a}\nSubState={s}\nResult={r}\nExecMainCode={c}\nExecMainStatus={st}\n"))
        };
        assert_eq!(
            show("active", "running", "success", "0", "0"),
            UnitState::Running
        );
        assert_eq!(
            show("activating", "start", "success", "0", "0"),
            UnitState::Running
        );
        assert_eq!(
            show("active", "exited", "success", "1", "0"),
            UnitState::Exited {
                code: 0,
                result: "success".into()
            }
        );
        assert_eq!(
            show("failed", "failed", "exit-code", "1", "100"),
            UnitState::Exited {
                code: 100,
                result: "exit-code".into()
            }
        );
        assert_eq!(
            show("failed", "failed", "signal", "2", "9"),
            UnitState::Exited {
                code: 137,
                result: "signal".into()
            }
        );
        assert_eq!(parse_unit_show("LoadState=not-found\nActiveState=inactive\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"), UnitState::Gone);
        // « Failed to connect to system scope bus » : sortie vide → inconnu, pas « inactive ».
        assert_eq!(parse_unit_show(""), UnitState::Unknown);
    }

    /// Retour 2, point A : test RÉEL sous systemd (root requis, modifie dpkg) :
    /// `sudo cargo test -p homeostat-agent -- --ignored systemd_`.
    /// Un patch est lancé par un processus « agent » tué en plein postinst ; la
    /// reprise doit trouver le paquet installé, la sortie complète et le vrai code.
    #[test]
    #[ignore]
    fn systemd_patch_survives_agent_death() {
        use std::process::Command;
        const PKG: &str = "homeostat-sdtest";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let up = |v: &str| AvailableUpdate {
            id: PKG.into(),
            name: PKG.into(),
            current_version: None,
            new_version: Some(v.into()),
            source: PackageSource::Apt,
            security: false,
            kb: None,
            severity: None,
            origin: None,
            category: None,
            held: false,
            ..Default::default()
        };
        // Processus « agent » : lance le patch puis se fait tuer par le test.
        if let Ok(spec) = std::env::var("HOMEOSTAT_SD_HELPER") {
            let (job, dir, version) = {
                let f: Vec<&str> = spec.split('|').collect();
                (
                    f[0].parse::<i64>().unwrap(),
                    PathBuf::from(f[1]),
                    f[2].to_string(),
                )
            };
            let ctx = UnitCtx::new(job, "patch", &dir);
            let mut log = String::new();
            let _ = rt.block_on(upgrade(&[up(&version)], false, Some(&ctx), &mut log));
            return;
        }
        assert!(has_systemd(), "systemd requis");
        let sh = |c: &str| {
            let o = Command::new("sh").arg("-c").arg(c).output().unwrap();
            assert!(
                o.status.success(),
                "{c}\n{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let root = std::env::temp_dir().join(format!("homeostat-sdtest-{}", std::process::id()));
        let repo = root.join("repo");
        let work = root.join("work");
        std::fs::create_dir_all(&repo).unwrap();
        // Paquets : 1.0 ; 2.0 dont le postinst écrit pendant 8 s ; 3.0 dont le postinst échoue.
        let build = |v: &str, postinst: &str| {
            let d = root.join(format!("build-{v}"));
            std::fs::create_dir_all(d.join("DEBIAN")).unwrap();
            std::fs::write(
                d.join("DEBIAN/control"),
                format!("Package: {PKG}\nVersion: {v}\nArchitecture: all\nMaintainer: test <test@example.invalid>\nDescription: test\n"),
            )
            .unwrap();
            let p = d.join("DEBIAN/postinst");
            std::fs::write(&p, format!("#!/bin/sh\n{postinst}\n")).unwrap();
            sh(&format!(
                "chmod 755 {d} {d}/DEBIAN {p} && chmod 644 {d}/DEBIAN/control && dpkg-deb -b {d} {r}/{PKG}_{v}_all.deb >/dev/null",
                d = d.display(),
                p = p.display(),
                r = repo.display()
            ));
        };
        build("1.0", "exit 0");
        build(
            "2.0",
            r#"[ "$1" = configure ] && for i in 1 2 3 4 5 6 7 8; do echo "postinst etape $i"; sleep 1; done; exit 0"#,
        );
        build(
            "3.0",
            r#"[ "$1" = configure ] && { echo "postinst va echouer"; sleep 4; echo "echec voulu" >&2; exit 1; }; exit 0"#,
        );
        let list = format!("/etc/apt/sources.list.d/{PKG}.list");
        let only_repo = format!(
            "-o Dir::Etc::sourcelist={list} -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
        );
        let publish = |versions: &[&str]| {
            let keep: Vec<String> = versions
                .iter()
                .map(|v| format!("{PKG}_{v}_all.deb"))
                .collect();
            sh(&format!(
                "cd {r} && mkdir -p pub && rm -f pub/* && cp {k} pub/ && cd pub && dpkg-scanpackages . /dev/null 2>/dev/null > Packages",
                r = repo.display(),
                k = keep.join(" ")
            ));
            sh(&format!("apt-get -q update {only_repo} >/dev/null"));
        };
        std::fs::write(
            &list,
            format!("deb [trusted=yes] file:{}/pub ./\n", repo.display()),
        )
        .unwrap();
        sh(&format!(
            "dpkg -i {}/{PKG}_1.0_all.deb >/dev/null",
            repo.display()
        ));

        // Lance le patch dans un processus « agent », le tue en plein postinst, puis reprend.
        let scenario = |job: i64, version: &str, wait_for: &str| -> (ApplyOutcome, String) {
            publish(&[version]);
            let ctx = UnitCtx::new(job, "patch", &work);
            let mut agent = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "linux::tests::systemd_patch_survives_agent_death",
                    "--ignored",
                    "--nocapture",
                ])
                .env(
                    "HOMEOSTAT_SD_HELPER",
                    format!("{job}|{}|{version}", work.display()),
                )
                .spawn()
                .unwrap();
            // Tué en plein postinst : repère la ligne attendue, sinon 3 s après le
            // démarrage de l'unité (ne dépend pas du fichier de sortie).
            let t0 = std::time::Instant::now();
            while rt.block_on(unit_state(&ctx.unit)) != UnitState::Running {
                assert!(
                    t0.elapsed() < Duration::from_secs(120),
                    "unité non démarrée"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            let t1 = std::time::Instant::now();
            while t1.elapsed() < Duration::from_secs(3)
                && !std::fs::read_to_string(ctx.log())
                    .unwrap_or_default()
                    .contains(wait_for)
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            agent.kill().unwrap();
            agent.wait().unwrap();
            assert_eq!(
                rt.block_on(unit_state(&ctx.unit)),
                UnitState::Running,
                "apt doit survivre à l'agent"
            );
            let mut log = String::new();
            let o = rt
                .block_on(resume(job, &work, &mut log))
                .expect("job repris");
            assert_eq!(
                rt.block_on(unit_state(&ctx.unit)),
                UnitState::Gone,
                "unité nettoyée"
            );
            clear_job_files(job, &work);
            assert!(!ctx.log().exists() && !ctx.state().exists());
            (o, log)
        };

        // 1. Patch réussi malgré la mort de l'agent : succès, sortie complète.
        let (o, log) = scenario(900001, "2.0", "postinst etape 2");
        assert_eq!(o.applied, [PKG], "{log}");
        assert!(o.failed.is_empty() && o.error.is_none(), "{o:?}\n{log}");
        assert!(
            log.contains("postinst etape 8"),
            "sortie écrite après la mort de l'agent perdue :\n{log}"
        );
        assert_eq!(
            sh(&format!(
                "dpkg-query -W -f '${{db:Status-Abbrev}}${{Version}}' {PKG}"
            )),
            "ii 2.0"
        );

        // 2. Échec réel après la mort de l'agent : vrai code et vrai message.
        let (o, log) = scenario(900002, "3.0", "postinst va echouer");
        assert_eq!(o.failed, [PKG], "{log}");
        let e = o.error.clone().unwrap_or_default();
        assert!(
            e.contains("apt-get a échoué (code 100)")
                && e.contains("dpkg: error processing package homeostat-sdtest"),
            "{e}\n{log}"
        );
        assert!(log.contains("echec voulu"), "{log}");

        // Nettoyage.
        sh(&format!(
            "dpkg --purge --force-all {PKG} >/dev/null 2>&1 || true; rm -f {list}; rm -rf {}",
            root.display()
        ));
        let _ = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "rm -f /var/lib/apt/lists/*{}*",
                repo.display().to_string().replace('/', "_")
            ))
            .status();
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
            held: false,
            ..Default::default()
        };
        let m = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<HashMap<_, _>>()
        };
        let before = m(&[("a", "1"), ("b", "1"), ("c", "1"), ("old", "1")]);
        let after = m(&[("a", "2"), ("b", "1"), ("c", "2"), ("dep", "5")]);
        let none = HashSet::new();
        let (applied, failed, extra, removed) = diff_versions(
            &before,
            &after,
            &none,
            &[up("a", "2"), up("b", "2"), up("c", "2")],
        );
        assert_eq!(applied, ["a", "c"]);
        assert_eq!(failed, ["b"]);
        assert_eq!(extra, ["dep 5"]);
        assert_eq!(removed, ["old"]);

        // Cas réel : postinst en échec → paquet en « iF » à la nouvelle version.
        let (after, broken) = parse_pkg_states(
            "ii \thomeostat-test-ok\t2.0\niF \thomeostat-test-postinst\t2.0\nrc \tvieux-paquet\t0.9\nun \tjamais-installe\t\n",
        );
        assert_eq!(after.len(), 2);
        let before = m(&[
            ("homeostat-test-ok", "1.0"),
            ("homeostat-test-postinst", "1.0"),
        ]);
        let (applied, failed, _, removed) = diff_versions(
            &before,
            &after,
            &broken,
            &[
                up("homeostat-test-ok", "2.0"),
                up("homeostat-test-postinst", "2.0"),
            ],
        );
        assert_eq!(applied, ["homeostat-test-ok"]);
        assert_eq!(failed, ["homeostat-test-postinst"]);
        assert!(
            removed.is_empty(),
            "un paquet mal configuré n'est pas supprimé"
        );
    }
}
