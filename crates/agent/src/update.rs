//! Mise à jour de l'agent par lui-même, à la demande du serveur.
//!
//! 1. L'agent en place télécharge le nouveau, vérifie son empreinte et l'essaie à côté
//!    (`--version`, puis `check` : joindre le serveur avec la configuration de cette machine).
//! 2. Une copie de l'agent en place, lancée hors de son service, fait l'échange
//!    ([`supervise`]) puis attend que le nouveau joigne le serveur.
//! 3. Sans ce contact, elle remet l'ancien exécutable et relance le service.
//!
//! L'agent qui tourne à la fin, l'ancien ou le nouveau, envoie le résultat ([`outcome`]).

use crate::client::{Api, AGENT_VERSION};
use crate::config::{write_private, Paths};
use anyhow::{bail, ensure, Context, Result};
use homeostat_common::sha256_hex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Délai laissé au nouvel agent pour joindre le serveur.
const CONTACT: Duration = Duration::from_secs(120);
/// Au-delà, sans signe de vie de la copie qui fait l'échange, elle est considérée arrêtée.
const SILENT: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize)]
struct Plan {
    job: i64,
    from: String,
    to: String,
    /// Fichier reçu du serveur : paquet `.deb` ou exécutable.
    file: PathBuf,
    /// Exécutable installé, à remplacer.
    program: PathBuf,
    config: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub log: String,
    /// `None` : la nouvelle version tourne et joint le serveur.
    pub error: Option<String>,
}

fn dir(paths: &Paths) -> PathBuf {
    paths.data.join("update")
}
fn plan_file(paths: &Paths) -> PathBuf {
    dir(paths).join("plan.json")
}
fn result_file(paths: &Paths) -> PathBuf {
    dir(paths).join("result.json")
}
fn log_file(paths: &Paths) -> PathBuf {
    dir(paths).join("update.log")
}
/// Version de l'agent qui vient de joindre le serveur.
fn contact_file(paths: &Paths) -> PathBuf {
    dir(paths).join("contact")
}
fn alive_file(paths: &Paths) -> PathBuf {
    dir(paths).join("alive")
}
/// Copie de l'agent en place : elle fait l'échange et sert à revenir en arrière.
fn previous(paths: &Paths) -> PathBuf {
    dir(paths).join(if cfg!(windows) {
        "previous.exe"
    } else {
        "previous"
    })
}

fn load_plan(paths: &Paths) -> Option<Plan> {
    serde_json::from_slice(&std::fs::read(plan_file(paths)).ok()?).ok()
}

/// L'agent est installé de façon à pouvoir se remplacer : en service, à son emplacement habituel.
pub fn supported() -> bool {
    #[cfg(windows)]
    {
        crate::service::running_as_service()
    }
    #[cfg(not(windows))]
    {
        crate::linux::has_systemd()
            && std::env::current_exe().is_ok_and(|p| p == Path::new(crate::linux::AGENT_PROGRAM))
    }
}

/// Prépare l'échange sans rien changer à l'agent en place, puis lance la copie qui le fera.
/// Une erreur ici laisse la machine telle quelle.
pub async fn start(
    api: &Api,
    paths: &Paths,
    job: i64,
    version: &str,
    file: &str,
    sha256: &str,
    log: &mut String,
) -> Result<()> {
    ensure!(
        supported(),
        "cet agent n'est pas installé en service à son emplacement habituel : relancez la commande d'installation"
    );
    ensure!(
        version != AGENT_VERSION,
        "l'agent est déjà en version {version}"
    );
    let name_ok = file
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    ensure!(
        name_ok && file.starts_with("homeostat-agent"),
        "nom de fichier inattendu : {file}"
    );
    let dir = dir(paths);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).with_context(|| format!("nettoyage de {}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir)?;

    log.push_str(&format!(
        "Mise à jour de l'agent : {AGENT_VERSION} → {version}\n"
    ));
    let data = api
        .download(file)
        .await
        .with_context(|| format!("téléchargement de {file}"))?;
    let got = sha256_hex(&data);
    ensure!(
        got.eq_ignore_ascii_case(sha256),
        "empreinte de {file} différente de celle annoncée par le serveur ({got} au lieu de {sha256}) : fichier refusé"
    );
    log.push_str(&format!(
        "{file} : {} Mo reçus, empreinte vérifiée\n",
        data.len() / 1_000_000
    ));
    let received = dir.join(file);
    std::fs::write(&received, &data)?;
    sync(&received)?;

    let candidate = unpack(&received, &dir).await?;
    try_new(&candidate, version, &paths.config).await?;
    log.push_str("Essai du nouvel agent sur cette machine : il démarre et joint le serveur\n");

    let program = std::env::current_exe()?;
    std::fs::copy(&program, previous(paths)).context("copie de l'agent en place")?;
    sync(&previous(paths))?;
    let plan = Plan {
        job,
        from: AGENT_VERSION.into(),
        to: version.into(),
        file: received,
        program,
        config: paths.config.clone(),
    };
    std::fs::write(alive_file(paths), b"")?;
    std::fs::write(log_file(paths), &log)?;
    write_private(&plan_file(paths), &serde_json::to_vec(&plan)?)?;
    launch(paths, &plan)
        .await
        .context("lancement de l'échange")?;
    Ok(())
}

fn sync(p: &Path) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(p)?
        .sync_all()
        .with_context(|| format!("écriture de {}", p.display()))
}

/// Exécutable contenu dans le fichier reçu.
async fn unpack(file: &Path, _dir: &Path) -> Result<PathBuf> {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.extension().is_some_and(|e| e == "deb") {
            let out = _dir.join("new");
            let (from, to) = (file.to_string_lossy(), out.to_string_lossy());
            run("dpkg-deb", &["-x", &from, &to], 120).await?;
            return Ok(out.join("usr/bin/homeostat-agent"));
        }
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(file.to_path_buf())
}

/// Le nouvel exécutable démarre ici, est bien de la version annoncée, et joint le serveur avec
/// la configuration et le certificat en place.
async fn try_new(exe: &Path, version: &str, config: &Path) -> Result<()> {
    let program = exe.to_string_lossy();
    let said = run(&program, &["--version"], 30)
        .await
        .context("le nouvel agent ne démarre pas sur cette machine, rien n'a été changé")?;
    ensure!(
        said.trim() == format!("homeostat-agent {version}"),
        "le serveur annonce l'agent {version} mais sert « {} », rien n'a été changé",
        said.trim()
    );
    run(
        &program,
        &["--config", &config.to_string_lossy(), "check"],
        120,
    )
    .await
    .context("le nouvel agent ne joint pas le serveur, rien n'a été changé")?;
    Ok(())
}

/// Sortie d'une commande ; code différent de 0, délai dépassé ou lancement impossible : erreur.
async fn run(program: &str, args: &[&str], secs: u64) -> Result<String> {
    let mut c = tokio::process::Command::new(program);
    c.args(args).stdin(Stdio::null()).kill_on_drop(true);
    #[cfg(not(windows))]
    c.envs(crate::linux::APT_ENV.iter().copied());
    #[cfg(windows)]
    c.creation_flags(CREATE_NO_WINDOW);
    let out = tokio::time::timeout(Duration::from_secs(secs), c.output())
        .await
        .map_err(|_| anyhow::anyhow!("{program} : pas de réponse en {secs} s"))?
        .with_context(|| program.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let said = format!("{text}\n{err}");
        let last = said.lines().rev().find(|l| !l.trim().is_empty());
        bail!("{} ({})", last.unwrap_or("échec").trim(), out.status);
    }
    Ok(text)
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Lance la copie de l'agent hors du service, qui va être arrêté.
async fn launch(paths: &Paths, plan: &Plan) -> Result<()> {
    let exe = previous(paths);
    #[cfg(not(windows))]
    {
        let unit = format!("--unit=homeostat-agent-update-{}", plan.job);
        run(
            "systemd-run",
            &[
                &unit,
                "--description=Homeostat : mise à jour de l'agent",
                "--quiet",
                "--collect",
                &exe.to_string_lossy(),
                "--config",
                &plan.config.to_string_lossy(),
                "finish-update",
            ],
            60,
        )
        .await?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x8;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
        std::process::Command::new(exe)
            .arg("--config")
            .arg(&plan.config)
            .arg("finish-update")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
            .spawn()?;
    }
    Ok(())
}

/// Appelé à chaque réponse du serveur : dit à la copie qui surveille que cet agent le joint.
pub fn contacted(paths: &Paths) {
    if !plan_file(paths).exists() {
        return;
    }
    let noted = std::fs::read_to_string(contact_file(paths));
    if noted.is_ok_and(|v| v == AGENT_VERSION) {
        return;
    }
    let _ = std::fs::write(contact_file(paths), AGENT_VERSION);
}

/// Fait l'échange et surveille le nouvel agent (commande `finish-update`, lancée par [`start`]).
pub async fn supervise(paths: &Paths) -> Result<()> {
    let plan = load_plan(paths).context("aucune mise à jour de l'agent en préparation")?;
    ensure!(
        !result_file(paths).exists(),
        "cette mise à jour de l'agent est déjà terminée"
    );
    let alive = alive_file(paths);
    tokio::spawn(async move {
        loop {
            let _ = std::fs::write(&alive, b"");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let say = |line: String| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .append(true)
            .open(log_file(paths))
        {
            let _ = writeln!(f, "{line}");
        }
    };
    let error = match swap(paths, &plan, &say).await {
        Ok(()) => None,
        Err(e) => {
            let cause = format!("{e:#}");
            say(format!("ERREUR : {cause}"));
            let why = match put_back(paths, &plan).await {
                Ok(()) => format!("{cause} : l'agent {} a été remis en place", plan.from),
                Err(e) => format!(
                    "{cause} : l'agent {} n'a pas pu être remis en place : {e:#}",
                    plan.from
                ),
            };
            // La cause vient d'être écrite.
            say(why[cause.len() + " : ".len()..].to_string());
            Some(why)
        }
    };
    let log = std::fs::read_to_string(log_file(paths)).unwrap_or_default();
    write_private(
        &result_file(paths),
        &serde_json::to_vec(&Outcome { log, error })?,
    )
}

async fn swap(paths: &Paths, plan: &Plan, say: &impl Fn(String)) -> Result<()> {
    // Un contact déjà noté serait celui de l'agent en place.
    let _ = std::fs::remove_file(contact_file(paths));
    install(plan, say).await?;
    say(format!("Agent {} installé, service relancé", plan.to));
    ensure!(
        contact(paths, &plan.to, CONTACT).await,
        "l'agent {} n'a pas joint le serveur en {} s",
        plan.to,
        CONTACT.as_secs()
    );
    say(format!("Agent {} : le serveur répond", plan.to));
    Ok(())
}

/// Attend que l'agent `version` joigne le serveur.
async fn contact(paths: &Paths, version: &str, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        match std::fs::read_to_string(contact_file(paths)) {
            Ok(v) if v == version => return true,
            // Écrit par l'ancien agent juste avant son arrêt.
            Ok(v) if !v.is_empty() => {
                let _ = std::fs::remove_file(contact_file(paths));
            }
            _ => {}
        }
        if start.elapsed() > limit {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(not(windows))]
async fn install(plan: &Plan, say: &impl Fn(String)) -> Result<()> {
    if plan.file.extension().is_none_or(|e| e != "deb") {
        replace(&plan.file, &plan.program)?;
        run("systemctl", &["restart", "homeostat-agent"], 90).await?;
        return Ok(());
    }
    // Un autre apt ou dpkg en cours : attendre qu'il ait fini.
    let out = run(
        "apt-get",
        &[
            "install",
            "-y",
            "-q",
            // Après un retour en arrière, dpkg tient déjà cette version pour installée.
            "--reinstall",
            "--allow-downgrades",
            "-o",
            "DPkg::Lock::Timeout=300",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            &plan.file.to_string_lossy(),
        ],
        600,
    )
    .await
    .context("installation du paquet")?;
    say(out.trim_end().to_string());
    // Le paquet relance le service ; sans effet s'il l'a déjà fait.
    run("systemctl", &["start", "homeostat-agent"], 90).await?;
    Ok(())
}

/// Remplace un exécutable, même en cours d'utilisation.
#[cfg(not(windows))]
fn replace(from: &Path, to: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = to.with_extension("new");
    std::fs::copy(from, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    sync(&tmp)?;
    std::fs::rename(&tmp, to).with_context(|| format!("remplacement de {}", to.display()))
}

#[cfg(not(windows))]
async fn put_back(paths: &Paths, plan: &Plan) -> Result<()> {
    let _ = std::fs::remove_file(contact_file(paths));
    replace(&previous(paths), &plan.program)?;
    run("systemctl", &["restart", "homeostat-agent"], 90).await?;
    Ok(())
}

/// Exe en place pendant l'échange : même nom que dans install-agent.ps1, qui sait le reprendre.
#[cfg(windows)]
fn old_exe(plan: &Plan) -> PathBuf {
    plan.program.with_file_name("homeostat-agent.old.exe")
}

/// Un antivirus ou l'arrêt du service peut garder l'exe ouvert quelques secondes.
#[cfg(windows)]
async fn insist(what: &str, f: impl Fn() -> std::io::Result<()>) -> Result<()> {
    let start = Instant::now();
    loop {
        match f() {
            Ok(()) => return Ok(()),
            Err(e) if start.elapsed() > Duration::from_secs(20) => {
                return Err(e).context(what.to_string())
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

#[cfg(windows)]
async fn install(plan: &Plan, _say: &impl Fn(String)) -> Result<()> {
    let (new, old) = (
        plan.program.with_file_name("homeostat-agent.new.exe"),
        old_exe(plan),
    );
    let _ = std::fs::remove_file(&old);
    std::fs::copy(&plan.file, &new)?;
    sync(&new)?;
    crate::service::stop_and_wait(Duration::from_secs(60))?;
    insist("mise de côté de l'exe en place", || {
        std::fs::rename(&plan.program, &old)
    })
    .await?;
    insist("mise en place du nouvel exe", || {
        std::fs::rename(&new, &plan.program)
    })
    .await?;
    crate::service::start_and_wait(Duration::from_secs(60))
}

#[cfg(windows)]
async fn put_back(paths: &Paths, plan: &Plan) -> Result<()> {
    let old = old_exe(plan);
    let _ = std::fs::remove_file(plan.program.with_file_name("homeostat-agent.new.exe"));
    if old.exists() {
        crate::service::stop_and_wait(Duration::from_secs(60))?;
        insist("retour de l'exe précédent", || {
            std::fs::rename(&old, &plan.program)
        })
        .await?;
    }
    let _ = std::fs::remove_file(contact_file(paths));
    crate::service::start_and_wait(Duration::from_secs(60))
}

/// Attend la fin de l'échange. Appelé par l'agent en place après [`start`], ou par celui qui a
/// démarré ensuite. `None` : l'échange n'avait pas commencé.
pub async fn outcome(paths: &Paths, job: i64) -> Option<Outcome> {
    let plan = load_plan(paths).filter(|p| p.job == job)?;
    loop {
        if let Some(r) = std::fs::read(result_file(paths))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
        {
            return Some(r);
        }
        let log = std::fs::read_to_string(log_file(paths)).unwrap_or_default();
        crate::live::tail(&log);
        let silent = std::fs::metadata(alive_file(paths))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        // Machine redémarrée pendant l'échange : la version qui tourne dit où il en était.
        if silent.is_some_and(|s| s > SILENT) {
            return Some(Outcome {
                log,
                error: (AGENT_VERSION != plan.to).then(|| {
                    format!("échange interrompu : l'agent {AGENT_VERSION} est resté en place")
                }),
            });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Retire les fichiers de travail, une fois le résultat envoyé.
pub async fn clear(paths: &Paths) {
    #[cfg(windows)]
    if let Some(p) = load_plan(paths) {
        let _ = std::fs::remove_file(old_exe(&p));
    }
    let _ = std::fs::remove_file(plan_file(paths));
    // Sous Windows, la copie de l'agent reste ouverte jusqu'à la fin de son processus.
    for _ in 0..20 {
        if std::fs::remove_dir_all(dir(paths)).is_ok() || !dir(paths).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(name: &str) -> Paths {
        let base =
            std::env::temp_dir().join(format!("homeostat-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("update")).unwrap();
        Paths {
            config: base.join("agent.toml"),
            data: base.clone(),
            logs: base.join("logs"),
        }
    }

    fn plan(p: &Paths, to: &str) {
        let plan = Plan {
            job: 7,
            from: "0.0.1".into(),
            to: to.into(),
            file: "x".into(),
            program: "y".into(),
            config: p.config.clone(),
        };
        std::fs::write(plan_file(p), serde_json::to_vec(&plan).unwrap()).unwrap();
        std::fs::write(log_file(p), "journal").unwrap();
    }

    #[tokio::test]
    async fn result_is_read_by_whichever_agent_runs_at_the_end() {
        let p = paths("result");
        assert!(outcome(&p, 7).await.is_none(), "rien n'a commencé");
        plan(&p, "9.9.9");
        assert!(outcome(&p, 8).await.is_none(), "autre job");
        let r = Outcome {
            log: "fini".into(),
            error: Some("non".into()),
        };
        std::fs::write(result_file(&p), serde_json::to_vec(&r).unwrap()).unwrap();
        let got = outcome(&p, 7).await.unwrap();
        assert_eq!(
            (got.log.as_str(), got.error.as_deref()),
            ("fini", Some("non"))
        );
        clear(&p).await;
        assert!(!dir(&p).exists());
    }

    /// Machine redémarrée pendant l'échange : personne n'écrira plus de résultat.
    #[tokio::test]
    async fn interrupted_swap_is_judged_on_the_running_version() {
        let p = paths("silent");
        let old = std::time::SystemTime::now() - SILENT - Duration::from_secs(5);
        for (to, ok) in [(AGENT_VERSION, true), ("9.9.9", false)] {
            plan(&p, to);
            let f = std::fs::File::create(alive_file(&p)).unwrap();
            f.set_modified(old).unwrap();
            assert_eq!(outcome(&p, 7).await.unwrap().error.is_none(), ok, "{to}");
        }
    }

    #[tokio::test]
    async fn only_the_new_agent_counts_as_a_contact() {
        let p = paths("contact");
        contacted(&p);
        assert!(!contact_file(&p).exists(), "aucune mise à jour en cours");
        plan(&p, "9.9.9");
        contacted(&p);
        let short = Duration::from_millis(600);
        assert!(!contact(&p, "9.9.9", short).await, "c'est l'ancien agent");
        std::fs::write(contact_file(&p), "9.9.9").unwrap();
        assert!(contact(&p, "9.9.9", short).await);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn a_bad_executable_is_refused_before_any_change() {
        use std::os::unix::fs::PermissionsExt;
        let p = paths("try");
        let exe = dir(&p).join("agent");
        let write = |body: &str| {
            std::fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let check = || async { try_new(&exe, "1.2.3", &p.config).await };
        write("exit 3");
        assert!(format!("{:#}", check().await.unwrap_err()).contains("ne démarre pas"));
        write("echo homeostat-agent 1.2.2");
        assert!(format!("{:#}", check().await.unwrap_err()).contains("homeostat-agent 1.2.2"));
        write("[ \"$1\" = --version ] && echo homeostat-agent 1.2.3 && exit; echo 'serveur injoignable' >&2; exit 1");
        let e = format!("{:#}", check().await.unwrap_err());
        assert!(
            e.contains("ne joint pas") && e.contains("serveur injoignable"),
            "{e}"
        );
        write("echo homeostat-agent 1.2.3");
        check().await.unwrap();
    }
}
