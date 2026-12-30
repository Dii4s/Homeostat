//! Homeostat — agent (Debian / Windows).

mod client;
mod config;
mod hooks;
mod live;
mod runner;
mod servers;
mod smart;
mod sysinfo;
mod tls;
mod update;
mod winget_parse;

#[cfg(not(windows))]
mod docker;
#[cfg(not(windows))]
mod linux;
#[cfg(not(windows))]
mod repos;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod windows;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::{AgentConfig, Paths};
use homeostat_common::*;
use std::path::PathBuf;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, EnvFilter};

/// Résultat d'une collecte locale.
pub struct Collected {
    pub os_info: OsInfo,
    pub packages: Vec<InstalledPackage>,
    pub updates: Vec<AvailableUpdate>,
    pub reboot_required: bool,
    pub warnings: Vec<String>,
    /// Liste des MAJ non rafraîchie ou incomplète (voir `Inventory::update_error`).
    pub update_error: Option<String>,
    pub disks: Vec<DiskUsage>,
    pub hardware: Option<Hardware>,
    pub boot_time: Option<chrono::DateTime<chrono::Utc>>,
    pub failed_units: Vec<String>,
    /// Dépôts apt (Debian).
    pub repos: Option<Vec<RepoSource>>,
}

impl Collected {
    /// Inventaire à envoyer, sans les conteneurs ni les disques. `refreshed` : les dépôts
    /// viennent d'être interrogés. `scripts` : la machine accepte ceux d'un patch.
    pub fn into_inventory(self, refreshed: bool, scripts: bool) -> Inventory {
        Inventory {
            hostname: sysinfo::hostname(),
            os: current_os(),
            os_info: self.os_info,
            ip_addresses: sysinfo::ip_addresses(),
            packages: self.packages,
            updates: self.updates,
            reboot_required: self.reboot_required,
            agent_version: client::AGENT_VERSION.into(),
            self_update: update::supported(),
            collected_at: chrono::Utc::now(),
            warnings: self.warnings,
            update_error: self.update_error,
            // Windows interroge toujours Windows Update : liste fraîche.
            refreshed: refreshed || cfg!(windows),
            disks: self.disks,
            hardware: self.hardware,
            boot_time: self.boot_time,
            failed_units: self.failed_units,
            docker: None,
            repos: self.repos,
            hooks: Some(scripts),
            smart: None,
        }
    }
}

/// Bilan d'un patch, connu même quand il échoue en cours de route.
#[derive(Debug, Default)]
pub struct ApplyOutcome {
    pub applied: Vec<String>,
    pub failed: Vec<String>,
    pub removed: Vec<String>,
    pub reboot_required: bool,
    pub error: Option<String>,
}

pub fn current_os() -> OsKind {
    if cfg!(windows) {
        OsKind::Windows
    } else {
        OsKind::Debian
    }
}

#[allow(unused_variables)]
pub async fn collect(paths: &Paths, refresh: bool) -> Result<Collected> {
    #[cfg(windows)]
    {
        windows::collect(paths).await
    }
    #[cfg(not(windows))]
    {
        linux::collect(refresh).await
    }
}

/// Applique les mises à jour. `job` nomme l'unité systemd du patch (Debian).
#[allow(unused_variables)]
pub async fn apply(
    paths: &Paths,
    eligible: &[AvailableUpdate],
    full: bool,
    job: i64,
    log: &mut String,
) -> ApplyOutcome {
    #[cfg(windows)]
    {
        match windows::upgrade(paths, eligible, log).await {
            Ok((applied, failed, reboot_required)) => ApplyOutcome {
                applied,
                failed,
                removed: vec![],
                reboot_required,
                error: None,
            },
            Err(e) => ApplyOutcome {
                failed: eligible.iter().map(|u| u.id.clone()).collect(),
                error: Some(format!("{e:#}")),
                ..Default::default()
            },
        }
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "patch", &paths.tmp());
        let mut o = match linux::upgrade(eligible, full, Some(&ctx), log).await {
            Ok(o) => o,
            Err(e) => ApplyOutcome {
                failed: eligible.iter().map(|u| u.id.clone()).collect(),
                error: Some(format!("{e:#}")),
                ..Default::default()
            },
        };
        o.reboot_required = linux::reboot_required().await;
        o
    }
}

/// Nettoyage après un patch réussi (Debian : `apt-get autoremove`) : paquets supprimés.
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn autoremove(paths: &Paths, job: i64, log: &mut String) -> Result<Vec<String>> {
    #[cfg(windows)]
    {
        log.push_str("Nettoyage après patch : sans objet sous Windows.\n");
        Ok(vec![])
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "patch", &paths.tmp());
        linux::autoremove(Some(&ctx), log).await
    }
}

/// Réparation du système de paquets : (paquets supprimés ou à supprimer, erreur).
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn repair(
    paths: &Paths,
    apply: bool,
    allow_remove: &[String],
    job: i64,
    log: &mut String,
) -> (Vec<String>, Option<String>) {
    #[cfg(windows)]
    {
        (
            vec![],
            Some("réparation non prise en charge sous Windows".into()),
        )
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "repair", &paths.tmp());
        linux::repair(apply, allow_remove, Some(&ctx), log).await
    }
}

#[allow(unused_variables)]
#[cfg_attr(windows, allow(clippy::ptr_arg))]
pub async fn disk_tools(paths: &Paths, job: i64, log: &mut String) -> Option<String> {
    #[cfg(windows)]
    {
        Some("rien à installer sous Windows".into())
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "disks", &paths.tmp());
        linux::disk_tools(Some(&ctx), log).await
    }
}

#[allow(unused_variables)]
pub async fn reboot_required(paths: &Paths) -> bool {
    #[cfg(windows)]
    {
        windows::reboot_pending_registry()
    }
    #[cfg(not(windows))]
    {
        linux::reboot_required().await
    }
}

/// Besoin de redémarrage signalé explicitement par le système (et non déduit).
pub fn reboot_confirmed() -> bool {
    #[cfg(windows)]
    {
        windows::reboot_pending_registry()
    }
    #[cfg(not(windows))]
    {
        linux::reboot_marker()
    }
}

/// Paquets dans un état incohérent (texte vide si tout va bien).
pub async fn packages_broken() -> String {
    #[cfg(windows)]
    {
        String::new()
    }
    #[cfg(not(windows))]
    {
        linux::dpkg_audit().await
    }
}

/// Reprise d'un patch ou d'une réparation interrompu par un arrêt de l'agent :
/// attend la fin de l'unité systemd et renvoie le bilan réel (`None` : rien lancé).
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn resume_interrupted(paths: &Paths, job: i64, log: &mut String) -> Option<ApplyOutcome> {
    #[cfg(windows)]
    {
        None
    }
    #[cfg(not(windows))]
    {
        linux::resume(job, &paths.tmp(), log).await
    }
}

/// Ce que l'agent retient entre deux scans des conteneurs.
#[cfg(not(windows))]
pub type DockerCache = tokio::sync::Mutex<docker::Digests>;
#[cfg(windows)]
pub type DockerCache = ();

/// Docker et ses conteneurs (Debian). `force` : interroger les registres sans attendre.
#[allow(unused_variables)]
pub async fn docker_report(cache: &DockerCache, force: bool) -> Option<DockerReport> {
    #[cfg(windows)]
    {
        None
    }
    #[cfg(not(windows))]
    {
        Some(docker::report(cache, force).await)
    }
}

/// Met à jour des conteneurs Docker Compose : (bilan, conteneurs dont la nouvelle image
/// ne démarre pas).
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn update_containers(
    paths: &Paths,
    cache: &DockerCache,
    job: i64,
    only: &[String],
    exclusions: &[String],
    cleanup: bool,
    log: &mut String,
) -> (ApplyOutcome, Vec<String>) {
    #[cfg(windows)]
    {
        let error = Some("conteneurs non pris en charge sous Windows".into());
        (
            ApplyOutcome {
                error,
                ..Default::default()
            },
            vec![],
        )
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "containers", &paths.tmp());
        docker::update(&ctx, cache, only, exclusions, cleanup, log)
            .await
            .split()
    }
}

/// Reprise d'une mise à jour de conteneurs interrompue (`None` : rien n'avait commencé).
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn resume_containers(
    paths: &Paths,
    cache: &DockerCache,
    job: i64,
    log: &mut String,
) -> Option<(ApplyOutcome, Vec<String>)> {
    #[cfg(windows)]
    {
        None
    }
    #[cfg(not(windows))]
    {
        let ctx = linux::UnitCtx::new(job, "containers", &paths.tmp());
        Some(docker::resume(&ctx, cache, log).await?.split())
    }
}

/// Fichiers de travail d'un job (état, journaux d'unité), à retirer une fois le résultat envoyé.
#[allow(unused_variables)]
pub fn clear_job_files(paths: &Paths, job: i64) {
    #[cfg(not(windows))]
    linux::clear_job_files(job, &paths.tmp());
}

pub async fn schedule_reboot(log: &mut String) -> Result<()> {
    #[cfg(windows)]
    {
        windows::schedule_reboot(log).await
    }
    #[cfg(not(windows))]
    {
        linux::schedule_reboot(log).await
    }
}

#[derive(Parser)]
#[command(
    name = "homeostat-agent",
    version,
    about = "Agent Homeostat (inventaire + patch)"
)]
struct Cli {
    /// Fichier de configuration.
    #[arg(short, long, env = "HOMEOSTAT_AGENT_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Exécute l'agent au premier plan (systemd / débogage).
    Run,
    /// Enrôle l'agent auprès du serveur avec un jeton généré dans l'interface.
    Enroll {
        /// URL du canal agents, ex : https://patch.corp.lan:7171
        #[arg(long)]
        server: String,
        /// Jeton à usage unique ; peut aussi être passé par la variable
        /// HOMEOSTAT_ENROLL_TOKEN (évite de l'exposer dans la liste des processus).
        #[arg(long, env = "HOMEOSTAT_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
        /// Empreinte de la CA (affichée dans l'interface), ex : sha256:ab12…
        #[arg(long)]
        ca_fingerprint: String,
        /// Réenrôle même si l'agent possède déjà un certificat.
        #[arg(long)]
        force: bool,
    },
    /// Affiche l'inventaire local en JSON (sans contacter le serveur).
    Inventory {
        /// Rafraîchit les sources (apt-get update) avant la collecte.
        #[arg(long)]
        refresh: bool,
    },
    /// Affiche l'état de l'agent.
    Status,
    /// Vérifie que le serveur répond à cet agent.
    Check,
    /// Mise à jour de l'agent : fait l'échange (lancé par l'agent lui-même).
    #[command(hide = true)]
    FinishUpdate,
    /// Gestion du service Windows.
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[cfg(windows)]
#[derive(Subcommand)]
enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    /// Point d'entrée utilisé par le gestionnaire de services.
    Run,
}

pub fn init_logging(paths: &Paths, level: &str, stdout: bool) -> Option<WorkerGuard> {
    let filter = EnvFilter::try_from_env("HOMEOSTAT_LOG").unwrap_or_else(|_| EnvFilter::new(level));
    let file = std::fs::create_dir_all(&paths.logs).ok().and_then(|_| {
        tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("homeostat-agent")
            .filename_suffix("log")
            .max_log_files(14)
            .build(&paths.logs)
            .ok()
    });
    let reg = tracing_subscriber::registry().with(filter);
    // Couleurs dans un terminal seulement, pas dans le journal de systemd.
    let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    match file {
        Some(f) => {
            let (nb, guard) = tracing_appender::non_blocking(f);
            let file_layer = fmt::layer()
                .with_ansi(false)
                .with_target(false)
                .with_writer(nb);
            if stdout {
                reg.with(file_layer)
                    .with(fmt::layer().with_target(false).with_ansi(color))
                    .init();
            } else {
                reg.with(file_layer).init();
            }
            Some(guard)
        }
        None => {
            reg.with(fmt::layer().with_target(false).with_ansi(color))
                .init();
            None
        }
    }
}

fn paths_with(config: Option<PathBuf>) -> Paths {
    let mut p = Paths::default_for_os();
    if let Some(c) = config {
        p.config = c;
    }
    p
}

pub async fn run_agent(paths: Paths) -> Result<()> {
    config::lock_down(&paths);
    match client::finish_pending_renewal(&paths) {
        Ok(true) => tracing::info!("renouvellement de certificat interrompu terminé au démarrage"),
        Ok(false) => {}
        Err(e) => tracing::error!("renouvellement en attente : {e:#}"),
    }
    let cfg = AgentConfig::load(&paths.config)?;
    if !paths.is_enrolled() {
        anyhow::bail!(
            "agent non enrôlé : lancez `homeostat-agent enroll --server … --token … --ca-fingerprint …` \
             (commande fournie par l'interface web, menu Hosts → Ajouter)"
        );
    }
    let agent = runner::Agent::new(cfg, paths)?;
    agent.run().await
}

fn main() -> Result<()> {
    let _ = (*tls::provider()).clone().install_default();
    let cli = Cli::parse();
    let paths = paths_with(cli.config);

    #[cfg(windows)]
    if let Some(Cmd::Service { action }) = &cli.cmd {
        return match action {
            ServiceAction::Run => service::run_dispatcher(),
            ServiceAction::Install => service::install(),
            ServiceAction::Uninstall => service::uninstall(),
            ServiceAction::Start => service::start(),
            ServiceAction::Stop => service::stop(),
        };
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        match cli.cmd.unwrap_or(Cmd::Run) {
            Cmd::Run => {
                let cfg = AgentConfig::load(&paths.config).unwrap_or_default();
                let _g = init_logging(&paths, &cfg.log_level, true);
                if let Err(e) = run_agent(paths).await {
                    tracing::error!("{e:#}");
                    return Err(e);
                }
                Ok(())
            }
            Cmd::Enroll {
                server,
                token,
                ca_fingerprint,
                force,
            } => {
                if paths.is_enrolled() && !force {
                    anyhow::bail!("agent déjà enrôlé (utilisez --force pour réenrôler)");
                }
                let mut cfg = AgentConfig::load(&paths.config).unwrap_or_default();
                cfg.server_url = server;
                cfg.enroll_token = Some(token);
                cfg.ca_fingerprint = ca_fingerprint;
                let local = paths
                    .is_enrolled()
                    .then(|| std::fs::read_to_string(paths.host_id()).ok())
                    .flatten()
                    .map(|s| s.trim().to_string());
                match client::enroll(&mut cfg, &paths, current_os()).await {
                    Ok(id) => {
                        println!("Agent enrôlé (hôte {id}). Démarrez le service homeostat-agent.")
                    }
                    Err(e) => match (e.downcast_ref::<client::AlreadyEnrolled>(), local) {
                        // Même machine, même hôte : rien à faire, le certificat est gardé.
                        (Some(a), Some(id)) if a.host_id == id => println!(
                            "Machine déjà enrôlée (hôte {id}) : certificat et configuration conservés."
                        ),
                        // Jeton refusé par ailleurs (expiré, serveur antérieur…).
                        (None, Some(id)) if client::http_status(&e) == Some(403) => {
                            return Err(e.context(format!(
                                "cette machine est déjà enrôlée (hôte {id}) et garde son certificat ; \
                                 pour la réenrôler, utilisez une nouvelle commande (bouton « Réenrôler »)"
                            )))
                        }
                        _ => return Err(e.context("enrôlement")),
                    },
                }
                Ok(())
            }
            Cmd::Inventory { refresh } => {
                let scripts = AgentConfig::load(&paths.config).unwrap_or_default().scripts;
                let c = collect(&paths, refresh).await?;
                let mut inv = c.into_inventory(refresh, scripts);
                if runner::load_settings(&paths).is_some_and(|s| s.docker) {
                    inv.docker = docker_report(&Default::default(), refresh).await;
                }
                inv.smart = smart::report(&paths, &Default::default(), true).await;
                println!("{}", serde_json::to_string_pretty(&inv)?);
                Ok(())
            }
            Cmd::Status => {
                let cfg = AgentConfig::load(&paths.config).unwrap_or_default();
                println!("Version        : {}", client::AGENT_VERSION);
                println!("Configuration  : {}", paths.config.display());
                println!(
                    "Serveur        : {}",
                    if cfg.server_url.is_empty() {
                        "(non configuré)"
                    } else {
                        &cfg.server_url
                    }
                );
                println!(
                    "Enrôlé         : {}",
                    if paths.is_enrolled() { "oui" } else { "non" }
                );
                if let Ok(id) = std::fs::read_to_string(paths.host_id()) {
                    println!("ID hôte        : {}", id.trim());
                }
                println!("Journaux       : {}", paths.logs.display());
                Ok(())
            }
            Cmd::Check => {
                let cfg = AgentConfig::load(&paths.config)?;
                let known = runner::load_settings(&paths);
                let known = known.as_ref().map_or(&[][..], |s| &s.servers);
                let servers = std::sync::Arc::new(servers::Servers::new(&cfg.server_url, known));
                let api = client::Api::new(&cfg, &paths, servers.clone())?;
                // Une fois par adresse connue.
                let mut r = api.hello().await;
                for _ in known {
                    if !matches!(&r, Err(e) if client::http_status(e).is_none()) {
                        break;
                    }
                    r = api.hello().await;
                }
                r?;
                println!("Le serveur répond ({})", servers.current());
                Ok(())
            }
            Cmd::FinishUpdate => update::supervise(&paths).await,
            #[cfg(windows)]
            Cmd::Service { .. } => unreachable!(),
        }
    })
}
