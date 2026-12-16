//! Homeostat — agent (Debian / Windows).

mod client;
mod config;
mod runner;
mod sysinfo;
mod tls;
mod winget_parse;

#[cfg(not(windows))]
mod linux;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod windows;

use anyhow::{Context, Result};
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

/// Applique les mises à jour : (appliquées, en échec, redémarrage requis).
#[allow(unused_variables)]
pub async fn apply(paths: &Paths, eligible: &[AvailableUpdate], full: bool, log: &mut String) -> Result<(Vec<String>, Vec<String>, bool)> {
    #[cfg(windows)]
    {
        windows::upgrade(paths, eligible, log).await
    }
    #[cfg(not(windows))]
    {
        let (a, f) = linux::upgrade(eligible, full, log).await?;
        Ok((a, f, linux::reboot_required().await))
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
#[command(name = "homeostat-agent", version, about = "Agent Homeostat (inventaire + patch)")]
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
    match file {
        Some(f) => {
            let (nb, guard) = tracing_appender::non_blocking(f);
            let file_layer = fmt::layer().with_ansi(false).with_target(false).with_writer(nb);
            if stdout {
                reg.with(file_layer).with(fmt::layer().with_target(false)).init();
            } else {
                reg.with(file_layer).init();
            }
            Some(guard)
        }
        None => {
            reg.with(fmt::layer().with_target(false)).init();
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
            Cmd::Enroll { server, token, ca_fingerprint, force } => {
                if paths.is_enrolled() && !force {
                    anyhow::bail!("agent déjà enrôlé (utilisez --force pour réenrôler)");
                }
                let mut cfg = AgentConfig::load(&paths.config).unwrap_or_default();
                cfg.server_url = server;
                cfg.enroll_token = Some(token);
                cfg.ca_fingerprint = ca_fingerprint;
                let id = client::enroll(&mut cfg, &paths, current_os()).await.context("enrôlement")?;
                println!("Agent enrôlé (hôte {id}). Démarrez le service homeostat-agent.");
                Ok(())
            }
            Cmd::Inventory { refresh } => {
                let c = collect(&paths, refresh).await?;
                let inv = Inventory {
                    hostname: sysinfo::hostname(),
                    os: current_os(),
                    os_info: c.os_info,
                    ip_addresses: sysinfo::ip_addresses(),
                    packages: c.packages,
                    updates: c.updates,
                    reboot_required: c.reboot_required,
                    agent_version: client::AGENT_VERSION.into(),
                    collected_at: chrono::Utc::now(),
                    warnings: c.warnings,
                };
                println!("{}", serde_json::to_string_pretty(&inv)?);
                Ok(())
            }
            Cmd::Status => {
                let cfg = AgentConfig::load(&paths.config).unwrap_or_default();
                println!("Version        : {}", client::AGENT_VERSION);
                println!("Configuration  : {}", paths.config.display());
                println!("Serveur        : {}", if cfg.server_url.is_empty() { "(non configuré)" } else { &cfg.server_url });
                println!("Enrôlé         : {}", if paths.is_enrolled() { "oui" } else { "non" });
                if let Ok(id) = std::fs::read_to_string(paths.host_id()) {
                    println!("ID hôte        : {}", id.trim());
                }
                println!("Journaux       : {}", paths.logs.display());
                Ok(())
            }
            #[cfg(windows)]
            Cmd::Service { .. } => unreachable!(),
        }
    })
}
