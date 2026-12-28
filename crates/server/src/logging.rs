//! Journalisation : sortie standard (journald / docker logs) + fichiers à rotation quotidienne.

use crate::config::LogSection;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, EnvFilter};

pub const LOG_PREFIX: &str = "homeostat-server";

pub fn init(cfg: &LogSection) -> anyhow::Result<Option<WorkerGuard>> {
    let filter = EnvFilter::try_from_env("HOMEOSTAT_LOG")
        .or_else(|_| EnvFilter::try_new(&cfg.level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let file_layer_and_guard = match std::fs::create_dir_all(&cfg.dir) {
        Ok(()) => {
            let appender = RollingFileAppender::builder()
                .rotation(Rotation::DAILY)
                .filename_prefix(LOG_PREFIX)
                .filename_suffix("log")
                .max_log_files(cfg.retention_days.max(1) as usize)
                .build(&cfg.dir)?;
            let (nb, guard) = tracing_appender::non_blocking(appender);
            Some((nb, guard))
        }
        Err(e) => {
            eprintln!("journal fichier désactivé ({}): {e}", cfg.dir.display());
            None
        }
    };

    let registry = tracing_subscriber::registry().with(filter);
    // Couleurs dans un terminal seulement : `docker logs` garderait les codes tels quels.
    let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let stdout = fmt::layer().with_target(false).with_ansi(color);

    match (file_layer_and_guard, cfg.json) {
        (Some((nb, guard)), true) => {
            registry
                .with(stdout.json())
                .with(fmt::layer().json().with_ansi(false).with_writer(nb))
                .init();
            Ok(Some(guard))
        }
        (Some((nb, guard)), false) => {
            registry
                .with(stdout)
                .with(
                    fmt::layer()
                        .with_ansi(false)
                        .with_target(false)
                        .with_writer(nb),
                )
                .init();
            Ok(Some(guard))
        }
        (None, true) => {
            registry.with(stdout.json()).init();
            Ok(None)
        }
        (None, false) => {
            registry.with(stdout).init();
            Ok(None)
        }
    }
}

/// Renvoie les `lines` dernières lignes du journal fichier le plus récent.
pub fn tail(cfg: &LogSection, lines: usize) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(&cfg.dir) else {
        return vec![];
    };
    let mut files: Vec<_> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(LOG_PREFIX))
        .collect();
    files.sort_by_key(|e| e.file_name());
    let Some(last) = files.last() else {
        return vec![];
    };
    let Ok(content) = std::fs::read_to_string(last.path()) else {
        return vec![];
    };
    let all: Vec<&str> = content.lines().collect();
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
