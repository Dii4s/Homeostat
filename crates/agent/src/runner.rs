//! Boucles de l'agent : long-poll des jobs, scans périodiques, exécution.

use crate::client::{Api, AGENT_VERSION};
use crate::config::{AgentConfig, Paths};
use crate::{collect, current_os, sysinfo};
use anyhow::Result;
use chrono::Utc;
use homeostat_common::*;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

pub struct Agent {
    pub cfg: AgentConfig,
    pub paths: Paths,
    /// Client mTLS ; remplacé à chaud après un renouvellement de certificat.
    api: std::sync::RwLock<Arc<Api>>,
    /// Sérialise scans et jobs (verrou apt / WUA).
    work: Mutex<()>,
    scan_interval: AtomicU32,
    /// Dernière tentative de renouvellement (au plus une par heure).
    last_renewal: std::sync::Mutex<Option<std::time::Instant>>,
}

impl Agent {
    pub fn new(cfg: AgentConfig, paths: Paths) -> Result<Arc<Self>> {
        let api = Arc::new(Api::new(&cfg, &paths)?);
        let interval = cfg.scan_interval_minutes.max(5);
        Ok(Arc::new(Agent {
            cfg,
            paths,
            api: std::sync::RwLock::new(api),
            work: Mutex::new(()),
            scan_interval: AtomicU32::new(interval),
            last_renewal: std::sync::Mutex::new(None),
        }))
    }

    fn api(&self) -> Arc<Api> {
        self.api.read().unwrap().clone()
    }

    /// Renouvelle le certificat client à la demande du serveur.
    async fn renew_certificate(&self) {
        {
            let mut last = self.last_renewal.lock().unwrap();
            if last.map(|t| t.elapsed() < Duration::from_secs(3600)).unwrap_or(false) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        tracing::info!("renouvellement du certificat client demandé par le serveur");
        match self.api().renew_certificate(&self.paths).await {
            Ok(()) => match Api::new(&self.cfg, &self.paths) {
                Ok(api) => {
                    *self.api.write().unwrap() = Arc::new(api);
                    tracing::info!("certificat client renouvelé");
                }
                Err(e) => tracing::error!("nouveau certificat inutilisable : {e:#}"),
            },
            Err(e) => tracing::warn!("renouvellement du certificat : {e:#} (nouvel essai dans 1 h)"),
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        tracing::info!(version = AGENT_VERSION, server = %self.cfg.server_url, "agent démarré");
        let (tx, mut rx) = mpsc::channel::<Job>(64);

        // Exécuteur de jobs (séquentiel).
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                me.execute(job).await;
            }
        });

        // Scans périodiques (le premier est déclenché par le serveur après l'enrôlement
        // ou ci-dessous au démarrage).
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            loop {
                if let Err(e) = me.scan_and_report(true).await {
                    tracing::warn!("scan périodique: {e:#}");
                }
                let mins = me.scan_interval.load(Ordering::Relaxed).max(5);
                tokio::time::sleep(Duration::from_secs(mins as u64 * 60)).await;
            }
        });

        // Long-poll.
        let mut backoff = 5u64;
        loop {
            match self.api().poll(50).await {
                Ok(resp) => {
                    backoff = 5;
                    if resp.settings.renew_cert {
                        self.renew_certificate().await;
                    }
                    if resp.settings.scan_interval_minutes > 0 {
                        self.scan_interval.store(resp.settings.scan_interval_minutes, Ordering::Relaxed);
                    }
                    for job in resp.jobs {
                        tracing::info!(job = job.id, kind = ?job.kind, "job reçu");
                        let _ = tx.send(job).await;
                    }
                }
                Err(e) => {
                    tracing::warn!("serveur injoignable ({e:#}), nouvel essai dans {backoff}s");
                    tokio::time::sleep(Duration::from_secs(backoff)).await;
                    backoff = (backoff * 2).min(120);
                }
            }
        }
    }

    async fn scan_and_report(&self, refresh: bool) -> Result<Inventory> {
        let _g = self.work.lock().await;
        let inv = self.inventory(refresh).await?;
        self.api().inventory(&inv).await?;
        tracing::info!(packages = inv.packages.len(), updates = inv.updates.len(), reboot = inv.reboot_required, "inventaire envoyé");
        Ok(inv)
    }

    async fn inventory(&self, refresh: bool) -> Result<Inventory> {
        let c = collect(&self.paths, refresh).await?;
        Ok(Inventory {
            hostname: sysinfo::hostname(),
            os: current_os(),
            os_info: c.os_info,
            ip_addresses: sysinfo::ip_addresses(),
            packages: c.packages,
            updates: c.updates,
            reboot_required: c.reboot_required,
            agent_version: AGENT_VERSION.into(),
            collected_at: Utc::now(),
            warnings: c.warnings,
        })
    }

    async fn send_result(&self, id: i64, res: &JobResult) {
        let mut delay = 5;
        for _ in 0..30 {
            match self.api().job_result(id, res).await {
                Ok(()) => return,
                // Job annulé/clôturé ou inconnu côté serveur : inutile d'insister.
                Err(e) if matches!(crate::client::http_status(&e), Some(404) | Some(409)) => {
                    tracing::info!(job = id, "résultat refusé par le serveur : {e:#}");
                    return;
                }
                Err(e) => {
                    tracing::warn!(job = id, "envoi du résultat: {e:#} (nouvel essai dans {delay}s)");
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(300);
                }
            }
        }
        tracing::error!(job = id, "résultat abandonné après 30 tentatives");
    }

    async fn execute(&self, job: Job) {
        match self.api().job_start(job.id).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(job = job.id, "job annulé côté serveur");
                return;
            }
            Err(e) => tracing::warn!(job = job.id, "démarrage: {e:#} (exécution quand même)"),
        }
        let mut log = String::new();
        let mut res = match &job.kind {
            JobKind::Scan => match self.scan_and_report(true).await {
                Ok(inv) => JobResult {
                    outcome: JobOutcome::Success,
                    output: format!(
                        "Inventaire : {} logiciel(s)/paquet(s), {} mise(s) à jour disponible(s), redémarrage requis : {}\n{}",
                        inv.packages.len(),
                        inv.updates.len(),
                        if inv.reboot_required { "oui" } else { "non" },
                        inv.warnings.iter().map(|w| format!("AVERTISSEMENT : {w}\n")).collect::<String>()
                    ),
                    applied: vec![],
                    failed: vec![],
                    reboot_required: inv.reboot_required,
                    rebooting: false,
                },
                Err(e) => fail(format!("scan en échec : {e:#}")),
            },
            JobKind::Reboot => {
                log.push_str("Redémarrage demandé depuis la console.\n");
                let r = JobResult { outcome: JobOutcome::Success, output: log.clone(), applied: vec![], failed: vec![], reboot_required: false, rebooting: true };
                self.send_result(job.id, &r).await;
                let mut l = String::new();
                if let Err(e) = crate::schedule_reboot(&mut l).await {
                    tracing::error!("redémarrage: {e:#}");
                }
                return;
            }
            JobKind::Upgrade { scope, reboot, exclusions, sources, only, blocked } => {
                let _g = self.work.lock().await;
                self.upgrade(*scope, *reboot, exclusions, sources, only, blocked, &mut log).await
            }
        };
        res.output = truncate_log(&res.output, 1_500_000);
        let reboot_after = res.rebooting;
        self.send_result(job.id, &res).await;

        // Inventaire à jour après un patch.
        if matches!(job.kind, JobKind::Upgrade { .. }) {
            if let Err(e) = self.scan_and_report(false).await {
                tracing::warn!("inventaire post-patch: {e:#}");
            }
        }
        if reboot_after {
            let mut l = String::new();
            if let Err(e) = crate::schedule_reboot(&mut l).await {
                tracing::error!("redémarrage: {e:#}");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn upgrade(
        &self,
        scope: UpdateScope,
        reboot: RebootPolicy,
        exclusions: &[String],
        sources: &[PackageSource],
        only: &[String],
        blocked: &[BlockCategory],
        log: &mut String,
    ) -> JobResult {
        log.push_str(&format!(
            "Patch démarré {} — portée={:?} redémarrage={:?} exclusions={:?} sources={:?} bannies={:?}{}\n",
            Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
            scope,
            reboot,
            exclusions,
            sources,
            blocked.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            if only.is_empty() { String::new() } else { format!(" sélection={only:?}") }
        ));
        // 1. Liste fraîche des MAJ.
        let collected = match collect(&self.paths, true).await {
            Ok(c) => c,
            Err(e) => return fail(format!("{log}rafraîchissement impossible : {e:#}")),
        };
        for w in &collected.warnings {
            log.push_str(&format!("AVERTISSEMENT : {w}\n"));
        }
        // 2. Filtrage. Les bannissements (catégories + exclusions) s'appliquent toujours,
        //    même à une sélection manuelle : une MAJ bannie n'est jamais installée.
        let (eligible, banned) = select_updates(&collected.updates, scope, exclusions, sources, only, blocked);
        let skipped = collected.updates.len() - eligible.len();
        log.push_str(&format!(
            "{} mise(s) à jour éligible(s), {} ignorée(s) dont {} bannie(s)\n",
            eligible.len(),
            skipped,
            banned.len()
        ));
        for b in &banned {
            log.push_str(&format!("  ✗ bannie : {b}\n"));
        }
        for u in &eligible {
            log.push_str(&format!(
                "  - [{}] {} {} → {}{}\n",
                u.source.as_str(),
                u.name,
                u.current_version.as_deref().unwrap_or(""),
                u.new_version.as_deref().unwrap_or(""),
                if u.security { " (sécurité)" } else { "" }
            ));
        }
        // 3. Application.
        let full = only.is_empty() && scope == UpdateScope::All && exclusions.is_empty() && skipped == 0;
        let outcome = crate::apply(&self.paths, &eligible, full, log).await;
        let (applied, failed, mut reboot_req, error) = match outcome {
            Ok((a, f, r)) => (a, f, r, None),
            Err(e) => (vec![], eligible.iter().map(|u| u.id.clone()).collect(), false, Some(format!("{e:#}"))),
        };
        reboot_req |= crate::reboot_required(&self.paths).await;
        log.push_str(&format!("\nRésultat : {} appliquée(s), {} en échec, redémarrage requis : {}\n", applied.len(), failed.len(), if reboot_req { "oui" } else { "non" }));
        let ok = error.is_none() && failed.is_empty();
        if let Some(e) = &error {
            log.push_str(&format!("ERREUR : {e}\n"));
        } else if !failed.is_empty() {
            log.push_str(&format!("ERREUR : échec pour {}\n", failed.join(", ")));
        }
        let rebooting = match reboot {
            RebootPolicy::Always => !applied.is_empty() || reboot_req,
            RebootPolicy::IfRequired => reboot_req,
            RebootPolicy::Never => false,
        };
        if rebooting {
            log.push_str("Redémarrage programmé dans 60 secondes.\n");
        }
        JobResult {
            outcome: if ok { JobOutcome::Success } else { JobOutcome::Failed },
            output: log.clone(),
            applied,
            failed,
            reboot_required: reboot_req,
            rebooting,
        }
    }
}

fn fail(msg: String) -> JobResult {
    tracing::error!("{msg}");
    JobResult { outcome: JobOutcome::Failed, output: msg, applied: vec![], failed: vec![], reboot_required: false, rebooting: false }
}

/// Tri des MAJ d'un job : (éligibles, bannies avec raison). Les bannissements
/// (catégories puis exclusions/motifs) priment toujours, même sur une sélection.
fn select_updates(
    updates: &[AvailableUpdate],
    scope: UpdateScope,
    exclusions: &[String],
    sources: &[PackageSource],
    only: &[String],
    blocked: &[BlockCategory],
) -> (Vec<AvailableUpdate>, Vec<String>) {
    let mut eligible = Vec::new();
    let mut banned = Vec::new();
    for u in updates {
        if let Some(c) = blocked_category(u, blocked) {
            banned.push(format!("{} ({})", u.name, c.label()));
            continue;
        }
        if let Some(p) = update_excluded(u, exclusions) {
            banned.push(format!("{} (exclusion « {p} »)", u.name));
            continue;
        }
        let wanted = if only.is_empty() {
            (scope == UpdateScope::All || u.security) && (sources.is_empty() || sources.contains(&u.source))
        } else {
            only.iter().any(|o| o == &u.id || Some(o) == u.kb.as_ref())
        };
        if wanted {
            eligible.push(u.clone());
        }
    }
    (eligible, banned)
}

#[cfg(test)]
mod select_tests {
    use super::*;

    fn up(id: &str, new: &str, security: bool) -> AvailableUpdate {
        AvailableUpdate {
            id: id.into(),
            name: id.into(),
            current_version: Some("1.0".into()),
            new_version: Some(new.into()),
            source: PackageSource::Apt,
            security,
            kb: None,
            severity: None,
            origin: None,
            category: None,
        }
    }

    #[test]
    fn bans_win_over_selection() {
        let ups = vec![up("curl", "1.1", false), up("openssl", "1.2", true), up("app", "2.0~rc1", false), up("pg", "2.0", false)];
        let ex = vec!["curl".to_string()];
        let blk = [BlockCategory::Prerelease, BlockCategory::Major];
        // Sélection explicite : curl (motif) et app (bêta) restent exclus.
        let only = vec!["curl".into(), "openssl".into(), "app".into()];
        let (e, b) = select_updates(&ups, UpdateScope::All, &ex, &[], &only, &blk);
        assert_eq!(e.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(), ["openssl"]);
        assert_eq!(b.len(), 3);
        assert!(b.iter().any(|x| x.starts_with("app (bêta")));
        // Portée sécurité, sans bannissement.
        let (e, b) = select_updates(&ups, UpdateScope::Security, &[], &[], &[], &[]);
        assert_eq!(e.len(), 1);
        assert!(b.is_empty());
    }
}
