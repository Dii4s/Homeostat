//! Boucles de l'agent : long-poll des jobs, scans périodiques, exécution.

use crate::client::{Api, AGENT_VERSION};
use crate::config::{AgentConfig, Paths};
use crate::live::{self, Sent};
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
            if last
                .map(|t| t.elapsed() < Duration::from_secs(3600))
                .unwrap_or(false)
            {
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
            Err(e) => {
                tracing::warn!("renouvellement du certificat : {e:#} (nouvel essai dans 1 h)")
            }
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        tracing::info!(version = AGENT_VERSION, server = %self.cfg.server_url, "agent démarré");
        let (tx, mut rx) = mpsc::channel::<Job>(64);

        // Exécuteur de jobs (séquentiel). Un job interrompu par l'arrêt précédent est
        // repris d'abord ; son marqueur n'est retiré qu'une fois le résultat envoyé,
        // pour qu'un nouvel arrêt pendant la reprise la relance au démarrage suivant.
        let me = self.clone();
        let interrupted = JobMarker::load(&self.paths);
        tokio::spawn(async move {
            if let Some(m) = interrupted {
                me.recover_interrupted_job(m).await;
            }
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
                        self.scan_interval
                            .store(resp.settings.scan_interval_minutes, Ordering::Relaxed);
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
        tracing::info!(
            packages = inv.packages.len(),
            updates = inv.updates.len(),
            reboot = inv.reboot_required,
            "inventaire envoyé"
        );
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
            update_error: c.update_error,
            // Windows interroge toujours Windows Update : liste fraîche.
            refreshed: refresh || cfg!(windows),
            disks: c.disks,
            boot_time: c.boot_time,
            failed_units: c.failed_units,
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
                    tracing::warn!(
                        job = id,
                        "envoi du résultat: {e:#} (nouvel essai dans {delay}s)"
                    );
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(300);
                }
            }
        }
        tracing::error!(job = id, "résultat abandonné après 30 tentatives");
    }

    /// Exécute une étape d'un job en envoyant son journal au serveur au fil de l'eau.
    async fn followed<T>(&self, job: i64, f: impl std::future::Future<Output = T>) -> T {
        live::follow(f, |p| async move {
            match self.api().job_progress(job, &p).await {
                Ok(a) if a.resync => Sent::Resync,
                Ok(_) => Sent::Ok,
                // 404 / 405 : serveur antérieur à 0.2.0 ; 409 : job clôturé (abandonné).
                Err(e)
                    if matches!(
                        crate::client::http_status(&e),
                        Some(404) | Some(405) | Some(409)
                    ) =>
                {
                    tracing::debug!(job, "journal en direct arrêté : {e:#}");
                    Sent::Stop
                }
                Err(e) => {
                    tracing::debug!(job, "journal en direct : {e:#}");
                    Sent::Retry
                }
            }
        })
        .await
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
        if matches!(job.kind, JobKind::Reboot) {
            log.push_str("Redémarrage demandé depuis la console.\n");
            let r = JobResult {
                outcome: JobOutcome::Success,
                output: log.clone(),
                rebooting: true,
                ..empty_result()
            };
            self.send_result(job.id, &r).await;
            let mut l = String::new();
            if let Err(e) = crate::schedule_reboot(&mut l).await {
                tracing::error!("redémarrage: {e:#}");
            }
            return;
        }
        // Si l'agent est arrêté pendant ce job, il le déclarera interrompu au démarrage.
        let marker = JobMarker {
            id: job.id,
            kind: job.kind.as_str().into(),
            started_at: Utc::now().to_rfc3339(),
            reboot: match &job.kind {
                JobKind::Upgrade { reboot, .. } => Some(*reboot),
                _ => None,
            },
            not_after: job.not_after.map(|t| t.to_rfc3339()),
        };
        if let Err(e) = marker.save(&self.paths) {
            tracing::warn!("marqueur de job: {e:#}");
        }
        let mut res = match &job.kind {
            JobKind::Scan => match self.scan_and_report(true).await {
                Ok(inv) => JobResult {
                    outcome: if inv.update_error.is_some() { JobOutcome::Failed } else { JobOutcome::Success },
                    output: format!(
                        "Inventaire : {} logiciel(s)/paquet(s), {} mise(s) à jour disponible(s), redémarrage requis : {}\n{}{}",
                        inv.packages.len(),
                        inv.updates.len(),
                        if inv.reboot_required { "oui" } else { "non" },
                        inv.update_error.as_ref().map(|e| format!("ERREUR : liste des MAJ non rafraîchie : {e}\n")).unwrap_or_default(),
                        inv.warnings.iter().map(|w| format!("AVERTISSEMENT : {w}\n")).collect::<String>()
                    ),
                    reboot_required: inv.reboot_required,
                    error: inv.update_error.clone(),
                    ..empty_result()
                },
                Err(e) => fail(format!("scan en échec : {e:#}")),
            },
            JobKind::Repair { apply, allow_remove } => {
                let _g = self.work.lock().await;
                let (removed, error) = self
                    .followed(job.id, crate::repair(&self.paths, *apply, allow_remove, job.id, &mut log))
                    .await;
                if let Some(e) = &error {
                    log.push_str(&format!("ERREUR : {e}\n"));
                }
                JobResult {
                    outcome: if error.is_none() { JobOutcome::Success } else { JobOutcome::Failed },
                    output: log.clone(),
                    error,
                    removed,
                    ..empty_result()
                }
            }
            JobKind::Upgrade { scope, reboot, exclusions, sources, only, blocked, autoremove } => {
                let _g = self.work.lock().await;
                self.followed(
                    job.id,
                    self.upgrade(job.id, *scope, *reboot, exclusions, sources, only, blocked, *autoremove, &mut log),
                )
                .await
            }
            JobKind::Reboot => unreachable!(),
        };
        res.output = truncate_log(&res.output, 1_500_000);
        let reboot_after = res.rebooting;
        self.send_result(job.id, &res).await;
        JobMarker::clear_if(&self.paths, job.id);
        crate::clear_job_files(&self.paths, job.id);

        // Inventaire à jour après un patch ou une réparation.
        if matches!(
            job.kind,
            JobKind::Upgrade { .. } | JobKind::Repair { apply: true, .. }
        ) {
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

    /// Au démarrage : un job resté marqué « en cours » a été interrompu (service
    /// redémarré, machine coupée). Si apt/dpkg tournaient dans une unité systemd,
    /// ils ont continué : on attend leur fin et on rapporte le bilan réel. Sinon le
    /// job est déclaré en échec (le serveur attendrait `job_timeout_minutes`).
    async fn recover_interrupted_job(&self, m: JobMarker) {
        // Bloque les autres patchs et les scans tant que l'ancien n'est pas terminé.
        let guard = self.work.lock().await;
        tracing::warn!(job = m.id, kind = %m.kind, "job interrompu par un arrêt de l'agent");
        let mut log = format!(
            "L'agent s'est arrêté pendant ce job (démarré le {}).\n",
            m.started_at
        );
        let resumed = self
            .followed(m.id, crate::resume_interrupted(&self.paths, m.id, &mut log))
            .await;
        let broken = crate::packages_broken().await;
        let reboot_required = crate::reboot_required(&self.paths).await;
        let res = match resumed {
            Some(o) => {
                let error = o
                    .error
                    .clone()
                    .or_else(|| (!o.failed.is_empty()).then(|| format!("non appliquée(s) : {}", o.failed.join(", "))))
                    .or_else(|| (!broken.is_empty()).then(|| "paquets dans un état incohérent (dpkg --audit) : utilisez « Réparer »".to_string()));
                log.push_str(&format!(
                    "\nRésultat (repris après le redémarrage de l'agent) : {} appliquée(s), {} en échec, redémarrage requis : {}\n",
                    o.applied.len(),
                    o.failed.len(),
                    if reboot_required { "oui" } else { "non" }
                ));
                if let Some(e) = &error {
                    log.push_str(&format!("ERREUR : {e}\n"));
                }
                if !broken.is_empty() {
                    log.push_str(&format!("Paquets incohérents (dpkg --audit) :\n{broken}\n"));
                }
                // Même règle de redémarrage qu'un patch normal, tant qu'on est dans la
                // fenêtre de maintenance (sinon la machine redémarrerait en pleine journée).
                let mut rebooting = false;
                if let Some(policy) = m.reboot {
                    let (r, note) = reboot_decision(
                        policy,
                        error.is_none(),
                        !broken.is_empty(),
                        o.applied.len(),
                        reboot_required,
                        crate::reboot_confirmed(),
                    );
                    if let Some(n) = note {
                        log.push_str(&format!("{n}\n"));
                    }
                    if r && !m.reboot_allowed_at(Utc::now()) {
                        log.push_str("Redémarrage non lancé : fenêtre de maintenance dépassée — à lancer depuis la console.\n");
                    } else if r {
                        log.push_str("Redémarrage programmé dans 60 secondes.\n");
                        rebooting = true;
                    }
                } else if reboot_required {
                    log.push_str("Redémarrage requis : à lancer depuis la console.\n");
                }
                JobResult {
                    outcome: if error.is_none() {
                        JobOutcome::Success
                    } else {
                        JobOutcome::Failed
                    },
                    output: log,
                    applied: o.applied,
                    failed: o.failed,
                    reboot_required,
                    rebooting,
                    error,
                    removed: o.removed,
                }
            }
            None => {
                if broken.is_empty() {
                    log.push_str("État des paquets : cohérent (dpkg --audit).\n");
                } else {
                    log.push_str(&format!(
                        "État des paquets : INCOHÉRENT — lancez « Réparer » :\n{broken}\n"
                    ));
                }
                JobResult {
                    outcome: JobOutcome::Failed,
                    output: log,
                    error: Some(format!(
                        "interrompu : l'agent a redémarré pendant le job{}",
                        if broken.is_empty() {
                            ""
                        } else {
                            " ; paquets incohérents, réparation nécessaire"
                        }
                    )),
                    reboot_required,
                    ..empty_result()
                }
            }
        };
        drop(guard);
        let rebooting = res.rebooting;
        self.send_result(m.id, &res).await;
        JobMarker::clear_if(&self.paths, m.id);
        crate::clear_job_files(&self.paths, m.id);
        if let Err(e) = self.scan_and_report(false).await {
            tracing::warn!("inventaire après interruption: {e:#}");
        }
        if rebooting {
            let mut l = String::new();
            if let Err(e) = crate::schedule_reboot(&mut l).await {
                tracing::error!("redémarrage: {e:#}");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn upgrade(
        &self,
        job: i64,
        scope: UpdateScope,
        reboot: RebootPolicy,
        exclusions: &[String],
        sources: &[PackageSource],
        only: &[String],
        blocked: &[BlockCategory],
        autoremove: bool,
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
        live::sync(log);
        live::step(JobStep::Refresh);
        // 1. Liste fraîche des MAJ. Sans elle (dépôts injoignables, apt cassé), on ne patche pas.
        let collected = match collect(&self.paths, true).await {
            Ok(c) => c,
            Err(e) => return fail(format!("{log}rafraîchissement impossible : {e:#}")),
        };
        for w in &collected.warnings {
            log.push_str(&format!("AVERTISSEMENT : {w}\n"));
        }
        if let Some(e) = &collected.update_error {
            log.push_str(&format!("ERREUR : {e}\nPatch annulé : la liste des mises à jour n'a pas pu être rafraîchie.\n"));
            return JobResult {
                outcome: JobOutcome::Failed,
                output: log.clone(),
                error: Some(e.clone()),
                ..empty_result()
            };
        }
        // 2. Filtrage. Les bannissements (catégories + exclusions) s'appliquent toujours,
        //    même à une sélection manuelle : une MAJ bannie n'est jamais installée.
        let (eligible, banned) = select_updates(
            &collected.updates,
            scope,
            exclusions,
            sources,
            only,
            blocked,
        );
        let held: Vec<&AvailableUpdate> = collected.updates.iter().filter(|u| u.held).collect();
        let skipped = collected.updates.len() - eligible.len();
        log.push_str(&format!(
            "{} mise(s) à jour éligible(s), {} ignorée(s) dont {} bannie(s) et {} retenue(s) sur la machine\n",
            eligible.len(),
            skipped,
            banned.len(),
            held.len()
        ));
        for b in &banned {
            log.push_str(&format!("  ✗ bannie : {b}\n"));
        }
        for h in &held {
            log.push_str(&format!(
                "  ✗ retenue sur la machine (apt-mark hold) : {}\n",
                h.name
            ));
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
        live::sync(log);
        let full =
            only.is_empty() && scope == UpdateScope::All && exclusions.is_empty() && skipped == 0;
        let o = crate::apply(&self.paths, &eligible, full, job, log).await;
        let reboot_req = o.reboot_required || crate::reboot_required(&self.paths).await;
        log.push_str(&format!(
            "\nRésultat : {} appliquée(s), {} en échec, redémarrage requis : {}\n",
            o.applied.len(),
            o.failed.len(),
            if reboot_req { "oui" } else { "non" }
        ));
        let mut broken = crate::packages_broken().await;
        let mut removed = o.removed.clone();
        let mut error = o
            .error
            .clone()
            .or_else(|| (!o.failed.is_empty()).then(|| format!("non appliquée(s) : {}", o.failed.join(", "))))
            .or_else(|| (!broken.is_empty()).then(|| "paquets dans un état incohérent après le patch (dpkg --audit) : utilisez « Réparer »".to_string()));
        // Nettoyage (option de la politique) : seulement après un patch réussi.
        if autoremove && error.is_none() {
            match crate::autoremove(&self.paths, job, log).await {
                Ok(r) if r.is_empty() => log.push_str("Nettoyage : aucun paquet inutile.\n"),
                Ok(r) => {
                    log.push_str(&format!(
                        "Nettoyage : {} paquet(s) supprimé(s) : {}\n",
                        r.len(),
                        r.join(", ")
                    ));
                    removed.extend(r);
                }
                Err(e) => log.push_str(&format!("AVERTISSEMENT : nettoyage en échec : {e:#}\n")),
            }
            broken = crate::packages_broken().await;
            if !broken.is_empty() {
                error = Some("paquets dans un état incohérent après le nettoyage (dpkg --audit) : utilisez « Réparer »".into());
            }
        }
        removed.sort();
        removed.dedup();
        let ok = error.is_none();
        if let Some(e) = &error {
            log.push_str(&format!("ERREUR : {e}\n"));
        }
        // 4. Redémarrage : jamais après un échec ni sur des paquets incohérents.
        let (rebooting, note) = reboot_decision(
            reboot,
            ok,
            !broken.is_empty(),
            o.applied.len(),
            reboot_req,
            crate::reboot_confirmed(),
        );
        if let Some(n) = note {
            log.push_str(&format!("{n}\n"));
        }
        if !broken.is_empty() {
            log.push_str(&format!("Paquets incohérents (dpkg --audit) :\n{broken}\n"));
        }
        if rebooting {
            log.push_str("Redémarrage programmé dans 60 secondes.\n");
        }
        JobResult {
            outcome: if ok {
                JobOutcome::Success
            } else {
                JobOutcome::Failed
            },
            output: log.clone(),
            applied: o.applied,
            failed: o.failed,
            reboot_required: reboot_req,
            rebooting,
            error,
            removed,
        }
    }
}

fn empty_result() -> JobResult {
    JobResult {
        outcome: JobOutcome::Success,
        output: String::new(),
        applied: vec![],
        failed: vec![],
        reboot_required: false,
        rebooting: false,
        error: None,
        removed: vec![],
    }
}

fn fail(msg: String) -> JobResult {
    tracing::error!("{msg}");
    let error = msg
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(String::from);
    JobResult {
        outcome: JobOutcome::Failed,
        output: msg,
        error,
        ..empty_result()
    }
}

/// Décide du redémarrage après un patch : (redémarrer, explication à journaliser).
/// - jamais après un échec, ni si des paquets sont dans un état incohérent ;
/// - `if_required` sans aucune MAJ appliquée : seulement si le système le demande
///   explicitement (`/run/reboot-required`, registre Windows), pas sur une déduction.
pub fn reboot_decision(
    policy: RebootPolicy,
    ok: bool,
    broken: bool,
    applied: usize,
    required: bool,
    confirmed: bool,
) -> (bool, Option<&'static str>) {
    if policy == RebootPolicy::Never {
        return (false, None);
    }
    if !ok {
        return (false, Some("Redémarrage annulé : le patch a échoué."));
    }
    if broken {
        return (
            false,
            Some("Redémarrage annulé : paquets dans un état incohérent."),
        );
    }
    match policy {
        RebootPolicy::Always => (applied > 0 || required, None),
        RebootPolicy::IfRequired if required && applied == 0 && !confirmed => {
            (false, Some("Aucune mise à jour appliquée : pas de redémarrage (à lancer depuis la console si nécessaire)."))
        }
        RebootPolicy::IfRequired => (required, None),
        RebootPolicy::Never => (false, None),
    }
}

/// Job en cours d'exécution, écrit sur disque pour survivre à un arrêt de l'agent.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct JobMarker {
    pub id: i64,
    pub kind: String,
    pub started_at: String,
    /// Règle de redémarrage du patch, appliquée aussi après une reprise.
    #[serde(default)]
    pub reboot: Option<RebootPolicy>,
    /// Fin de la fenêtre de maintenance (patch planifié).
    #[serde(default)]
    pub not_after: Option<String>,
}

impl JobMarker {
    /// Redémarrer après la reprise est encore permis : dans la fenêtre de maintenance
    /// d'un patch planifié, sinon dans les 4 h qui suivent le début du job.
    pub fn reboot_allowed_at(&self, now: chrono::DateTime<Utc>) -> bool {
        let parse = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|t| t.with_timezone(&Utc))
        };
        let limit = match self.not_after.as_deref().and_then(parse) {
            Some(t) => t,
            None => match parse(&self.started_at) {
                Some(t) => t + chrono::Duration::hours(4),
                None => return false,
            },
        };
        now <= limit
    }
}

impl JobMarker {
    fn path(paths: &Paths) -> std::path::PathBuf {
        paths.data.join("current-job.json")
    }
    pub fn save(&self, paths: &Paths) -> Result<()> {
        std::fs::write(Self::path(paths), serde_json::to_vec(self)?)?;
        Ok(())
    }
    pub fn load(paths: &Paths) -> Option<JobMarker> {
        serde_json::from_slice(&std::fs::read(Self::path(paths)).ok()?).ok()
    }
    pub fn clear(paths: &Paths) {
        let _ = std::fs::remove_file(Self::path(paths));
    }
    /// Retire le marqueur s'il désigne encore ce job (un autre a pu démarrer depuis).
    pub fn clear_if(paths: &Paths, id: i64) {
        if Self::load(paths).is_some_and(|m| m.id == id) {
            Self::clear(paths);
        }
    }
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
        // Retenue sur la machine (apt-mark hold) : apt refuserait de l'installer.
        if u.held {
            continue;
        }
        if let Some(c) = blocked_category(u, blocked) {
            banned.push(format!("{} ({})", u.name, c.label()));
            continue;
        }
        if let Some(p) = update_excluded(u, exclusions) {
            banned.push(format!("{} (exclusion « {p} »)", u.name));
            continue;
        }
        let wanted = if only.is_empty() {
            (scope == UpdateScope::All || u.security)
                && (sources.is_empty() || sources.contains(&u.source))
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
            held: false,
        }
    }

    #[test]
    fn bans_win_over_selection() {
        let ups = vec![
            up("curl", "1.1", false),
            up("openssl", "1.2", true),
            up("app", "2.0~rc1", false),
            up("pg", "2.0", false),
        ];
        let ex = vec!["curl".to_string()];
        let blk = [BlockCategory::Prerelease, BlockCategory::Major];
        // Sélection explicite : curl (motif) et app (bêta) restent exclus.
        let only = vec!["curl".into(), "openssl".into(), "app".into()];
        let (e, b) = select_updates(&ups, UpdateScope::All, &ex, &[], &only, &blk);
        assert_eq!(
            e.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["openssl"]
        );
        assert_eq!(b.len(), 3);
        assert!(b.iter().any(|x| x.starts_with("app (bêta")));
        // Paquet retenu sur la machine (apt-mark hold) : jamais éligible, même sélectionné.
        let held = vec![AvailableUpdate {
            held: true,
            ..up("libc6", "2.41-13", true)
        }];
        let (e, b) = select_updates(
            &held,
            UpdateScope::All,
            &[],
            &[],
            &["libc6".to_string()],
            &[],
        );
        assert!(e.is_empty() && b.is_empty());
        // Portée sécurité, sans bannissement.
        let (e, b) = select_updates(&ups, UpdateScope::Security, &[], &[], &[], &[]);
        assert_eq!(e.len(), 1);
        assert!(b.is_empty());
    }
}

#[cfg(test)]
mod reboot_tests {
    use super::*;

    /// Bugs 1 et 3 : décision de redémarrage.
    #[test]
    fn reboot_rules() {
        use RebootPolicy::*;
        // Patch en échec : jamais de redémarrage (bug 3), même si requis.
        assert!(!reboot_decision(IfRequired, false, false, 13, true, true).0);
        assert!(!reboot_decision(Always, false, false, 13, true, true).0);
        // Paquets incohérents (dpkg --audit) : non plus.
        assert!(!reboot_decision(Always, true, true, 5, true, true).0);
        // 0 MAJ appliquée en if_required : seulement sur besoin confirmé (bug 1).
        assert!(!reboot_decision(IfRequired, true, false, 0, true, false).0);
        assert!(reboot_decision(IfRequired, true, false, 0, true, true).0);
        // Cas nominaux.
        assert_eq!(
            reboot_decision(IfRequired, true, false, 3, true, false),
            (true, None)
        );
        assert_eq!(
            reboot_decision(IfRequired, true, false, 3, false, false),
            (false, None)
        );
        assert_eq!(
            reboot_decision(Always, true, false, 1, false, false),
            (true, None)
        );
        assert_eq!(
            reboot_decision(Never, true, false, 9, true, true),
            (false, None)
        );
    }

    /// Bug 4 : le job en cours survit sur disque à un arrêt de l'agent.
    #[test]
    fn job_marker_roundtrip() {
        let dir = std::env::temp_dir().join(format!("homeostat-marker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths {
            config: dir.join("agent.toml"),
            data: dir.clone(),
            logs: dir.join("logs"),
        };
        assert!(JobMarker::load(&paths).is_none());
        let m = JobMarker {
            id: 7,
            kind: "upgrade".into(),
            started_at: "2026-12-16T10:00:00Z".into(),
            reboot: Some(RebootPolicy::IfRequired),
            not_after: Some("2026-12-16T12:00:00Z".into()),
        };
        m.save(&paths).unwrap();
        assert_eq!(JobMarker::load(&paths), Some(m));
        JobMarker::clear(&paths);
        assert!(JobMarker::load(&paths).is_none());
        // Marqueur d'un agent 0.1.1 : sans règle de redémarrage.
        std::fs::write(
            paths.data.join("current-job.json"),
            r#"{"id":3,"kind":"upgrade","started_at":"2026-12-16T10:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(JobMarker::load(&paths).unwrap().reboot, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Retour 3, point J : redémarrage après reprise seulement dans la fenêtre.
    #[test]
    fn reboot_window_after_resume() {
        let t = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .unwrap()
                .with_timezone(&Utc)
        };
        let mut m = JobMarker {
            id: 1,
            kind: "upgrade".into(),
            started_at: "2026-12-20T03:00:00Z".into(),
            reboot: Some(RebootPolicy::IfRequired),
            not_after: Some("2026-12-20T05:00:00Z".into()),
        };
        assert!(m.reboot_allowed_at(t("2026-12-20T04:59:00Z")));
        assert!(!m.reboot_allowed_at(t("2026-12-20T05:01:00Z")));
        m.not_after = None; // patch manuel : 4 h après le début
        assert!(m.reboot_allowed_at(t("2026-12-20T06:59:00Z")));
        assert!(!m.reboot_allowed_at(t("2026-12-20T07:01:00Z")));
    }
}
