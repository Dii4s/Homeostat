//! Boucles de l'agent : long-poll des jobs, scans périodiques, exécution.

use crate::client::{http_status, Api, AGENT_VERSION};
use crate::config::{write_private, AgentConfig, Paths};
use crate::live::{self, Sent};
use crate::servers::Servers;
use crate::{collect, hooks, update, DockerCache};
use anyhow::Result;
use chrono::Utc;
use homeostat_common::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

pub struct Agent {
    pub cfg: AgentConfig,
    pub paths: Paths,
    /// Client mTLS ; remplacé à chaud après un renouvellement de certificat.
    api: std::sync::RwLock<Arc<Api>>,
    servers: Arc<Servers>,
    /// Sérialise scans et jobs (verrou apt / WUA).
    work: Mutex<()>,
    scan_interval: AtomicU32,
    /// Signale un nouvel intervalle à la boucle des scans.
    interval_changed: tokio::sync::Notify,
    /// Le serveur répond de nouveau après une coupure : un scan non remis peut repartir.
    contact_back: tokio::sync::Notify,
    /// Un inventaire n'a pas pu être remis hors de la boucle des scans (après un patch).
    scan_due: tokio::sync::Notify,
    /// Le serveur demande de suivre les conteneurs de cette machine.
    docker: AtomicBool,
    docker_cache: DockerCache,
    smart: crate::smart::Cache,
    /// Dernière tentative de renouvellement (au plus une par heure).
    last_renewal: std::sync::Mutex<Option<std::time::Instant>>,
    /// Jobs reçus dont le résultat n'est pas encore envoyé.
    jobs: std::sync::Mutex<BTreeSet<i64>>,
}

/// Ce qui a manqué à un scan périodique.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Missed {
    /// Inventaire non remis au serveur.
    Report,
    /// Inventaire remis, mais dépôts ou Windows Update injoignables (réseau pas encore prêt).
    Updates,
}

/// Délai avant de refaire un scan raté, sans attendre l'intervalle (jusqu'à 7 jours). `failures` :
/// échecs de suite. Un dépôt en panne n'est redemandé que quelques fois.
fn retry_in(missed: Missed, failures: u32) -> Option<Duration> {
    let mins = 1u64 << failures.saturating_sub(1).min(5);
    match missed {
        Missed::Report => Some(Duration::from_secs(60 * mins.min(30))),
        Missed::Updates => (failures <= 4).then(|| Duration::from_secs(60 * mins)),
    }
}

/// Attente avant chaque nouvel envoi d'un inventaire non pris par le serveur.
const RESEND_AFTER: [u64; 3] = [3, 10, 30];

/// Serveur occupé, en cours de redémarrage ou injoignable un instant : l'inventaire déjà relevé
/// est renvoyé, sans refaire le scan. Un refus du serveur (4xx) est définitif.
async fn resend<F: std::future::Future<Output = Result<()>>>(send: impl Fn() -> F) -> Result<()> {
    for secs in RESEND_AFTER {
        match send().await {
            Err(e) if crate::client::http_status(&e).is_none_or(|s| s >= 500) => {
                // Les agents d'un parc scanné d'un coup ne reviennent pas tous ensemble.
                let spread = std::time::SystemTime::UNIX_EPOCH
                    .elapsed()
                    .map_or(0, |t| t.subsec_micros() as u64);
                let wait = Duration::from_millis(secs * 1000 + spread % (secs * 500));
                tracing::warn!(
                    "inventaire non remis : {e:#} (nouvel essai dans {} s)",
                    wait.as_secs()
                );
                tokio::time::sleep(wait).await;
            }
            r => return r,
        }
    }
    send().await
}

impl Agent {
    pub fn new(cfg: AgentConfig, paths: Paths) -> Result<Arc<Self>> {
        let known = load_settings(&paths);
        let servers = Arc::new(Servers::new(
            &cfg.server_url,
            known.as_ref().map_or(&[], |s| &s.servers),
        ));
        let api = Arc::new(Api::new(&cfg, &paths, servers.clone())?);
        let interval = known
            .as_ref()
            .map_or(cfg.scan_interval_minutes, |s| s.scan_interval_minutes)
            .max(5);
        Ok(Arc::new(Agent {
            cfg,
            paths,
            api: std::sync::RwLock::new(api),
            servers,
            work: Mutex::new(()),
            scan_interval: AtomicU32::new(interval),
            interval_changed: Default::default(),
            contact_back: Default::default(),
            scan_due: Default::default(),
            docker: AtomicBool::new(known.is_some_and(|s| s.docker)),
            docker_cache: Default::default(),
            smart: Default::default(),
            last_renewal: std::sync::Mutex::new(None),
            jobs: Default::default(),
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
            Ok(()) => match Api::new(&self.cfg, &self.paths, self.servers.clone()) {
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
        tracing::info!(version = AGENT_VERSION, server = %self.servers.current(), "agent démarré");
        let (tx, mut rx) = mpsc::channel::<Job>(64);

        // Exécuteur de jobs (séquentiel). Un job interrompu par l'arrêt précédent est
        // repris d'abord ; son marqueur n'est retiré qu'une fois le résultat envoyé,
        // pour qu'un nouvel arrêt pendant la reprise la relance au démarrage suivant.
        let me = self.clone();
        let interrupted = JobMarker::left_over(&self.paths);
        self.jobs
            .lock()
            .unwrap()
            .extend(interrupted.iter().map(|m| m.id));
        tokio::spawn(async move {
            if let Some(m) = interrupted {
                let id = m.id;
                me.recover_interrupted_job(m).await;
                me.jobs.lock().unwrap().remove(&id);
            }
            while let Some(job) = rx.recv().await {
                let id = job.id;
                me.execute(job).await;
                me.jobs.lock().unwrap().remove(&id);
            }
        });

        // Scans périodiques (le premier est déclenché par le serveur après l'enrôlement
        // ou ci-dessous au démarrage).
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let mut failures = 0;
            loop {
                let start = tokio::time::Instant::now();
                let missed = match me.scan_and_report(true, false).await {
                    Ok(inv) => inv.update_error.map(|_| Missed::Updates),
                    Err(e) => {
                        tracing::warn!("scan périodique: {e:#}");
                        Some(Missed::Report)
                    }
                };
                failures = if missed.is_some() { failures + 1 } else { 0 };
                let retry = missed.and_then(|m| retry_in(m, failures));
                if let Some(d) = retry {
                    tracing::info!("nouveau scan dans {} min au plus", d.as_secs() / 60);
                }
                // Un intervalle raccourci compte depuis le dernier scan.
                loop {
                    let mins = me.scan_interval.load(Ordering::Relaxed).max(5);
                    let wait = Duration::from_secs(mins as u64 * 60);
                    let next = start + retry.map_or(wait, |r| r.min(wait));
                    tokio::select! {
                        _ = tokio::time::sleep_until(next) => break,
                        _ = me.interval_changed.notified() => {}
                        _ = me.scan_due.notified() => break,
                        _ = me.contact_back.notified(), if missed == Some(Missed::Report) => break,
                    }
                }
            }
        });

        // Long-poll.
        let mut backoff = 5u64;
        // Premier contact, ou retour après une coupure : réponse immédiate, pour avoir
        // tout de suite les réglages (adresses de secours comprises).
        let mut wait = 0;
        let mut lost = false;
        loop {
            let known: Vec<i64> = self.jobs.lock().unwrap().iter().copied().collect();
            if let Some(first) = self.servers.first_to_check() {
                let me = self.clone();
                tokio::spawn(async move {
                    if me.api().reachable(&first).await {
                        tracing::info!("serveur de nouveau joint par {first}");
                        me.servers.back_to(&first);
                    }
                });
            }
            let base = self.servers.current();
            let polled = self.api().poll(&base, wait, &known).await;
            match &polled {
                Err(_) => {
                    wait = 0;
                    lost = true;
                }
                Ok(_) if std::mem::take(&mut lost) => self.contact_back.notify_one(),
                Ok(_) => {}
            }
            match polled {
                Ok(resp) => {
                    backoff = 5;
                    wait = 50;
                    self.servers.ok();
                    update::contacted(&self.paths);
                    if resp.settings.renew_cert {
                        self.renew_certificate().await;
                    }
                    self.apply_settings(&resp.settings);
                    for job in resp.jobs {
                        tracing::info!(job = job.id, kind = ?job.kind, "job reçu");
                        self.jobs.lock().unwrap().insert(job.id);
                        let _ = tx.send(job).await;
                    }
                }
                // Pas de réponse à cette adresse : la suivante tout de suite.
                Err(e) if http_status(&e).is_none() && !self.servers.failed(&base) => {
                    tracing::warn!(
                        "{base} injoignable ({e:#}), essai par {}",
                        self.servers.current()
                    );
                }
                Err(e) => {
                    tracing::warn!("serveur injoignable ({e:#}), nouvel essai dans {backoff}s");
                    tokio::time::sleep(Duration::from_secs(backoff)).await;
                    backoff = (backoff * 2).min(120);
                }
            }
        }
    }

    fn apply_settings(&self, s: &AgentSettings) {
        let mins = match s.scan_interval_minutes {
            0 => self.scan_interval.load(Ordering::Relaxed),
            m => m,
        };
        let interval_changed = self.scan_interval.swap(mins, Ordering::Relaxed) != mins;
        let docker_changed = self.docker.swap(s.docker, Ordering::Relaxed) != s.docker;
        if interval_changed {
            tracing::info!("scan toutes les {mins} min");
            self.interval_changed.notify_one();
        }
        let servers_changed = self.servers.update(&s.servers);
        if servers_changed {
            tracing::info!("adresses du serveur : {}", s.servers.join(", "));
        }
        if interval_changed || docker_changed || servers_changed {
            // Retenus pour le premier scan après un redémarrage de l'agent.
            let known = AgentSettings {
                scan_interval_minutes: mins,
                renew_cert: false,
                docker: s.docker,
                servers: s.servers.clone(),
            };
            let r = serde_json::to_vec(&known)
                .map_err(anyhow::Error::from)
                .and_then(|b| write_private(&self.paths.settings(), &b));
            if let Err(e) = r {
                tracing::warn!("réglages non enregistrés : {e:#}");
            }
        }
    }

    /// `force` : interroger les registres de conteneurs même si c'est récent.
    async fn scan_and_report(&self, refresh: bool, force: bool) -> Result<Inventory> {
        let _g = self.work.lock().await;
        let mut inv = collect(&self.paths, refresh)
            .await?
            .into_inventory(refresh, self.cfg.scripts);
        inv.smart = crate::smart::report(&self.paths, &self.smart, force).await;
        if self.docker.load(Ordering::Relaxed) {
            inv.docker = crate::docker_report(&self.docker_cache, force).await;
        }
        resend(|| async { self.api().inventory(&inv).await }).await?;
        tracing::info!(
            packages = inv.packages.len(),
            updates = inv.updates.len(),
            reboot = inv.reboot_required,
            "inventaire envoyé"
        );
        Ok(inv)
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
            after: None,
        };
        if let Err(e) = marker.save(&self.paths) {
            tracing::warn!("marqueur de job: {e:#}");
        }
        let mut res = match &job.kind {
            JobKind::Scan => match self.scan_and_report(true, true).await {
                Ok(inv) => JobResult {
                    outcome: if inv.update_error.is_some() { JobOutcome::Failed } else { JobOutcome::Success },
                    output: format!(
                        "Inventaire : {} logiciel(s)/paquet(s), {} mise(s) à jour disponible(s), redémarrage requis : {}\n{}{}{}",
                        inv.packages.len(),
                        inv.updates.len(),
                        if inv.reboot_required { "oui" } else { "non" },
                        inv.update_error.as_ref().map(|e| format!("ERREUR : liste des MAJ non rafraîchie : {e}\n")).unwrap_or_default(),
                        inv.warnings.iter().map(|w| format!("AVERTISSEMENT : {w}\n")).collect::<String>(),
                        inv.docker.as_ref().map(docker_summary).unwrap_or_default(),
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
            JobKind::Upgrade { scope, reboot, exclusions, sources, only, blocked, autoremove, before, after } => {
                let _g = self.work.lock().await;
                self.followed(
                    job.id,
                    self.upgrade(job.id, *scope, *reboot, exclusions, sources, only, blocked, *autoremove, (before, after), &mut log),
                )
                .await
            }
            JobKind::Containers { only, exclusions, cleanup } => {
                let _g = self.work.lock().await;
                let (o, rejected) = self
                    .followed(
                        job.id,
                        crate::update_containers(&self.paths, &self.docker_cache, job.id, only, exclusions, *cleanup, &mut log),
                    )
                    .await;
                self.containers_result(o, rejected, log).await
            }
            JobKind::Agent { version, file, sha256 } => {
                let _g = self.work.lock().await;
                self.followed(job.id, async {
                    let api = self.api();
                    match update::start(&api, &self.paths, job.id, version, file, sha256, &mut log).await {
                        // En général, cet agent est arrêté pendant l'attente : le suivant la reprend.
                        Ok(()) => self.agent_result(job.id).await,
                        Err(e) => fail(format!("{log}{e:#}")),
                    }
                })
                .await
            }
            JobKind::Check { checks } => {
                let _g = self.work.lock().await;
                log.push_str("Vérification des services :\n");
                let (good, bad) = self.followed(job.id, hooks::check_all(checks, &mut log)).await;
                let error = (!bad.is_empty()).then(|| format!("ne répond pas : {}", bad.join(" ; ")));
                JobResult {
                    outcome: if error.is_none() { JobOutcome::Success } else { JobOutcome::Failed },
                    output: log.clone(),
                    applied: good,
                    failed: bad,
                    error,
                    ..empty_result()
                }
            }
            JobKind::DiskTools => {
                let _g = self.work.lock().await;
                let error = self.followed(job.id, crate::disk_tools(&self.paths, job.id, &mut log)).await;
                JobResult {
                    outcome: if error.is_none() { JobOutcome::Success } else { JobOutcome::Failed },
                    output: log.clone(),
                    applied: error.is_none().then(|| "smartmontools".to_string()).into_iter().collect(),
                    error,
                    ..empty_result()
                }
            }
            JobKind::Reboot => unreachable!(),
        };
        res.output = truncate_log(&res.output, 1_500_000);
        let reboot_after = res.rebooting;
        self.send_result(job.id, &res).await;
        JobMarker::clear_if(&self.paths, job.id);
        crate::clear_job_files(&self.paths, job.id);
        if matches!(job.kind, JobKind::Agent { .. }) {
            update::clear(&self.paths).await;
        }

        // Inventaire à jour après un patch ou une réparation.
        if matches!(
            job.kind,
            JobKind::Upgrade { .. }
                | JobKind::Repair { apply: true, .. }
                | JobKind::Containers { .. }
                | JobKind::DiskTools
        ) {
            // L'outil des disques vient d'arriver : les lire sans attendre le prochain relevé.
            let disks = matches!(job.kind, JobKind::DiskTools);
            if let Err(e) = self.scan_and_report(false, disks).await {
                tracing::warn!("inventaire post-patch: {e:#}");
                self.scan_due.notify_one();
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
        if m.kind == "agent" {
            let res = self.followed(m.id, self.agent_result(m.id)).await;
            drop(guard);
            self.close_recovered(&m, &res).await;
            update::clear(&self.paths).await;
            return;
        }
        tracing::warn!(job = m.id, kind = %m.kind, "job interrompu par un arrêt de l'agent");
        let mut log = format!(
            "L'agent s'est arrêté pendant ce job (démarré le {}).\n",
            m.started_at
        );
        if m.kind == "containers" {
            let resumed = self
                .followed(
                    m.id,
                    crate::resume_containers(&self.paths, &self.docker_cache, m.id, &mut log),
                )
                .await;
            let res = match resumed {
                Some((o, rejected)) => self.containers_result(o, rejected, log).await,
                None => fail(format!(
                    "{log}interrompu avant d'avoir commencé : aucun conteneur n'a été touché"
                )),
            };
            drop(guard);
            self.close_recovered(&m, &res).await;
            return;
        }
        let resumed = self
            .followed(m.id, crate::resume_interrupted(&self.paths, m.id, &mut log))
            .await;
        let broken = crate::packages_broken().await;
        let reboot_required = crate::reboot_required(&self.paths).await;
        let patched = resumed
            .as_ref()
            .is_some_and(|o| o.error.is_none() && o.failed.is_empty() && broken.is_empty());
        let scripts = self
            .followed(
                m.id,
                self.finish_scripts(&m, resumed.is_some(), patched, &mut log),
            )
            .await;
        let res = match resumed {
            Some(o) => {
                let error = o
                    .error
                    .clone()
                    .or_else(|| (!o.failed.is_empty()).then(|| format!("non appliquée(s) : {}", o.failed.join(", "))))
                    .or_else(|| (!broken.is_empty()).then(|| "paquets dans un état incohérent (dpkg --audit) : utilisez « Réparer »".to_string()))
                    .or(scripts);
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
                    ..empty_result()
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
        self.close_recovered(&m, &res).await;
        if res.rebooting {
            let mut l = String::new();
            if let Err(e) = crate::schedule_reboot(&mut l).await {
                tracing::error!("redémarrage: {e:#}");
            }
        }
    }

    /// Scripts d'un patch interrompu : attend la fin de celui qui tournait, puis lance celui
    /// d'après s'il ne l'a pas été. Rend l'échec du script d'après.
    async fn finish_scripts(
        &self,
        m: &JobMarker,
        started: bool,
        ok: bool,
        log: &mut String,
    ) -> Option<String> {
        let after = m.after.as_deref()?;
        let _ = hooks::finish(&self.paths, m.id, hooks::BEFORE, log).await;
        let r = match hooks::finish(&self.paths, m.id, hooks::AFTER, log).await {
            Some(r) => r,
            None => {
                let result = match (started, ok) {
                    (false, _) => "cancelled",
                    (true, true) => "success",
                    (true, false) => "failed",
                };
                hooks::run(&self.paths, m.id, hooks::AFTER, result, after, log).await
            }
        };
        r.err()
    }

    /// Envoie le bilan d'un job repris, puis un inventaire à jour.
    async fn close_recovered(&self, m: &JobMarker, res: &JobResult) {
        self.send_result(m.id, res).await;
        JobMarker::clear_if(&self.paths, m.id);
        crate::clear_job_files(&self.paths, m.id);
        if let Err(e) = self.scan_and_report(false, false).await {
            tracing::warn!("inventaire après interruption: {e:#}");
            self.scan_due.notify_one();
        }
    }

    /// Bilan d'une mise à jour de l'agent, une fois l'échange terminé.
    async fn agent_result(&self, job: i64) -> JobResult {
        match update::outcome(&self.paths, job).await {
            Some(update::Outcome { log, error: None }) => JobResult {
                output: format!("{log}\nRésultat : l'agent {AGENT_VERSION} est en service\n"),
                applied: vec![format!("homeostat-agent {AGENT_VERSION}")],
                ..empty_result()
            },
            Some(update::Outcome { log, error }) => JobResult {
                outcome: JobOutcome::Failed,
                output: log,
                error,
                ..empty_result()
            },
            None => fail(
                "interrompu avant d'avoir commencé : l'agent en place n'a pas été touché".into(),
            ),
        }
    }

    async fn containers_result(
        &self,
        o: crate::ApplyOutcome,
        rejected: Vec<String>,
        mut log: String,
    ) -> JobResult {
        log.push_str(&format!(
            "\nRésultat : {} conteneur(s) mis à jour, {} en échec\n",
            o.applied.len(),
            o.failed.len()
        ));
        if let (Some(e), true) = (&o.error, o.failed.is_empty()) {
            log.push_str(&format!("ERREUR : {e}\n"));
        }
        JobResult {
            outcome: match o.error {
                None => JobOutcome::Success,
                Some(_) => JobOutcome::Failed,
            },
            output: log,
            applied: o.applied,
            failed: o.failed,
            error: o.error,
            rejected,
            reboot_required: crate::reboot_required(&self.paths).await,
            ..empty_result()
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
        (before, after): (&str, &str),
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
        live::sync(log);
        // 3. Script d'avant, seulement s'il y a quelque chose à installer. À partir de là, le
        //    script d'après est lancé quoi qu'il arrive : il remet en route ce que le premier
        //    a arrêté.
        let scripts = !(before.is_empty() && after.is_empty()) && !eligible.is_empty();
        if scripts {
            if !self.cfg.scripts {
                return fail(format!("{log}scripts refusés par la configuration de cette machine (agent.toml) : patch annulé"));
            }
            JobMarker::update(&self.paths, job, |m| m.after = Some(after.to_string()));
            if let Err(e) = hooks::run(&self.paths, job, hooks::BEFORE, "", before, log).await {
                let mut error = format!("{e} : patch annulé");
                if let Err(e) =
                    hooks::run(&self.paths, job, hooks::AFTER, "cancelled", after, log).await
                {
                    error.push_str(&format!(" ; {e}"));
                }
                log.push_str(&format!("ERREUR : {error}\n"));
                return JobResult {
                    outcome: JobOutcome::Failed,
                    output: log.clone(),
                    error: Some(error),
                    ..empty_result()
                };
            }
        }
        // 4. Application.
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
        if scripts {
            let result = if error.is_none() { "success" } else { "failed" };
            if let Err(e) = hooks::run(&self.paths, job, hooks::AFTER, result, after, log).await {
                error = Some(match error {
                    Some(first) => format!("{first} ; {e}"),
                    None => e,
                });
            }
        }
        let ok = error.is_none();
        if let Some(e) = &error {
            log.push_str(&format!("ERREUR : {e}\n"));
        }
        // 5. Redémarrage : jamais après un échec ni sur des paquets incohérents.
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
            ..empty_result()
        }
    }
}

/// Réglages reçus du serveur avant l'arrêt de l'agent.
pub fn load_settings(paths: &Paths) -> Option<AgentSettings> {
    serde_json::from_slice(&std::fs::read(paths.settings()).ok()?).ok()
}

/// Lignes du journal d'un scan sur les conteneurs.
fn docker_summary(r: &DockerReport) -> String {
    if r.issue.is_some() {
        let checks: String = r
            .checks
            .iter()
            .map(|c| {
                let mark = if c.found { "trouvé" } else { "NON TROUVÉ" };
                format!("  {} : {mark} ({})\n", c.what, c.detail)
            })
            .collect();
        return format!("AVERTISSEMENT : conteneurs non gérés, Docker inutilisable\n{checks}");
    }
    let n = |s: ContainerState| r.containers.iter().filter(|c| c.state == s).count();
    format!(
        "Conteneurs : {}, dont {} avec une mise à jour disponible\n",
        r.containers.len(),
        n(ContainerState::Available)
    )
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
        rejected: vec![],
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
    /// Le script d'avant a commencé : celui-ci (vide s'il n'y en a pas) reste à lancer.
    #[serde(default)]
    pub after: Option<String>,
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
        write_private(&Self::path(paths), &serde_json::to_vec(self)?)
    }
    pub fn load(paths: &Paths) -> Option<JobMarker> {
        serde_json::from_slice(&std::fs::read(Self::path(paths)).ok()?).ok()
    }
    /// Change le marqueur du job en cours.
    fn update(paths: &Paths, id: i64, f: impl FnOnce(&mut JobMarker)) {
        let Some(mut m) = Self::load(paths).filter(|m| m.id == id) else {
            return;
        };
        f(&mut m);
        if let Err(e) = m.save(paths) {
            tracing::warn!("marqueur de job: {e:#}");
        }
    }
    /// Job laissé par l'arrêt précédent. Un marqueur illisible (écrit par un agent antérieur à
    /// 0.3.2, machine coupée) est retiré : le serveur clôt le job, que l'agent n'annonce plus.
    fn left_over(paths: &Paths) -> Option<JobMarker> {
        let m = Self::load(paths);
        let path = Self::path(paths);
        if m.is_none() && path.exists() {
            tracing::warn!(
                "{} est vide ou illisible : le job en cours à l'arrêt de la machine est perdu",
                path.display()
            );
            Self::clear(paths);
        }
        m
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
mod retry_tests {
    use super::*;
    use crate::client::HttpError;

    /// Combien d'envois, et le résultat, quand le serveur répond `answers` puis accepte.
    async fn sent(answers: &[Option<u16>]) -> (usize, bool) {
        let n = std::cell::Cell::new(0);
        let r = resend(|| {
            let answer = answers.get(n.get()).copied();
            n.set(n.get() + 1);
            async move {
                match answer {
                    None => Ok(()),
                    Some(None) => Err(anyhow::anyhow!("connexion refusée")),
                    Some(Some(status)) => Err(HttpError {
                        status,
                        message: "base de données occupée, réessayez".into(),
                    }
                    .into()),
                }
            }
        })
        .await;
        (n.get(), r.is_ok())
    }

    /// Un scan refusé un instant par le serveur n'est pas un échec.
    #[tokio::test(start_paused = true)]
    async fn an_inventory_is_sent_again() {
        assert_eq!(sent(&[]).await, (1, true));
        assert_eq!(sent(&[Some(500)]).await, (2, true));
        assert_eq!(sent(&[Some(503), None, Some(502)]).await, (4, true));
        assert_eq!(sent(&[Some(503); 9]).await, (4, false));
        assert_eq!(sent(&[Some(403)]).await, (1, false));
    }

    /// Scan perdu pendant un redémarrage du serveur : refait en minutes, pas le lendemain.
    #[test]
    fn a_missed_scan_is_retried_soon() {
        let mins = |m, n| retry_in(m, n).map(|d| d.as_secs() / 60);
        let report: Vec<_> = (1..=7).map(|n| mins(Missed::Report, n)).collect();
        assert_eq!(report, [1, 2, 4, 8, 16, 30, 30].map(Some));
        let updates: Vec<_> = (1..=5).map(|n| mins(Missed::Updates, n)).collect();
        assert_eq!(updates, [Some(1), Some(2), Some(4), Some(8), None]);
        assert_eq!(mins(Missed::Report, u32::MAX), Some(30));
    }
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
            ..Default::default()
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
            after: None,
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
        assert_eq!(JobMarker::left_over(&paths).unwrap().id, 3);
        // Retour 5, point U : marqueur vidé par une coupure.
        std::fs::write(paths.data.join("current-job.json"), "").unwrap();
        assert!(JobMarker::left_over(&paths).is_none());
        assert!(!paths.data.join("current-job.json").exists());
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
            after: None,
        };
        assert!(m.reboot_allowed_at(t("2026-12-20T04:59:00Z")));
        assert!(!m.reboot_allowed_at(t("2026-12-20T05:01:00Z")));
        m.not_after = None; // patch manuel : 4 h après le début
        assert!(m.reboot_allowed_at(t("2026-12-20T06:59:00Z")));
        assert!(!m.reboot_allowed_at(t("2026-12-20T07:01:00Z")));
    }
}
