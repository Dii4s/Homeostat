//! Redéploiements : jobs exécutés par le serveur, un par host à la fois et jamais en même
//! temps qu'un job de l'agent. L'avancement est enregistré avant chaque demande à Portainer :
//! après une coupure du serveur, l'état réel est relu et rien n'est demandé deux fois.

use super::client::{self, Client, Error, Stack};
use super::{all_rejected, hands_off, members, one, refresh, refusal, reread, stacks, Portainer};
use super::{ContainerRow, StackRow};
use crate::db;
use crate::policy::Policy;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use chrono::{DateTime, Duration, Utc};
use homeostat_common::docker::{health, Found, Health};
use homeostat_common::{JobKind, JobProgress, JobStep};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration as StdDuration, Instant};

/// Un conteneur doit tenir ce temps sans redémarrer (mêmes délais que l'agent).
const STABLE_FOR: StdDuration = secs(15);
const UNHEALTHY_FOR: StdDuration = secs(60);
const HEALTH_TIMEOUT: StdDuration = secs(300);
/// Un VPN doit avoir remonté son tunnel dans ce délai.
const TUNNEL_TIMEOUT: StdDuration = secs(180);
const DEPLOY_TIMEOUT: StdDuration = secs(3600);
/// Portainer peut redémarrer ou être coupé pendant un déploiement.
const SILENCE: StdDuration = secs(300);

/// Cent fois plus court dans les tests.
const fn secs(n: u64) -> StdDuration {
    StdDuration::from_millis(if cfg!(test) { n * 10 } else { n * 1000 })
}

/// Étiquettes posées sur les images précédentes : à garder pour revenir en arrière, ou devenue
/// inutile mais encore en service ailleurs.
const BACKUP: &str = "homeostat-precedent/";
const SPARE: &str = "homeostat-en-service/";

/// Stack à mettre à jour.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub stack: i64,
    pub name: String,
    /// Conteneurs dont une nouvelle image est attendue.
    containers: Vec<String>,
}

impl Item {
    pub(super) fn new(s: &StackRow, list: &[ContainerRow]) -> Item {
        Item {
            stack: s.stack_id,
            name: s.name.clone(),
            containers: list
                .iter()
                .filter(|c| c.state == "available")
                .map(|c| c.name.clone())
                .collect(),
        }
    }
}

/// Conteneur de la stack, tel qu'il était avant.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Before {
    name: String,
    service: Option<String>,
    image: String,
    image_id: String,
    version: Option<String>,
    id: String,
    running: bool,
    healthy: bool,
    /// Son tunnel VPN était monté, et d'autres conteneurs passent par lui.
    tunnel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// Redéploiement demandé avec la nouvelle image.
    Asked,
    /// Redéploiement demandé avec l'ancienne.
    Rollback,
    /// La stack est en ordre ; reste celles qui passent par son réseau.
    Dependents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Current {
    phase: Phase,
    before: Vec<Before>,
    /// Stacks dont un conteneur utilise le réseau de celle-ci.
    dependents: Vec<(i64, String)>,
    /// Nouvelles images abandonnées.
    #[serde(default)]
    refused: Vec<String>,
    /// Ce qui n'a pas marché avec la nouvelle image.
    why: Option<String>,
    /// La nouvelle image est en cause, et non le déploiement lui-même.
    #[serde(default)]
    blame: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Progress {
    items: Vec<Item>,
    next: usize,
    current: Option<Current>,
    applied: Vec<String>,
    failed: Vec<String>,
    rejected: Vec<String>,
    errors: Vec<String>,
    /// Ancienne et nouvelle image de chaque conteneur, pour l'audit.
    changes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Demandes
// ---------------------------------------------------------------------------

pub(super) async fn queue(
    st: &AppState,
    p: &Portainer,
    host_id: &str,
    items: Vec<Item>,
    trigger: &str,
    by: &str,
    not_after: Option<DateTime<Utc>>,
) -> ApiResult<i64> {
    let only = items.iter().flat_map(|i| i.containers.clone()).collect();
    let kind = JobKind::Containers {
        only,
        exclusions: vec![],
        cleanup: true,
    };
    let state = Progress {
        items,
        ..Default::default()
    };
    // Une seule demande à la fois, même si deux personnes cliquent ensemble.
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO jobs (host_id, kind, params, trigger, requested_by, created_at, not_after, portainer_id, portainer_state)
         SELECT ?1, 'containers', ?2, ?3, ?4, ?5, ?6, ?7, ?8
         WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE portainer_id = ?7 AND status IN ('queued','running'))
         RETURNING id",
    )
    .bind(host_id)
    .bind(serde_json::to_string(&kind).unwrap())
    .bind(trigger)
    .bind(by)
    .bind(db::now())
    .bind(not_after.map(db::fmt))
    .bind(p.id)
    .bind(serde_json::to_string(&state).unwrap())
    .fetch_optional(&st.db)
    .await?;
    let id = id.ok_or_else(|| {
        ApiError::conflict("un redéploiement est déjà en attente ou en cours sur ce Portainer")
    })?;
    tracing::info!(job = id, host = host_id, trigger, by, "job Portainer créé");
    st.portainer_wake.notify_one();
    Ok(id)
}

/// Stacks en mise à jour automatique qui ont une nouvelle version, dans leur ordre.
async fn automatic(st: &AppState, host_id: &str) -> sqlx::Result<Option<(Portainer, Vec<Item>)>> {
    let id: Option<i64> =
        sqlx::query_scalar("SELECT id FROM portainers WHERE host_id = ? AND enabled = 1")
            .bind(host_id)
            .fetch_optional(&st.db)
            .await?;
    let Some(id) = id else { return Ok(None) };
    let items: Vec<Item> = stacks(st, id)
        .await?
        .iter()
        .filter(|(s, c)| s.auto && refusal(s, c).is_none() && !all_rejected(c))
        .map(|(s, c)| Item::new(s, c))
        .collect();
    if items.is_empty() {
        return Ok(None);
    }
    Ok(one(st, id).await?.map(|p| (p, items)))
}

/// Mode instantané du host, pour les stacks où l'automatique est activé.
pub async fn instant(st: &AppState, host_id: &str, host: &str, p: &Policy) -> anyhow::Result<()> {
    if !p.containers {
        return Ok(());
    }
    let Some((portainer, items)) = automatic(st, host_id).await? else {
        return Ok(());
    };
    // Rien d'autre en cours, et pas de relance en boucle après un échec.
    let wait: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE host_id = ?1 AND kind <> 'scan' AND status IN ('queued','sent','running'))
             OR EXISTS (SELECT 1 FROM jobs WHERE id = (SELECT MAX(id) FROM jobs WHERE portainer_id = ?2 AND status IN ('success','failed'))
                          AND status = 'failed' AND finished_at > ?3)
             OR EXISTS (SELECT 1 FROM hosts WHERE id = ?1 AND reboot_pending_since IS NOT NULL)",
    )
    .bind(host_id)
    .bind(portainer.id)
    .bind(db::fmt(
        Utc::now() - Duration::minutes(st.cfg.agents.retry_after_failure_minutes),
    ))
    .fetch_one(&st.db)
    .await?;
    if wait {
        return Ok(());
    }
    start(st, host_id, host, &portainer, items, "instant", None).await;
    Ok(())
}

/// Mode planifié : au créneau, après les conteneurs de l'agent et avant le patch du système.
pub async fn scheduled(
    st: &AppState,
    host_id: &str,
    host: &str,
    p: &Policy,
    not_after: DateTime<Utc>,
) -> anyhow::Result<()> {
    if !p.containers {
        return Ok(());
    }
    if let Some((portainer, items)) = automatic(st, host_id).await? {
        start(
            st,
            host_id,
            host,
            &portainer,
            items,
            "schedule",
            Some(not_after),
        )
        .await;
    }
    Ok(())
}

async fn start(
    st: &AppState,
    host_id: &str,
    host: &str,
    p: &Portainer,
    items: Vec<Item>,
    trigger: &str,
    not_after: Option<DateTime<Utc>>,
) {
    let names: Vec<String> = items.iter().map(|i| i.name.clone()).collect();
    match queue(st, p, host_id, items, trigger, "system", not_after).await {
        Ok(id) => {
            let details = format!("job #{id}, {} : {}", p.name, names.join(", "));
            db::audit(&st.db, "system", "portainer.update", host, details).await;
        }
        Err(e) => tracing::info!(host, "stacks Portainer : {}", e.1),
    }
}

// ---------------------------------------------------------------------------
// Tâche de fond
// ---------------------------------------------------------------------------

/// Reprend ce que l'arrêt du serveur a coupé, puis relève chaque Portainer et lance ses jobs.
pub fn spawn(st: Shared) {
    let server = st.clone();
    server.spawn(async move {
        let cut: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM jobs WHERE portainer_id IS NOT NULL AND status = 'running'",
        )
        .fetch_all(&st.db)
        .await
        .unwrap_or_default();
        for id in cut {
            launch(&st, id, true);
        }
        let mut read: BTreeMap<i64, Instant> = BTreeMap::new();
        loop {
            if let Err(e) = tick(&st, &mut read).await {
                tracing::error!("intégration Portainer : {e:#}");
            }
            tokio::select! {
                _ = tokio::time::sleep(StdDuration::from_secs(10)) => {}
                _ = st.portainer_wake.notified() => {}
            }
        }
    });
}

async fn tick(st: &Shared, read: &mut BTreeMap<i64, Instant>) -> anyhow::Result<()> {
    while let Some(id) = claim(st).await? {
        launch(st, id, false);
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM portainers WHERE enabled = 1")
        .fetch_all(&st.db)
        .await?;
    read.retain(|id, _| ids.contains(id));
    for id in ids {
        if read
            .get(&id)
            .is_some_and(|t| t.elapsed() < StdDuration::from_secs(300))
        {
            continue;
        }
        read.insert(id, Instant::now());
        // Chacun dans sa tâche : un Portainer muet ne retarde ni les autres, ni les jobs.
        let st = st.clone();
        let server = st.clone();
        server.spawn(async move {
            if let Err(e) = refresh(&st, id, false).await {
                tracing::error!(portainer = id, "relevé : {e:#}");
            }
        });
    }
    Ok(())
}

/// Prend le prochain job, si l'agent de ce host n'a rien en cours : un patch ou un
/// redémarrage peuvent arrêter Docker.
async fn claim(st: &AppState) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "UPDATE jobs SET status = 'running', started_at = ?1 WHERE id = (
           SELECT j.id FROM jobs j WHERE j.portainer_id IS NOT NULL AND j.status = 'queued'
             AND (j.not_after IS NULL OR j.not_after >= ?1)
             AND NOT EXISTS (SELECT 1 FROM jobs o WHERE o.host_id = j.host_id AND o.kind <> 'scan'
                               AND o.status IN ('sent','running'))
           ORDER BY j.id LIMIT 1)
         AND status = 'queued' RETURNING id",
    )
    .bind(db::now())
    .fetch_optional(&st.db)
    .await
}

fn launch(st: &Shared, id: i64, resumed: bool) {
    let st = st.clone();
    let server = st.clone();
    server.spawn(async move {
        if let Err(e) = execute(&st, id, resumed).await {
            tracing::error!(job = id, "job Portainer : {e:#}");
            let lost: Result<crate::policy::LostJob, _> =
                sqlx::query_as("SELECT id, host_id, kind FROM jobs WHERE id = ?")
                    .bind(id)
                    .fetch_one(&st.db)
                    .await;
            if let Ok(j) = lost {
                let _ = crate::policy::close_lost(&st, vec![j], &format!("{e:#}")).await;
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Exécution
// ---------------------------------------------------------------------------

struct Run<'a> {
    st: &'a AppState,
    job: i64,
    c: Client,
    p: Progress,
    log: String,
    sent: usize,
    step: Option<JobStep>,
}

async fn execute(st: &AppState, id: i64, resumed: bool) -> anyhow::Result<()> {
    let (portainer, host_id, by, state, log): (i64, String, Option<String>, String, String) =
        sqlx::query_as(
            "SELECT portainer_id, host_id, requested_by, portainer_state, output FROM jobs WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    let p = one(st, portainer)
        .await?
        .ok_or_else(|| anyhow::anyhow!("ce Portainer n'est plus réglé"))?;
    let mut run = Run {
        st,
        job: id,
        c: p.client(st)?,
        p: serde_json::from_str(&state)?,
        log,
        sent: 0,
        step: None,
    };
    run.all(resumed).await?;
    let Run { p: r, log, .. } = run;
    finish(
        st,
        id,
        &host_id,
        by.as_deref().unwrap_or("system"),
        &p,
        &r,
        log,
    )
    .await
}

async fn finish(
    st: &AppState,
    id: i64,
    host_id: &str,
    by: &str,
    p: &Portainer,
    r: &Progress,
    log: String,
) -> anyhow::Result<()> {
    crate::containers::reject(&st.db, host_id, &r.rejected).await?;
    // Les images qui viennent d'être téléchargées peuvent être plus récentes que la dernière
    // réponse du registre.
    for name in r.items.iter().flat_map(|i| &i.containers) {
        sqlx::query("DELETE FROM portainer_images WHERE portainer_id = ?1 AND image = (SELECT image FROM containers WHERE portainer_id = ?1 AND name = ?2)")
            .bind(p.id)
            .bind(name)
            .execute(&st.db)
            .await?;
    }
    // Avant de clore : la version qui vient d'être installée ne doit plus être proposée.
    reread(st, p.id).await?;
    let ok = r.errors.is_empty();
    let error: Option<String> = (!ok).then(|| r.errors.join(" ; ").chars().take(1000).collect());
    let done = sqlx::query(
        "UPDATE jobs SET status = ?, finished_at = ?, output = ?, applied = ?, applied_count = ?, failed_count = ?, error = ?, portainer_state = NULL
         WHERE id = ? AND status = 'running'",
    )
    .bind(if ok { "success" } else { "failed" })
    .bind(db::now())
    .bind(log)
    .bind(serde_json::to_string(&r.applied)?)
    .bind(r.applied.len() as i64)
    .bind(r.failed.len() as i64)
    .bind(&error)
    .bind(id)
    .execute(&st.db)
    .await?;
    let host: String = sqlx::query_scalar("SELECT name FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_one(&st.db)
        .await?;
    if done.rows_affected() > 0 {
        let mut details = format!("job #{id}, {}", p.name);
        for c in r.changes.iter().chain(&r.errors) {
            details.push_str(" ; ");
            details.push_str(c);
        }
        let action = if ok { "job.success" } else { "job.failed" };
        db::audit(&st.db, by, action, &host, details).await;
        if !crate::maintenance::active(&st.db, host_id).await? {
            crate::notify::job_finished(
                st,
                &host,
                id,
                "containers",
                ok,
                r.applied.len(),
                error.as_deref(),
            );
        }
    }
    crate::live::flush(st).await?;
    crate::alerts::check_host(st, host_id).await;
    // Un patch du système attend peut-être son tour.
    st.wakeups.wake(host_id);
    Ok(())
}

/// Ce qui a empêché une stack d'être mise à jour.
struct Failure {
    why: String,
    /// La nouvelle image est en cause.
    rejected: bool,
}

fn fail<T>(why: impl Into<String>) -> Result<T, Failure> {
    Err(Failure {
        why: why.into(),
        rejected: false,
    })
}

impl Run<'_> {
    /// Montre la suite du journal dans la console.
    fn show(&mut self) {
        let p = JobProgress {
            at: self.sent,
            text: self.log[self.sent..].to_string(),
            step: self.step,
            done: self.p.next,
            total: self.p.items.len(),
        };
        if self.st.live.apply(self.job, &p) {
            self.sent = self.log.len();
        }
    }
    fn say(&mut self, line: impl AsRef<str>) {
        self.log.push_str(line.as_ref());
        self.log.push('\n');
        self.show();
    }
    fn step(&mut self, s: JobStep) {
        self.step = Some(s);
        self.show();
    }

    /// À appeler avant toute demande à Portainer.
    async fn save(&self) -> anyhow::Result<()> {
        sqlx::query("UPDATE jobs SET portainer_state = ?, output = ? WHERE id = ?")
            .bind(serde_json::to_string(&self.p)?)
            .bind(&self.log)
            .bind(self.job)
            .execute(&self.st.db)
            .await?;
        Ok(())
    }

    async fn all(&mut self, resumed: bool) -> anyhow::Result<()> {
        if resumed {
            self.say("Le serveur Homeostat s'est arrêté pendant l'opération : état réel relu dans Portainer.");
        }
        while self.p.next < self.p.items.len() {
            let item = self.p.items[self.p.next].clone();
            if resumed && self.p.current.is_none() {
                // Rien n'avait commencé pour celle-ci.
                let left: Vec<&str> = self.p.items[self.p.next..]
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect();
                let e = format!(
                    "{} : pas commencé, le serveur s'est arrêté avant. À relancer",
                    left.join(", ")
                );
                self.say(format!("ERREUR : {e}"));
                self.p.errors.push(e);
                break;
            }
            if self.p.current.is_none() {
                self.say(format!("\n=== {} ===", item.name));
            }
            if let Err(f) = self.stack(&item).await? {
                self.say(format!("ERREUR : {}", f.why));
                self.p.errors.push(format!("{} : {}", item.name, f.why));
                self.p.failed.extend(item.containers.clone());
                if f.rejected {
                    self.p.rejected.extend(item.containers);
                }
            }
            self.p.next += 1;
            self.p.current = None;
            self.save().await?;
            self.show();
        }
        Ok(())
    }

    /// Met une stack à jour, ou reprend là où le serveur s'est arrêté.
    async fn stack(&mut self, item: &Item) -> anyhow::Result<Result<(), Failure>> {
        let stack = match self.patient(item.stack).await {
            Ok(s) => s,
            Err(e) => return Ok(fail(format!("rien n'a été changé : {e}"))),
        };
        let resumed = self.p.current.is_some();
        if !resumed {
            self.step(JobStep::Refresh);
            match self.prepare(&stack).await {
                Ok(c) => self.p.current = Some(c),
                Err(why) => return Ok(fail(format!("rien n'a été changé : {why}"))),
            }
            self.step(JobStep::Download);
            self.say("Redéploiement demandé à Portainer (nouvelles images, dépôt Git relu).");
            self.save().await?;
            if let Err(e) = self.c.redeploy(&stack, true).await {
                // Sans réponse, la demande est peut-être passée : l'état réel tranchera.
                if matches!(e, Error::Status(..) | Error::Certificate(_)) {
                    self.drop_backups(&stack).await;
                    return Ok(fail(format!(
                        "Portainer refuse le redéploiement, rien n'a été changé : {}",
                        stack.scrub(&e.to_string())
                    )));
                }
                self.say(format!("Pas de réponse : {e}"));
            }
        }
        let cur = self.p.current.clone().expect("posé ci-dessus");
        let mut why = cur.why.clone();
        if cur.phase == Phase::Asked {
            let state = self.settle(item.stack).await;
            let now = match self.c.containers().await {
                Ok(f) => f,
                Err(e) => return Ok(fail(format!("état inconnu après le redéploiement : {e}"))),
            };
            let mine = members(&stack, &now);
            // Toujours les mêmes conteneurs, dans le même état : rien n'a été touché.
            let same = cur.before.iter().all(|b| {
                mine.iter()
                    .any(|f| f.id == b.id && (f.running || !b.running))
            });
            match state {
                Err(e) if same => {
                    self.drop_backups(&stack).await;
                    return Ok(fail(format!(
                        "déploiement impossible, rien n'a été changé : {e}"
                    )));
                }
                Ok(()) if same => {
                    self.drop_backups(&stack).await;
                    if resumed {
                        return Ok(fail(
                            "le serveur s'est arrêté avant que Portainer ne reçoive la demande, rien n'a changé. À relancer",
                        ));
                    }
                    self.say("Portainer n'a rien remplacé : déjà à jour.");
                    return Ok(Ok(()));
                }
                Err(e) => why = Some(format!("le déploiement a échoué ({e})")),
                Ok(()) => {
                    self.step(JobStep::Install);
                    why = self.verify(&stack, &cur.before).await.err();
                    why = why.map(|e| format!("la nouvelle version ne démarre pas ({e})"));
                    if let Some(c) = &mut self.p.current {
                        c.blame = why.is_some();
                    }
                }
            }
            if let Some(why) = &why {
                self.say(format!("Échec : {why}."));
                self.logs(&stack, &cur.before).await;
                self.say("Retour aux anciennes images.");
                let old = |f: &Found| cur.before.iter().any(|b| b.image_id == f.image_id);
                if let Some(c) = &mut self.p.current {
                    let new = mine.iter().filter(|f| !old(f));
                    c.refused = new.map(|f| f.image_id.clone()).collect();
                }
                self.set(Phase::Rollback, Some(why.clone()));
                if let Err(e) = self.retag(&stack, &cur.before).await {
                    let f = self.stuck(&stack, why, &e.to_string());
                    return Ok(Err(f));
                }
                self.save().await?;
                if let Err(e) = self.c.redeploy(&stack, false).await {
                    self.say(format!("Pas de réponse : {}", stack.scrub(&e.to_string())));
                }
            }
        }
        if let Some(why) = why {
            if cur.phase != Phase::Dependents {
                let back = match self.settle(item.stack).await {
                    Ok(()) => self.verify(&stack, &cur.before).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = back {
                    let f = self.stuck(&stack, &why, &e);
                    return Ok(Err(f));
                }
            }
            self.set(Phase::Dependents, Some(why.clone()));
            self.save().await?;
            self.dependents(&cur).await;
            self.cleanup(&stack, &cur.before, false).await;
            return Ok(Err(Failure {
                why: format!("{why}, l'ancienne version a été remise en service. Si une base de données avait déjà été convertie, ses données ne sont pas revenues en arrière"),
                rejected: self.blamed(),
            }));
        }
        self.set(Phase::Dependents, None);
        self.save().await?;
        self.changes(&stack, item, &cur.before).await;
        self.dependents(&cur).await;
        self.step(JobStep::Cleanup);
        self.cleanup(&stack, &cur.before, true).await;
        Ok(Ok(()))
    }

    fn set(&mut self, phase: Phase, why: Option<String>) {
        if let Some(c) = &mut self.p.current {
            (c.phase, c.why) = (phase, why);
        }
    }

    fn blamed(&self) -> bool {
        self.p.current.as_ref().is_some_and(|c| c.blame)
    }

    fn stuck(&self, stack: &Stack, why: &str, e: &str) -> Failure {
        Failure {
            why: format!(
                "{why} et l'ancienne version ne redémarre pas non plus ({e}) : à reprendre à la main dans Portainer, les anciennes images sont sous {BACKUP}{}-…",
                slug(&stack.name)
            ),
            rejected: self.blamed(),
        }
    }

    /// Relève la stack avant d'y toucher et garde ses images. L'erreur : pourquoi s'abstenir.
    async fn prepare(&mut self, stack: &Stack) -> Result<Current, String> {
        let text = |e: Error| e.to_string();
        let found = self.c.containers().await.map_err(text)?;
        let mine = members(stack, &found);
        // Relu à l'instant : elle a pu être arrêtée depuis le dernier relevé.
        if let Some(why) = hands_off(stack, &mine) {
            return Err(why.into());
        }
        if stack.status == client::DEPLOYING {
            return Err("un déploiement est déjà en cours dans Portainer".into());
        }
        let through = |f: &Found| -> Vec<&Found> {
            let uses = |o: &&Found| {
                let p = o.network_mode.strip_prefix("container:");
                o.running && p.is_some_and(|p| p == f.id || p == f.name)
            };
            found.iter().filter(uses).collect()
        };
        let outside = |o: &Found| o.project.as_ref().is_none_or(|p| p.name != stack.name);
        let others: Vec<Stack> = self.c.stacks().await.map_err(text)?;
        let mut before = vec![];
        let mut dependents: Vec<(i64, String)> = vec![];
        for f in &mine {
            let users = through(f);
            for u in users.iter().filter(|u| outside(u)) {
                let s = others
                    .iter()
                    .find(|s| u.project.as_ref().is_some_and(|p| p.name == s.name));
                match s {
                    Some(s) if hands_off(s, &members(s, &found)).is_none() => {
                        if !dependents.iter().any(|(id, _)| *id == s.id) {
                            dependents.push((s.id, s.name.clone()));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "{} passe par le réseau de {} et Homeostat ne pourrait pas le recréer",
                            u.name, f.name
                        ))
                    }
                }
            }
            let tunnel = !users.is_empty() && self.c.has_tunnel(&f.id).await.unwrap_or(false);
            before.push(Before {
                name: f.name.clone(),
                service: f.service.clone(),
                image: f.image.clone(),
                image_id: f.image_id.clone(),
                version: f.version.clone(),
                id: f.id.clone(),
                // Déjà en boucle avant : il ne dirait rien de la nouvelle version.
                running: f.running && !f.restarting,
                healthy: f.health.as_deref().is_none_or(|h| h == "healthy"),
                tunnel,
            });
        }
        // Sans étiquette, Docker peut supprimer l'ancienne image dès le téléchargement.
        let cur = Current {
            phase: Phase::Asked,
            before,
            dependents,
            refused: vec![],
            why: None,
            blame: false,
        };
        for b in &cur.before {
            let Err(e) = self.c.tag(&b.image_id, &backup(stack, b)).await else {
                continue;
            };
            self.p.current = Some(cur.clone());
            self.drop_backups(stack).await;
            self.p.current = None;
            return Err(match e {
                Error::Status(404, _) => format!(
                    "l'image en service de {} n'est plus sur la machine (la nouvelle a déjà été téléchargée), aucun retour en arrière ne serait possible. À redéployer dans Portainer",
                    b.name
                ),
                e => format!("image de {} non sauvegardée : {e}", b.name),
            });
        }
        Ok(cur)
    }

    /// Stack, en laissant à Portainer le temps de revenir s'il ne répond pas.
    async fn patient(&self, id: i64) -> Result<Stack, Error> {
        let start = Instant::now();
        loop {
            match self.c.stack(id).await {
                Err(Error::Unreachable(_)) if start.elapsed() < SILENCE => {
                    tokio::time::sleep(secs(5)).await;
                }
                // Portainer répond parfois 5xx pendant qu'il démarre.
                Err(Error::Status(s, _)) if s >= 502 && start.elapsed() < SILENCE => {
                    tokio::time::sleep(secs(5)).await;
                }
                r => return r,
            }
        }
    }

    /// Attend la fin du déploiement : Portainer répond avant.
    async fn settle(&mut self, id: i64) -> Result<(), String> {
        let start = Instant::now();
        loop {
            let s = self.patient(id).await.map_err(|e| e.to_string())?;
            match s.status {
                client::DEPLOYING if start.elapsed() < DEPLOY_TIMEOUT => {}
                client::DEPLOYING => {
                    return Err("déploiement toujours en cours après une heure".into())
                }
                client::FAILED => {
                    let m = s.message();
                    return Err(if m.is_empty() {
                        "déploiement en échec dans Portainer".into()
                    } else {
                        m.chars().take(400).collect()
                    });
                }
                client::STOPPED => return Err("la stack a été arrêtée dans Portainer".into()),
                _ => return Ok(()),
            }
            tokio::time::sleep(secs(2)).await;
        }
    }

    /// La stack tourne-t-elle vraiment ? Chaque service en marche avant doit l'être encore,
    /// sans redémarrer, avec son contrôle de santé et son tunnel VPN.
    async fn verify(&mut self, stack: &Stack, before: &[Before]) -> Result<(), String> {
        let start = Instant::now();
        let mut unhealthy: Option<Instant> = None;
        let mut silent: Option<Instant> = None;
        loop {
            let found = match self.c.containers().await {
                Ok(f) => {
                    silent = None;
                    f
                }
                Err(_) if silent.get_or_insert(Instant::now()).elapsed() < SILENCE => {
                    tokio::time::sleep(secs(5)).await;
                    continue;
                }
                Err(e) => return Err(e.to_string()),
            };
            let mine = members(stack, &found);
            let mut state = Health::Good;
            for b in before.iter().filter(|b| b.running) {
                let same: Vec<&Found> = mine
                    .iter()
                    .copied()
                    .filter(|f| f.service == b.service)
                    .collect();
                match health(&same, b.healthy) {
                    Health::Down(why) => return Err(format!("{} : {why}", b.name)),
                    Health::Bad => state = Health::Bad,
                    Health::Starting if state == Health::Good => state = Health::Starting,
                    _ => {}
                }
                if b.tunnel && state == Health::Good {
                    let mut up = false;
                    for f in &same {
                        up |= self.c.has_tunnel(&f.id).await.unwrap_or(false);
                    }
                    if !up {
                        if start.elapsed() >= TUNNEL_TIMEOUT {
                            return Err(format!("{} : le tunnel VPN n'est pas remonté", b.name));
                        }
                        state = Health::Starting;
                    }
                }
            }
            match state {
                Health::Good if start.elapsed() >= STABLE_FOR => {
                    self.say("En marche.");
                    return Ok(());
                }
                Health::Good => unhealthy = None,
                Health::Bad => {
                    if unhealthy.get_or_insert(Instant::now()).elapsed() >= UNHEALTHY_FOR {
                        return Err("contrôle de santé en échec".into());
                    }
                }
                _ => {
                    unhealthy = None;
                    // Une longue migration de données : revenir en arrière l'abîmerait.
                    if start.elapsed() >= HEALTH_TIMEOUT {
                        self.say("AVERTISSEMENT : en marche, mais le contrôle de santé n'a pas encore répondu.");
                        return Ok(());
                    }
                }
            }
            tokio::time::sleep(secs(2)).await;
        }
    }

    /// Fin du journal des conteneurs qui ne tournent pas, sans les variables de la stack.
    async fn logs(&mut self, stack: &Stack, before: &[Before]) {
        let found = self.c.containers().await.unwrap_or_default();
        for f in members(stack, &found) {
            let was = before.iter().any(|b| b.service == f.service && b.running);
            let bad = !f.running
                || f.restarting
                || f.restarts > 0
                || f.health.as_deref() == Some("unhealthy");
            if !was || !bad {
                continue;
            }
            if let Ok(l) = self.c.logs(&f.id).await {
                let l = stack.scrub(l.trim_end());
                if l.is_empty() {
                    continue;
                }
                self.say(format!("--- fin du journal de {} ---\n{l}\n---", f.name));
            }
        }
    }

    /// Remet les anciennes images sous l'étiquette que chaque service demande aujourd'hui.
    async fn retag(&self, stack: &Stack, before: &[Before]) -> Result<(), Error> {
        let found = self.c.containers().await?;
        let mine = members(stack, &found);
        for b in before {
            let now = mine.iter().find(|f| f.service == b.service);
            let image = now.map_or(b.image.as_str(), |f| f.image.as_str());
            if !image.contains("sha256:") {
                self.c.tag(&b.image_id, image).await?;
            }
        }
        Ok(())
    }

    /// Note ce qui a changé : résultat du job et audit.
    async fn changes(&mut self, stack: &Stack, item: &Item, before: &[Before]) {
        let found = self.c.containers().await.unwrap_or_default();
        for f in members(stack, &found) {
            let Some(b) = before.iter().find(|b| b.service == f.service) else {
                continue;
            };
            if b.image_id == f.image_id || self.p.applied.contains(&f.name) {
                continue;
            }
            let v = |v: &Option<String>, id: &str| {
                let id: String = id.trim_start_matches("sha256:").chars().take(12).collect();
                v.as_ref().map_or(id.clone(), |v| format!("{v} ({id})"))
            };
            let line = format!(
                "{} : {} {} → {}",
                f.name,
                f.image,
                v(&b.version, &b.image_id),
                v(&f.version, &f.image_id)
            );
            self.say(&line);
            self.p.changes.push(format!("stack {}, {line}", item.name));
            self.p.applied.push(f.name.clone());
        }
    }

    /// Redéploie les stacks dont un conteneur passait par le réseau de celle-ci : il pointe
    /// sur l'ancien conteneur, qui n'existe plus.
    async fn dependents(&mut self, cur: &Current) {
        for (id, name) in &cur.dependents {
            let later = self.p.items[self.p.next + 1..]
                .iter()
                .any(|i| i.stack == *id);
            if later {
                self.say(format!(
                    "{name} passe par ce réseau : redéployée à son tour, plus loin."
                ));
                continue;
            }
            if let Err(why) = self.dependent(*id, name).await {
                let e = format!("{name} passe par le réseau de cette stack et n'a pas pu être redéployée : {why}");
                self.say(format!("ERREUR : {e}"));
                self.p.errors.push(e);
            }
        }
    }

    async fn dependent(&mut self, id: i64, name: &str) -> Result<(), String> {
        let text = |e: Error| e.to_string();
        let s = self.patient(id).await.map_err(text)?;
        if s.status == client::DEPLOYING {
            self.settle(id).await?;
        }
        let found = self.c.containers().await.map_err(text)?;
        let mine = members(&s, &found);
        // Déjà refait avant une coupure du serveur : ne pas recommencer.
        if !mine
            .iter()
            .any(|f| super::lost_network(f, &found).is_some())
        {
            return Ok(());
        }
        if let Some(why) = hands_off(&s, &mine) {
            return Err(why.into());
        }
        let before: Vec<Before> = mine
            .iter()
            .map(|f| Before {
                name: f.name.clone(),
                service: f.service.clone(),
                image: f.image.clone(),
                image_id: f.image_id.clone(),
                version: f.version.clone(),
                id: f.id.clone(),
                running: f.running && !f.restarting,
                // Coupé du réseau, son contrôle de santé a pu échouer entre-temps.
                healthy: f.health.as_deref().is_none_or(|h| h == "healthy"),
                tunnel: false,
            })
            .collect();
        self.say(format!(
            "{name} passe par ce réseau : redéployée aussi, avec ses images actuelles."
        ));
        self.c
            .redeploy(&s, false)
            .await
            .map_err(|e| s.scrub(&e.to_string()))?;
        self.settle(id).await?;
        self.verify(&s, &before).await
    }

    async fn drop_backups(&self, stack: &Stack) {
        let Some(c) = &self.p.current else { return };
        for b in &c.before {
            let name = backup(stack, b);
            if let Err(Error::Status(409, _)) = self.c.remove_image(&name).await {
                // Seule étiquette d'une image qu'un autre conteneur utilise encore : Docker
                // refuse. Elle partira avec la mise à jour de ce conteneur.
                let spare = format!("{SPARE}{}", name.trim_start_matches(BACKUP));
                if self.c.tag(&b.image_id, &spare).await.is_ok() {
                    let _ = self.c.remove_image(&name).await;
                }
            }
        }
    }

    /// Supprime les images devenues inutiles : l'ancienne après un succès, la nouvelle après un
    /// retour en arrière. Jamais une image utilisée ailleurs, même par un conteneur arrêté.
    async fn cleanup(&mut self, stack: &Stack, before: &[Before], ok: bool) {
        let rejected = if ok {
            vec![]
        } else {
            // L'étiquette revient à la version qu'un conteneur d'une autre stack utilise.
            for o in self.c.containers().await.unwrap_or_default() {
                let mine = !members(stack, std::slice::from_ref(&o)).is_empty();
                let shared = |b: &Before| b.image == o.image && b.image_id != o.image_id;
                if !mine && before.iter().any(shared) {
                    let _ = self.c.tag(&o.image_id, &o.image).await;
                }
            }
            self.p
                .current
                .as_ref()
                .map_or(vec![], |c| c.refused.clone())
        };
        self.drop_backups(stack).await;
        let mut old: Vec<String> = if ok {
            before.iter().map(|b| b.image_id.clone()).collect()
        } else {
            rejected
        };
        // Celles gardées pour un conteneur qui, depuis, a changé d'image.
        for t in self.c.tags(SPARE).await.unwrap_or_default() {
            let _ = self.c.remove_image(&t).await;
        }
        old.sort();
        old.dedup();
        let Ok(found) = self.c.containers().await else {
            self.say("Anciennes images gardées : Portainer ne répond plus.");
            return;
        };
        for id in old {
            if let Some(f) = found.iter().find(|f| f.image_id == id) {
                // Sans changement pour ce conteneur : rien à dire.
                if !before.iter().any(|b| b.name == f.name) {
                    self.say(format!("Image gardée : encore utilisée par {}.", f.name));
                }
                continue;
            }
            match self.c.image(&id).await {
                Ok(Some(i)) if i.tags.is_empty() => match self.c.remove_image(&i.id).await {
                    Ok(()) => self.say("Image inutile supprimée."),
                    Err(e) => self.say(format!("Image gardée : {e}")),
                },
                Ok(Some(i)) => self.say(format!("Image gardée sous {}.", i.tags.join(", "))),
                Ok(None) => self.say("Image inutile supprimée."),
                Err(e) => self.say(format!("Image gardée : {e}")),
            }
        }
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Étiquette qui garde l'image précédente d'un service.
fn backup(stack: &Stack, b: &Before) -> String {
    let service = b.service.as_deref().unwrap_or(&b.name);
    format!("{BACKUP}{}-{}:latest", slug(&stack.name), slug(service))
}
