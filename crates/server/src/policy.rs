//! Politiques de mise à jour (globale > groupe > hôte) et création des jobs.

use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, AppState};
use chrono::{DateTime, Datelike, Duration, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use homeostat_common::{
    blocked_category, update_excluded, AvailableUpdate, BlockCategory, JobKind, PackageSource,
    RebootPolicy, UpdateScope,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Policy {
    pub scope: String,
    pub scope_id: String,
    /// manual | instant | scheduled
    pub mode: String,
    /// Jours ISO séparés par des virgules (1 = lundi … 7 = dimanche).
    pub days: String,
    /// HH:MM, heure locale du fuseau `timezone`.
    pub time: String,
    pub timezone: String,
    /// all | security
    pub update_scope: String,
    /// never | if_required | always
    pub reboot: String,
    /// Motifs séparés par des virgules ou des retours à la ligne.
    pub exclusions: String,
    /// Sources séparées par des virgules (vide = toutes).
    pub sources: String,
    /// Intervalle de scan des agents (minutes).
    pub scan_interval: i64,
    pub updated_at: String,
    /// Catégories bannies (`prerelease,drivers,…`).
    pub blocked: String,
    /// Durée de la fenêtre de maintenance (mode planifié) : un patch qui n'a pas pu
    /// démarrer dans ce délai (hôte éteint) est reporté au créneau suivant.
    pub window_minutes: i64,
    /// Nettoyage (`apt-get autoremove`) après un patch réussi.
    pub autoremove: bool,
    /// Mettre aussi à jour les conteneurs Docker (hosts où leur gestion est activée).
    pub containers: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyInput {
    pub mode: String,
    #[serde(default)]
    pub days: Vec<u8>,
    #[serde(default)]
    pub time: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub update_scope: Option<String>,
    #[serde(default)]
    pub reboot: Option<String>,
    #[serde(default)]
    pub exclusions: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub scan_interval: Option<i64>,
    /// Catégories bannies ; absent = « drivers » (valeur par défaut).
    #[serde(default)]
    pub blocked: Option<Vec<String>>,
    #[serde(default)]
    pub window_minutes: Option<i64>,
    #[serde(default)]
    pub autoremove: bool,
    #[serde(default)]
    pub containers: bool,
}

impl PolicyInput {
    pub fn validate(&self) -> ApiResult<()> {
        if !["manual", "instant", "scheduled"].contains(&self.mode.as_str()) {
            return Err(ApiError::bad("mode invalide (manual, instant, scheduled)"));
        }
        if let Some(t) = &self.time {
            NaiveTime::parse_from_str(t, "%H:%M")
                .map_err(|_| ApiError::bad("heure invalide (HH:MM)"))?;
        }
        if let Some(tz) = &self.timezone {
            tz.parse::<Tz>()
                .map_err(|_| ApiError::bad("fuseau horaire inconnu"))?;
        }
        if self.days.iter().any(|d| !(1..=7).contains(d)) {
            return Err(ApiError::bad("jours invalides (1..7)"));
        }
        if self.mode == "scheduled" && self.days.is_empty() {
            return Err(ApiError::bad("choisissez au moins un jour"));
        }
        if let Some(s) = &self.update_scope {
            if !["all", "security"].contains(&s.as_str()) {
                return Err(ApiError::bad("portée invalide"));
            }
        }
        if let Some(r) = &self.reboot {
            if !["never", "if_required", "always"].contains(&r.as_str()) {
                return Err(ApiError::bad("politique de redémarrage invalide"));
            }
        }
        for s in &self.sources {
            if !["apt", "windows_update", "winget"].contains(&s.as_str()) {
                return Err(ApiError::bad(format!("source inconnue: {s}")));
            }
        }
        for b in self.blocked.iter().flatten() {
            if BlockCategory::parse(b).is_none() {
                return Err(ApiError::bad(format!("catégorie inconnue: {b}")));
            }
        }
        if let Some(w) = self.window_minutes {
            if !(30..=1440).contains(&w) {
                return Err(ApiError::bad(
                    "fenêtre de maintenance entre 30 et 1440 minutes",
                ));
            }
        }
        if let Some(i) = self.scan_interval {
            if !(5..=10080).contains(&i) {
                return Err(ApiError::bad("intervalle de scan entre 5 et 10080 minutes"));
            }
        }
        Ok(())
    }
}

impl Policy {
    pub fn exclusion_list(&self) -> Vec<String> {
        self.exclusions
            .split([',', '\n', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn source_list(&self) -> Vec<PackageSource> {
        self.sources
            .split(',')
            .filter_map(|s| match s.trim() {
                "apt" => Some(PackageSource::Apt),
                "windows_update" => Some(PackageSource::WindowsUpdate),
                "winget" => Some(PackageSource::Winget),
                _ => None,
            })
            .collect()
    }

    pub fn day_list(&self) -> Vec<u32> {
        self.days
            .split(',')
            .filter_map(|d| d.trim().parse().ok())
            .collect()
    }

    pub fn blocked_list(&self) -> Vec<BlockCategory> {
        BlockCategory::parse_list(&self.blocked)
    }

    /// Job de patch selon la politique ; `host_bans` = motifs bannis sur l'hôte.
    pub fn job_kind(&self, host_bans: &[String]) -> JobKind {
        let mut exclusions = self.exclusion_list();
        exclusions.extend(host_bans.iter().cloned());
        JobKind::Upgrade {
            scope: if self.update_scope == "security" {
                UpdateScope::Security
            } else {
                UpdateScope::All
            },
            reboot: match self.reboot.as_str() {
                "always" => RebootPolicy::Always,
                "if_required" => RebootPolicy::IfRequired,
                _ => RebootPolicy::Never,
            },
            exclusions,
            sources: self.source_list(),
            only: vec![],
            blocked: self.blocked_list(),
            autoremove: self.autoremove,
            // Ajoutés au moment de remettre le job (`hooks::complete`).
            before: String::new(),
            after: String::new(),
        }
    }

    /// Créneau planifié courant (`YYYY-MM-DD HH:MM`, heure locale) si on est dans
    /// la fenêtre de déclenchement [heure, heure + `window_min`].
    pub fn current_slot(&self, now: chrono::DateTime<Utc>, window_min: i64) -> Option<String> {
        if self.mode != "scheduled" {
            return None;
        }
        let tz: Tz = self.timezone.parse().unwrap_or(chrono_tz::Europe::Paris);
        let local = now.with_timezone(&tz);
        let t = NaiveTime::parse_from_str(&self.time, "%H:%M").ok()?;
        if !self
            .day_list()
            .contains(&local.weekday().number_from_monday())
        {
            return None;
        }
        let start = tz
            .from_local_datetime(&local.date_naive().and_time(t))
            .earliest()?;
        // Comparaison à la seconde : `num_minutes()` arrondit vers zéro, et 45 s
        // AVANT le créneau donnaient 0 minute, donc un patch lancé en avance.
        if local < start {
            return None;
        }
        let diff = local.signed_duration_since(start).num_minutes();
        if diff <= window_min {
            Some(format!("{} {}", local.date_naive(), self.time))
        } else {
            None
        }
    }

    /// Prochaine exécution planifiée (pour affichage).
    pub fn next_run(&self, now: chrono::DateTime<Utc>) -> Option<chrono::DateTime<Utc>> {
        if self.mode != "scheduled" {
            return None;
        }
        next_slot(&self.day_list(), &self.time, &self.timezone, now)
    }
}

/// Prochain passage d'une heure locale (`HH:MM`), l'un de ces jours (1 = lundi).
pub fn next_slot(
    days: &[u32],
    time: &str,
    timezone: &str,
    now: chrono::DateTime<Utc>,
) -> Option<chrono::DateTime<Utc>> {
    let tz: Tz = timezone.parse().ok()?;
    let t = NaiveTime::parse_from_str(time, "%H:%M").ok()?;
    let local = now.with_timezone(&tz);
    for add in 0..8 {
        let d = local.date_naive() + chrono::Duration::days(add);
        if !days.contains(&d.weekday().number_from_monday()) {
            continue;
        }
        if let Some(dt) = tz.from_local_datetime(&d.and_time(t)).earliest() {
            if dt > local {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

pub async fn get(db: &Db, scope: &str, scope_id: &str) -> sqlx::Result<Option<Policy>> {
    sqlx::query_as::<_, Policy>("SELECT * FROM policies WHERE scope = ? AND scope_id = ?")
        .bind(scope)
        .bind(scope_id)
        .fetch_optional(db)
        .await
}

pub async fn upsert(db: &Db, scope: &str, scope_id: &str, p: &PolicyInput) -> ApiResult<Policy> {
    p.validate()?;
    let mut days = p.days.clone();
    days.sort();
    days.dedup();
    let days = if days.is_empty() {
        "1,2,3,4,5,6,7".to_string()
    } else {
        days.iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    sqlx::query(
        "INSERT INTO policies (scope, scope_id, mode, days, time, timezone, update_scope, reboot, exclusions, sources, scan_interval, updated_at, blocked, window_minutes, autoremove, containers)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(scope, scope_id) DO UPDATE SET mode=excluded.mode, days=excluded.days, time=excluded.time,
           timezone=excluded.timezone, update_scope=excluded.update_scope, reboot=excluded.reboot,
           exclusions=excluded.exclusions, sources=excluded.sources, scan_interval=excluded.scan_interval,
           updated_at=excluded.updated_at, blocked=excluded.blocked, window_minutes=excluded.window_minutes,
           autoremove=excluded.autoremove, containers=excluded.containers",
    )
    .bind(scope)
    .bind(scope_id)
    .bind(&p.mode)
    .bind(days)
    .bind(p.time.clone().unwrap_or_else(|| "03:00".into()))
    .bind(p.timezone.clone().unwrap_or_else(|| "Europe/Paris".into()))
    .bind(p.update_scope.clone().unwrap_or_else(|| "all".into()))
    .bind(p.reboot.clone().unwrap_or_else(|| "never".into()))
    .bind(p.exclusions.clone().unwrap_or_default())
    .bind(p.sources.join(","))
    .bind(p.scan_interval.unwrap_or(60))
    .bind(db::now())
    .bind(match &p.blocked {
        Some(v) => {
            let mut v: Vec<&str> = v.iter().filter_map(|b| BlockCategory::parse(b)).map(|c| c.as_str()).collect();
            v.sort();
            v.dedup();
            v.join(",")
        }
        None => "drivers".to_string(),
    })
    .bind(p.window_minutes.unwrap_or(120))
    .bind(p.autoremove)
    .bind(p.containers)
    .execute(db)
    .await?;
    get(db, scope, scope_id)
        .await?
        .ok_or_else(ApiError::not_found)
}

pub async fn delete(db: &Db, scope: &str, scope_id: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM policies WHERE scope = ? AND scope_id = ? AND scope <> 'global'")
        .bind(scope)
        .bind(scope_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Politique effective d'un hôte : hôte > groupe > globale.
pub async fn effective(db: &Db, host_id: &str, group_id: Option<i64>) -> sqlx::Result<Policy> {
    if let Some(p) = get(db, "host", host_id).await? {
        return Ok(p);
    }
    if let Some(g) = group_id {
        if let Some(p) = get(db, "group", &g.to_string()).await? {
            return Ok(p);
        }
    }
    Ok(get(db, "global", "0")
        .await?
        .expect("politique globale absente"))
}

/// Nombre de MAJ en attente pertinentes pour la politique (non bannies, portée, sources).
pub async fn relevant_pending(db: &Db, host_id: &str, p: &Policy) -> sqlx::Result<i64> {
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT source, security FROM updates WHERE host_id = ? AND banned IS NULL")
            .bind(host_id)
            .fetch_all(db)
            .await?;
    let sources = p.source_list();
    Ok(rows
        .iter()
        .filter(|(source, security)| {
            (p.update_scope != "security" || *security != 0)
                && (sources.is_empty() || sources.iter().any(|s| s.as_str() == source))
        })
        .count() as i64)
}

// ---------------------------------------------------------------------------
// Bannissements
// ---------------------------------------------------------------------------

/// Motifs bannis sur un hôte (en plus des exclusions de sa politique).
pub async fn host_bans(db: &Db, host_id: &str) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT pattern FROM host_bans WHERE host_id = ? ORDER BY pattern")
        .bind(host_id)
        .fetch_all(db)
        .await
}

/// Raison du bannissement d'une MAJ, ou `None` si elle est autorisée.
pub fn ban_reason(
    u: &AvailableUpdate,
    blocked: &[BlockCategory],
    exclusions: &[String],
    host_bans: &[String],
) -> Option<String> {
    if u.held {
        return Some("retenue sur la machine (apt-mark hold)".into());
    }
    if let Some(c) = blocked_category(u, blocked) {
        return Some(format!("catégorie : {}", c.label()));
    }
    if let Some(p) = update_excluded(u, host_bans) {
        return Some(format!("bannie sur ce host : {p}"));
    }
    update_excluded(u, exclusions).map(|p| format!("exclusion de la politique : {p}"))
}

type UpdateRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
);

/// Recalcule la colonne `updates.banned` d'un hôte (après inventaire, changement de
/// politique, de groupe ou de bannissement).
pub async fn refresh_banned(db: &Db, host_id: &str, group_id: Option<i64>) -> sqlx::Result<()> {
    let p = effective(db, host_id, group_id).await?;
    let (blocked, exclusions, bans) = (
        p.blocked_list(),
        p.exclusion_list(),
        host_bans(db, host_id).await?,
    );
    let rows: Vec<UpdateRow> = sqlx::query_as(
        "SELECT rowid, update_id, name, current_version, new_version, source, security, kb, origin, category, held
         FROM updates WHERE host_id = ?",
    )
    .bind(host_id)
    .fetch_all(db)
    .await?;
    let mut tx = crate::db::write(db).await?;
    for (rowid, id, name, cur, new, source, security, kb, origin, category, held) in rows {
        let u = AvailableUpdate {
            id,
            name,
            current_version: cur,
            new_version: new,
            source: serde_json::from_value(serde_json::Value::String(source))
                .unwrap_or(PackageSource::Apt),
            security: security != 0,
            kb,
            severity: None,
            origin,
            category,
            held: held != 0,
            ..Default::default()
        };
        sqlx::query("UPDATE updates SET banned = ? WHERE rowid = ?")
            .bind(ban_reason(&u, &blocked, &exclusions, &bans))
            .bind(rowid)
            .execute(&mut *tx)
            .await?;
    }
    crate::containers::refresh_banned(&mut tx, host_id, &exclusions, &bans).await?;
    tx.commit().await
}

/// Recalcule les bannissements de plusieurs hôtes : tous (`None`), ou ceux d'un groupe.
pub async fn refresh_banned_many(db: &Db, group: Option<i64>) -> sqlx::Result<()> {
    let hosts: Vec<(String, Option<i64>)> = match group {
        Some(g) => {
            sqlx::query_as("SELECT id, group_id FROM hosts WHERE group_id = ?")
                .bind(g)
                .fetch_all(db)
                .await?
        }
        None => {
            sqlx::query_as("SELECT id, group_id FROM hosts")
                .fetch_all(db)
                .await?
        }
    };
    for (id, gid) in hosts {
        refresh_banned(db, &id, gid).await?;
    }
    Ok(())
}

/// Crée un job et réveille l'agent. Refuse un doublon actif du même type.
pub async fn create_job(
    st: &AppState,
    host_id: &str,
    kind: &JobKind,
    trigger: &str,
    by: &str,
) -> ApiResult<i64> {
    create_job_until(st, host_id, kind, trigger, by, None, None).await
}

/// Crée un job qui ne sera plus lancé après `not_after` (fenêtre de maintenance), ni avant la
/// réussite du job `after_job`.
pub async fn create_job_until(
    st: &AppState,
    host_id: &str,
    kind: &JobKind,
    trigger: &str,
    by: &str,
    not_after: Option<chrono::DateTime<Utc>>,
    after_job: Option<i64>,
) -> ApiResult<i64> {
    let kind_str = kind.as_str();
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE host_id = ? AND kind = ? AND portainer_id IS NULL AND status IN ('queued','sent','running')",
    )
    .bind(host_id)
    .bind(kind_str)
    .fetch_one(&st.db)
    .await?;
    if active > 0 {
        return Err(ApiError::conflict(
            "un job de ce type est déjà en attente ou en cours pour cet hôte",
        ));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO jobs (host_id, kind, params, trigger, requested_by, created_at, not_after, after_job) VALUES (?,?,?,?,?,?,?,?) RETURNING id",
    )
    .bind(host_id)
    .bind(kind_str)
    .bind(serde_json::to_string(kind).unwrap())
    .bind(trigger)
    .bind(by)
    .bind(db::now())
    .bind(not_after.map(db::fmt))
    .bind(after_job)
    .fetch_one(&st.db)
    .await?;
    tracing::info!(
        job = id,
        host = host_id,
        kind = kind_str,
        trigger,
        by,
        "job créé"
    );
    st.wakeups.wake(host_id);
    Ok(id)
}

/// Jobs dont la fenêtre de maintenance est dépassée sans avoir démarré (hôte
/// éteint, agent arrêté) : annulés, le créneau suivant prendra le relais.
pub async fn expire_windows(
    db: &Db,
    host_id: Option<&str>,
    now: chrono::DateTime<Utc>,
) -> sqlx::Result<u64> {
    let r = sqlx::query(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?,
           error = 'fenêtre de maintenance dépassée avant le démarrage (hôte injoignable) : reporté au prochain créneau'
         WHERE status IN ('queued','sent') AND started_at IS NULL AND not_after IS NOT NULL AND not_after < ?
           AND (? IS NULL OR host_id = ?)",
    )
    .bind(db::fmt(now))
    .bind(db::fmt(now))
    .bind(host_id)
    .bind(host_id)
    .execute(db)
    .await?;
    Ok(r.rows_affected())
}

/// Jobs qui en attendaient un autre : annulés s'il n'a pas réussi, remis à leur agent sinon.
pub async fn settle_followers(st: &AppState) -> sqlx::Result<()> {
    let orphans: Vec<(i64, Option<String>)> = sqlx::query_as(
        "SELECT j.id, h.name FROM jobs j LEFT JOIN jobs f ON f.id = j.after_job LEFT JOIN hosts h ON h.id = f.host_id
         WHERE j.status = 'queued' AND j.after_job IS NOT NULL AND COALESCE(f.status, 'failed') IN ('failed','cancelled')",
    )
    .fetch_all(&st.db)
    .await?;
    for (id, first) in orphans {
        let error = format!(
            "non lancé : l'essai sur {} n'a pas réussi",
            first.as_deref().unwrap_or("?")
        );
        tracing::warn!(job = id, "{error}");
        sqlx::query("UPDATE jobs SET status = 'cancelled', finished_at = ?, error = ? WHERE id = ? AND status = 'queued'")
            .bind(db::now())
            .bind(error)
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    let ready: Vec<String> = sqlx::query_scalar(
        "SELECT j.host_id FROM jobs j JOIN jobs f ON f.id = j.after_job WHERE j.status = 'queued' AND f.status = 'success'",
    )
    .fetch_all(&st.db)
    .await?;
    for host in ready {
        st.wakeups.wake(&host);
    }
    Ok(())
}

pub const LOST: &str =
    "interrompu : la machine ou l'agent s'est arrêté brutalement et le job est perdu. À relancer";

#[derive(Debug, sqlx::FromRow)]
pub struct LostJob {
    pub id: i64,
    pub host_id: String,
    pub kind: String,
}

/// Jobs « en cours » que l'agent n'a plus (`known` : ceux qu'il annonce). La minute de marge
/// écarte une demande partie avant que l'agent ne reçoive le job.
pub async fn lost_jobs(
    db: &Db,
    host_id: &str,
    known: &[i64],
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<LostJob>> {
    let mut v: Vec<LostJob> = sqlx::query_as(
        "SELECT id, host_id, kind FROM jobs WHERE host_id = ? AND status = 'running' AND portainer_id IS NULL AND started_at < ?",
    )
    .bind(host_id)
    .bind(db::fmt(now - Duration::minutes(1)))
    .fetch_all(db)
    .await?;
    v.retain(|j| !known.contains(&j.id));
    Ok(v)
}

/// Remet en file les jobs remis à l'agent mais qu'il n'annonce pas : il a redémarré avant de
/// les commencer, ou n'a pas reçu la réponse. Remettre deux fois un job est sans danger, il ne
/// démarre qu'une fois (`job_start`) : quelques secondes de marge suffisent.
pub async fn requeue_unknown(
    db: &Db,
    host_id: &str,
    known: &[i64],
    now: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let sent: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM jobs WHERE host_id = ? AND status = 'sent' AND started_at IS NULL AND COALESCE(sent_at, created_at) < ?",
    )
    .bind(host_id)
    .bind(db::fmt(now - Duration::seconds(5)))
    .fetch_all(db)
    .await?;
    let mut n = 0;
    for id in sent.into_iter().filter(|id| !known.contains(id)) {
        n += sqlx::query("UPDATE jobs SET status = 'queued' WHERE id = ? AND status = 'sent'")
            .bind(id)
            .execute(db)
            .await?
            .rows_affected();
        tracing::info!(job = id, "job jamais commencé par l'agent : remis en file");
    }
    Ok(n)
}

/// Met en échec des jobs dont aucun résultat ne viendra, comme si l'agent l'avait annoncé.
/// Job en file que l'agent ne peut pas faire : clos avec la raison, et signalé.
pub async fn refuse(
    st: &AppState,
    host_id: &str,
    host: &str,
    id: i64,
    error: &str,
) -> sqlx::Result<()> {
    let kind: Option<String> = sqlx::query_scalar(
        "UPDATE jobs SET status = 'failed', finished_at = ?, error = ? WHERE id = ? AND status = 'queued' RETURNING kind",
    )
    .bind(db::now())
    .bind(error)
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    if let Some(kind) = kind {
        closed(st, host_id, host, id, &kind, error).await?;
    }
    Ok(())
}

/// Suites d'un échec sans résultat de l'agent : alerte, audit, notification.
async fn closed(
    st: &AppState,
    host_id: &str,
    host: &str,
    id: i64,
    kind: &str,
    error: &str,
) -> sqlx::Result<()> {
    crate::alerts::check_host(st, host_id).await;
    if kind != "scan" {
        let text = format!("job #{id} {kind} : {error}");
        db::audit(&st.db, "system", "job.failed", host, text).await;
        if !crate::maintenance::active(&st.db, host_id).await? {
            crate::notify::job_finished(st, host, id, kind, false, 0, Some(error));
        }
    }
    Ok(())
}

pub async fn close_lost(st: &AppState, jobs: Vec<LostJob>, error: &str) -> sqlx::Result<()> {
    for j in jobs {
        let done = sqlx::query(
            "UPDATE jobs SET status = 'failed', finished_at = ?, error = ? WHERE id = ? AND status = 'running'",
        )
        .bind(db::now())
        .bind(error)
        .bind(j.id)
        .execute(&st.db)
        .await?;
        if done.rows_affected() == 0 {
            continue; // résultat arrivé entre-temps
        }
        let host: String = sqlx::query_scalar("SELECT name FROM hosts WHERE id = ?")
            .bind(&j.host_id)
            .fetch_one(&st.db)
            .await?;
        tracing::warn!(host = %host, job = j.id, "job clos sans résultat : {error}");
        crate::live::flush(st).await?;
        closed(st, &j.host_id, &host, j.id, &j.kind, error).await?;
    }
    Ok(())
}

/// Annule un job en attente, ou abandonne un job en cours (agent arrêté, apt bloqué) :
/// il passe en échec et un nouveau patch redevient possible. Renvoie l'ancien statut.
pub async fn abandon_job(db: &Db, id: i64, by: &str) -> sqlx::Result<Option<String>> {
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(db)
        .await?;
    let Some(status) = status else {
        return Ok(None);
    };
    let (new, error) = match status.as_str() {
        "queued" | "sent" => ("cancelled", format!("annulé par {by}")),
        "running" => (
            "failed",
            format!("abandonné par {by} pendant l'exécution : état de l'hôte à vérifier"),
        ),
        _ => return Ok(None),
    };
    let r = sqlx::query(
        "UPDATE jobs SET status = ?, finished_at = ?, error = ? WHERE id = ? AND status = ?",
    )
    .bind(new)
    .bind(db::now())
    .bind(error)
    .bind(id)
    .bind(&status)
    .execute(db)
    .await?;
    Ok((r.rows_affected() == 1).then_some(status))
}

#[cfg(test)]
pub mod test_db {
    use crate::db::{self, Db};

    /// Base SQLite temporaire, migrations appliquées, avec un hôte « h1 ».
    pub async fn new(name: &str) -> Db {
        let dir =
            std::env::temp_dir().join(format!("homeostat-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = db::connect(&dir.join("t.db")).await.unwrap();
        sqlx::query("INSERT INTO hosts (id, name, os, status, created_at) VALUES ('h1', 'h1', 'debian', 'active', ?)")
            .bind(db::now())
            .execute(&db)
            .await
            .unwrap();
        db
    }

    pub async fn job(db: &Db, status: &str, trigger: &str, not_after: Option<String>) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO jobs (host_id, kind, params, trigger, status, created_at, not_after) VALUES ('h1','upgrade','{}',?,?,?,?) RETURNING id",
        )
        .bind(trigger)
        .bind(status)
        .bind(db::now())
        .bind(not_after)
        .fetch_one(db)
        .await
        .unwrap()
    }

    pub async fn status(db: &Db, id: i64) -> (String, Option<String>) {
        sqlx::query_as("SELECT status, error FROM jobs WHERE id = ?")
            .bind(id)
            .fetch_one(db)
            .await
            .unwrap()
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use chrono::Duration;

    /// Point 6 : un patch planifié non démarré dans sa fenêtre n'est jamais rejoué plus tard.
    #[tokio::test]
    async fn maintenance_window_expires() {
        let db = test_db::new("window").await;
        let now = Utc::now();
        let late = test_db::job(
            &db,
            "queued",
            "schedule",
            Some(db::fmt(now - Duration::minutes(1))),
        )
        .await;
        let sent = test_db::job(
            &db,
            "sent",
            "schedule",
            Some(db::fmt(now - Duration::hours(11))),
        )
        .await;
        let open = test_db::job(
            &db,
            "queued",
            "schedule",
            Some(db::fmt(now + Duration::minutes(30))),
        )
        .await;
        let manual = test_db::job(&db, "queued", "manual", None).await;
        assert_eq!(expire_windows(&db, Some("h1"), now).await.unwrap(), 2);
        let (st, err) = test_db::status(&db, late).await;
        assert_eq!(st, "cancelled");
        assert!(err.unwrap().contains("fenêtre de maintenance"));
        assert_eq!(test_db::status(&db, sent).await.0, "cancelled");
        assert_eq!(test_db::status(&db, open).await.0, "queued");
        assert_eq!(test_db::status(&db, manual).await.0, "queued");
    }

    /// Retour 5, point U : un job oublié par l'agent est repéré sans attendre le délai.
    #[tokio::test]
    async fn jobs_unknown_to_the_agent_are_lost() {
        let db = test_db::new("lost").await;
        let now = Utc::now();
        let start = |id: i64, secs: i64| {
            let at = db::fmt(now - Duration::seconds(secs));
            sqlx::query("UPDATE jobs SET started_at = ? WHERE id = ?")
                .bind(at)
                .bind(id)
                .execute(&db)
        };
        let old = test_db::job(&db, "running", "manual", None).await;
        let kept = test_db::job(&db, "running", "manual", None).await;
        let fresh = test_db::job(&db, "running", "manual", None).await;
        let queued = test_db::job(&db, "queued", "manual", None).await;
        start(old, 90).await.unwrap();
        start(kept, 90).await.unwrap();
        start(fresh, 5).await.unwrap();
        let lost = |known: Vec<i64>, host: &'static str| {
            let db = db.clone();
            async move {
                let v = lost_jobs(&db, host, &known, now).await.unwrap();
                v.iter().map(|j| j.id).collect::<Vec<_>>()
            }
        };
        assert_eq!(lost(vec![kept], "h1").await, [old]);
        assert_eq!(lost(vec![], "h1").await, [old, kept]);
        assert!(lost(vec![], "h2").await.is_empty());
        assert_eq!(test_db::status(&db, queued).await.0, "queued");
    }

    /// Retour 6, point V : un job remis à un agent qui a redémarré repart sans attendre 10 min.
    #[tokio::test]
    async fn sent_jobs_unknown_to_the_agent_go_back_to_the_queue() {
        let db = test_db::new("requeue").await;
        let now = Utc::now();
        let mut ids = vec![];
        for secs in [30, 30, 1] {
            let id = test_db::job(&db, "sent", "manual", None).await;
            sqlx::query("UPDATE jobs SET sent_at = ? WHERE id = ?")
                .bind(db::fmt(now - Duration::seconds(secs)))
                .bind(id)
                .execute(&db)
                .await
                .unwrap();
            ids.push(id);
        }
        // Perdu : remis en file. Annoncé par l'agent, ou tout juste remis : laissé.
        assert_eq!(requeue_unknown(&db, "h1", &[ids[1]], now).await.unwrap(), 1);
        let mut states = vec![];
        for id in ids {
            states.push(test_db::status(&db, id).await.0);
        }
        assert_eq!(states, ["queued", "sent", "sent"]);
    }

    /// Bug 4 : un job resté « running » peut être abandonné, puis un nouveau patch créé.
    #[tokio::test]
    async fn running_job_can_be_abandoned() {
        let db = test_db::new("abandon").await;
        let running = test_db::job(&db, "running", "manual", None).await;
        assert_eq!(
            abandon_job(&db, running, "alice").await.unwrap().as_deref(),
            Some("running")
        );
        let (st, err) = test_db::status(&db, running).await;
        assert_eq!(st, "failed");
        assert!(err.unwrap().contains("abandonné par alice"));
        // Déjà clos : rien à faire.
        assert!(abandon_job(&db, running, "alice").await.unwrap().is_none());
        let queued = test_db::job(&db, "queued", "manual", None).await;
        assert_eq!(
            abandon_job(&db, queued, "bob").await.unwrap().as_deref(),
            Some("queued")
        );
        assert_eq!(test_db::status(&db, queued).await.0, "cancelled");
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status IN ('queued','sent','running')",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(active, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(days: &str, time: &str) -> Policy {
        Policy {
            scope: "global".into(),
            scope_id: "0".into(),
            mode: "scheduled".into(),
            days: days.into(),
            time: time.into(),
            timezone: "Europe/Paris".into(),
            update_scope: "all".into(),
            reboot: "never".into(),
            exclusions: "linux-image*, KB5005565".into(),
            sources: "".into(),
            scan_interval: 60,
            updated_at: String::new(),
            blocked: "drivers,prerelease".into(),
            window_minutes: 120,
            autoremove: false,
            containers: false,
        }
    }

    #[test]
    fn slot_window() {
        // 2026-12-15 est un mardi ; 02:10 UTC = 03:10 Europe/Paris (hiver)
        let p = pol("2", "03:00");
        let now = Utc.with_ymd_and_hms(2026, 12, 15, 2, 10, 0).unwrap();
        assert_eq!(p.current_slot(now, 60).as_deref(), Some("2026-12-15 03:00"));
        let later = Utc.with_ymd_and_hms(2026, 12, 15, 4, 30, 0).unwrap();
        assert!(p.current_slot(later, 60).is_none());
        let p2 = pol("1", "03:00");
        assert!(p2.current_slot(now, 60).is_none());
    }

    /// Retour 2, point D : jamais avant l'heure (créneau 20:31, job créé à 20:30:15).
    #[test]
    fn slot_never_early() {
        let p = pol("2", "20:31");
        // 19:31 UTC = 20:31 Europe/Paris (hiver).
        let start = Utc.with_ymd_and_hms(2026, 12, 15, 19, 31, 0).unwrap();
        assert!(p
            .current_slot(start - chrono::Duration::seconds(1), 120)
            .is_none());
        assert!(p
            .current_slot(start - chrono::Duration::seconds(45), 120)
            .is_none());
        assert_eq!(
            p.current_slot(start, 120).as_deref(),
            Some("2026-12-15 20:31")
        );
        assert!(p
            .current_slot(start + chrono::Duration::minutes(120), 120)
            .is_some());
        assert!(p
            .current_slot(start + chrono::Duration::minutes(121), 120)
            .is_none());
    }

    #[test]
    fn next_run_is_future() {
        let p = pol("1,2,3,4,5", "03:00");
        let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
        let n = p.next_run(now).unwrap();
        assert_eq!(n, Utc.with_ymd_and_hms(2026, 12, 16, 2, 0, 0).unwrap());
    }

    #[test]
    fn bans() {
        let p = pol("1", "03:00");
        assert_eq!(
            p.blocked_list(),
            vec![BlockCategory::Drivers, BlockCategory::Prerelease]
        );
        let mut u = AvailableUpdate {
            id: "Mozilla.Firefox".into(),
            name: "Firefox".into(),
            current_version: Some("133.0".into()),
            new_version: Some("133.0.3".into()),
            source: PackageSource::Winget,
            security: false,
            kb: None,
            severity: None,
            origin: None,
            category: None,
            held: false,
            ..Default::default()
        };
        let (b, ex) = (p.blocked_list(), p.exclusion_list());
        assert_eq!(ban_reason(&u, &b, &ex, &[]), None);
        assert_eq!(
            ban_reason(&u, &b, &ex, &["mozilla.*".into()]).as_deref(),
            Some("bannie sur ce host : mozilla.*")
        );
        u.new_version = Some("134.0b2".into());
        assert_eq!(
            ban_reason(&u, &b, &ex, &[]).as_deref(),
            Some("catégorie : bêta / pré-version")
        );
        u.id = "linux-image-amd64".into();
        u.source = PackageSource::Apt;
        u.new_version = Some("6.12.48-1".into());
        u.current_version = Some("6.12.41-1".into());
        assert_eq!(
            ban_reason(&u, &b, &ex, &[]).as_deref(),
            Some("exclusion de la politique : linux-image*")
        );
        if let JobKind::Upgrade {
            exclusions,
            blocked,
            ..
        } = p.job_kind(&["KB1".into()])
        {
            assert!(
                exclusions.contains(&"KB1".to_string())
                    && exclusions.contains(&"linux-image*".to_string())
            );
            assert_eq!(blocked.len(), 2);
        }
    }

    #[test]
    fn exclusions_parse() {
        assert_eq!(
            pol("1", "03:00").exclusion_list(),
            vec!["linux-image*", "KB5005565"]
        );
    }
}
