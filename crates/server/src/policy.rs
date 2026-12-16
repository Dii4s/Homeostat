//! Politiques de mise à jour (globale > groupe > hôte) et création des jobs.

use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, AppState};
use chrono::{Datelike, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use homeostat_common::{blocked_category, update_excluded, AvailableUpdate, BlockCategory, JobKind, PackageSource, RebootPolicy, UpdateScope};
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
}

impl PolicyInput {
    pub fn validate(&self) -> ApiResult<()> {
        if !["manual", "instant", "scheduled"].contains(&self.mode.as_str()) {
            return Err(ApiError::bad("mode invalide (manual, instant, scheduled)"));
        }
        if let Some(t) = &self.time {
            NaiveTime::parse_from_str(t, "%H:%M").map_err(|_| ApiError::bad("heure invalide (HH:MM)"))?;
        }
        if let Some(tz) = &self.timezone {
            tz.parse::<Tz>().map_err(|_| ApiError::bad("fuseau horaire inconnu"))?;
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
        self.days.split(',').filter_map(|d| d.trim().parse().ok()).collect()
    }

    pub fn blocked_list(&self) -> Vec<BlockCategory> {
        BlockCategory::parse_list(&self.blocked)
    }

    /// Job de patch selon la politique ; `host_bans` = motifs bannis sur l'hôte.
    pub fn job_kind(&self, host_bans: &[String]) -> JobKind {
        let mut exclusions = self.exclusion_list();
        exclusions.extend(host_bans.iter().cloned());
        JobKind::Upgrade {
            scope: if self.update_scope == "security" { UpdateScope::Security } else { UpdateScope::All },
            reboot: match self.reboot.as_str() {
                "always" => RebootPolicy::Always,
                "if_required" => RebootPolicy::IfRequired,
                _ => RebootPolicy::Never,
            },
            exclusions,
            sources: self.source_list(),
            only: vec![],
            blocked: self.blocked_list(),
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
        if !self.day_list().contains(&local.weekday().number_from_monday()) {
            return None;
        }
        let start = tz.from_local_datetime(&local.date_naive().and_time(t)).earliest()?;
        let diff = local.signed_duration_since(start).num_minutes();
        if (0..=window_min).contains(&diff) {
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
        let tz: Tz = self.timezone.parse().ok()?;
        let t = NaiveTime::parse_from_str(&self.time, "%H:%M").ok()?;
        let days = self.day_list();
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
    let days = if days.is_empty() { "1,2,3,4,5,6,7".to_string() } else { days.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(",") };
    sqlx::query(
        "INSERT INTO policies (scope, scope_id, mode, days, time, timezone, update_scope, reboot, exclusions, sources, scan_interval, updated_at, blocked)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(scope, scope_id) DO UPDATE SET mode=excluded.mode, days=excluded.days, time=excluded.time,
           timezone=excluded.timezone, update_scope=excluded.update_scope, reboot=excluded.reboot,
           exclusions=excluded.exclusions, sources=excluded.sources, scan_interval=excluded.scan_interval,
           updated_at=excluded.updated_at, blocked=excluded.blocked",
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
    .execute(db)
    .await?;
    get(db, scope, scope_id).await?.ok_or_else(ApiError::not_found)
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
    Ok(get(db, "global", "0").await?.expect("politique globale absente"))
}

/// Nombre de MAJ en attente pertinentes pour la politique (non bannies, portée, sources).
pub async fn relevant_pending(db: &Db, host_id: &str, p: &Policy) -> sqlx::Result<i64> {
    let rows: Vec<(String, i64)> = sqlx::query_as("SELECT source, security FROM updates WHERE host_id = ? AND banned IS NULL")
        .bind(host_id)
        .fetch_all(db)
        .await?;
    let sources = p.source_list();
    Ok(rows
        .iter()
        .filter(|(source, security)| {
            (p.update_scope != "security" || *security != 0) && (sources.is_empty() || sources.iter().any(|s| s.as_str() == source))
        })
        .count() as i64)
}

// ---------------------------------------------------------------------------
// Bannissements
// ---------------------------------------------------------------------------

/// Motifs bannis sur un hôte (en plus des exclusions de sa politique).
pub async fn host_bans(db: &Db, host_id: &str) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT pattern FROM host_bans WHERE host_id = ? ORDER BY pattern").bind(host_id).fetch_all(db).await
}

/// Raison du bannissement d'une MAJ, ou `None` si elle est autorisée.
pub fn ban_reason(u: &AvailableUpdate, blocked: &[BlockCategory], exclusions: &[String], host_bans: &[String]) -> Option<String> {
    if let Some(c) = blocked_category(u, blocked) {
        return Some(format!("catégorie : {}", c.label()));
    }
    if let Some(p) = update_excluded(u, host_bans) {
        return Some(format!("bannie sur ce host : {p}"));
    }
    update_excluded(u, exclusions).map(|p| format!("exclusion de la politique : {p}"))
}

type UpdateRow = (i64, String, String, Option<String>, Option<String>, String, i64, Option<String>, Option<String>, Option<String>);

/// Recalcule la colonne `updates.banned` d'un hôte (après inventaire, changement de
/// politique, de groupe ou de bannissement).
pub async fn refresh_banned(db: &Db, host_id: &str, group_id: Option<i64>) -> sqlx::Result<()> {
    let p = effective(db, host_id, group_id).await?;
    let (blocked, exclusions, bans) = (p.blocked_list(), p.exclusion_list(), host_bans(db, host_id).await?);
    let rows: Vec<UpdateRow> = sqlx::query_as(
        "SELECT rowid, update_id, name, current_version, new_version, source, security, kb, origin, category
         FROM updates WHERE host_id = ?",
    )
    .bind(host_id)
    .fetch_all(db)
    .await?;
    let mut tx = db.begin().await?;
    for (rowid, id, name, cur, new, source, security, kb, origin, category) in rows {
        let u = AvailableUpdate {
            id,
            name,
            current_version: cur,
            new_version: new,
            source: serde_json::from_value(serde_json::Value::String(source)).unwrap_or(PackageSource::Apt),
            security: security != 0,
            kb,
            severity: None,
            origin,
            category,
        };
        sqlx::query("UPDATE updates SET banned = ? WHERE rowid = ?")
            .bind(ban_reason(&u, &blocked, &exclusions, &bans))
            .bind(rowid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// Recalcule les bannissements de plusieurs hôtes : tous (`None`), ou ceux d'un groupe.
pub async fn refresh_banned_many(db: &Db, group: Option<i64>) -> sqlx::Result<()> {
    let hosts: Vec<(String, Option<i64>)> = match group {
        Some(g) => sqlx::query_as("SELECT id, group_id FROM hosts WHERE group_id = ?").bind(g).fetch_all(db).await?,
        None => sqlx::query_as("SELECT id, group_id FROM hosts").fetch_all(db).await?,
    };
    for (id, gid) in hosts {
        refresh_banned(db, &id, gid).await?;
    }
    Ok(())
}

/// Crée un job et réveille l'agent. Refuse un doublon actif du même type.
pub async fn create_job(st: &AppState, host_id: &str, kind: &JobKind, trigger: &str, by: &str) -> ApiResult<i64> {
    let kind_str = match kind {
        JobKind::Scan => "scan",
        JobKind::Upgrade { .. } => "upgrade",
        JobKind::Reboot => "reboot",
    };
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE host_id = ? AND kind = ? AND status IN ('queued','sent','running')",
    )
    .bind(host_id)
    .bind(kind_str)
    .fetch_one(&st.db)
    .await?;
    if active > 0 {
        return Err(ApiError::conflict("un job de ce type est déjà en attente ou en cours pour cet hôte"));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO jobs (host_id, kind, params, trigger, requested_by, created_at) VALUES (?,?,?,?,?,?) RETURNING id",
    )
    .bind(host_id)
    .bind(kind_str)
    .bind(serde_json::to_string(kind).unwrap())
    .bind(trigger)
    .bind(by)
    .bind(db::now())
    .fetch_one(&st.db)
    .await?;
    tracing::info!(job = id, host = host_id, kind = kind_str, trigger, by, "job créé");
    st.wakeups.wake(host_id);
    Ok(id)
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
        assert_eq!(p.blocked_list(), vec![BlockCategory::Drivers, BlockCategory::Prerelease]);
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
        };
        let (b, ex) = (p.blocked_list(), p.exclusion_list());
        assert_eq!(ban_reason(&u, &b, &ex, &[]), None);
        assert_eq!(ban_reason(&u, &b, &ex, &["mozilla.*".into()]).as_deref(), Some("bannie sur ce host : mozilla.*"));
        u.new_version = Some("134.0b2".into());
        assert_eq!(ban_reason(&u, &b, &ex, &[]).as_deref(), Some("catégorie : bêta / pré-version"));
        u.id = "linux-image-amd64".into();
        u.source = PackageSource::Apt;
        u.new_version = Some("6.12.48-1".into());
        u.current_version = Some("6.12.41-1".into());
        assert_eq!(ban_reason(&u, &b, &ex, &[]).as_deref(), Some("exclusion de la politique : linux-image*"));
        if let JobKind::Upgrade { exclusions, blocked, .. } = p.job_kind(&["KB1".into()]) {
            assert!(exclusions.contains(&"KB1".to_string()) && exclusions.contains(&"linux-image*".to_string()));
            assert_eq!(blocked.len(), 2);
        }
    }

    #[test]
    fn exclusions_parse() {
        assert_eq!(pol("1", "03:00").exclusion_list(), vec!["linux-image*", "KB5005565"]);
    }
}
