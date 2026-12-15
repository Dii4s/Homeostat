//! Politiques de mise à jour (globale > groupe > hôte) et création des jobs.

use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, AppState};
use chrono::{Datelike, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use patchwarden_common::{is_excluded, JobKind, PackageSource, RebootPolicy, UpdateScope};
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

    pub fn job_kind(&self) -> JobKind {
        JobKind::Upgrade {
            scope: if self.update_scope == "security" { UpdateScope::Security } else { UpdateScope::All },
            reboot: match self.reboot.as_str() {
                "always" => RebootPolicy::Always,
                "if_required" => RebootPolicy::IfRequired,
                _ => RebootPolicy::Never,
            },
            exclusions: self.exclusion_list(),
            sources: self.source_list(),
            only: vec![],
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
        "INSERT INTO policies (scope, scope_id, mode, days, time, timezone, update_scope, reboot, exclusions, sources, scan_interval, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(scope, scope_id) DO UPDATE SET mode=excluded.mode, days=excluded.days, time=excluded.time,
           timezone=excluded.timezone, update_scope=excluded.update_scope, reboot=excluded.reboot,
           exclusions=excluded.exclusions, sources=excluded.sources, scan_interval=excluded.scan_interval,
           updated_at=excluded.updated_at",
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

/// Nombre de MAJ en attente pertinentes pour la politique (portée + exclusions + sources).
pub async fn relevant_pending(db: &Db, host_id: &str, p: &Policy) -> sqlx::Result<i64> {
    let rows: Vec<(String, String, String, i64, Option<String>)> =
        sqlx::query_as("SELECT update_id, name, source, security, kb FROM updates WHERE host_id = ?")
            .bind(host_id)
            .fetch_all(db)
            .await?;
    let ex = p.exclusion_list();
    let sources = p.source_list();
    Ok(rows
        .iter()
        .filter(|(id, name, source, security, kb)| {
            (p.update_scope != "security" || *security != 0)
                && (sources.is_empty() || sources.iter().any(|s| s.as_str() == source))
                && !is_excluded(id, &ex)
                && !is_excluded(name, &ex)
                && !kb.as_deref().map(|k| is_excluded(k, &ex)).unwrap_or(false)
        })
        .count() as i64)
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
    fn exclusions_parse() {
        assert_eq!(pol("1", "03:00").exclusion_list(), vec!["linux-image*", "KB5005565"]);
    }
}
