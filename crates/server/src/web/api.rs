//! API REST de l'interface web (port 7272).

use super::auth::{random_token, CurrentUser};
use crate::access::{job_area, Area, Right};
use crate::agent_api::hash_token;
use crate::containers;
use crate::db;
use crate::logging;
use crate::policy::{self, Policy, PolicyInput};
use crate::scripts::{self, InstallCommands};
use crate::state::{ApiError, ApiResult, AppState, Shared};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration, Utc};
use homeostat_common::{older, JobKind, OsKind, RebootPolicy, UpdateScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Hôtes
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct HostRow {
    pub id: String,
    pub name: String,
    pub os: String,
    pub group_id: Option<i64>,
    pub group_name: Option<String>,
    pub group_color: Option<String>,
    pub status: String,
    pub notes: String,
    pub hostname: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub kernel: Option<String>,
    pub arch: Option<String>,
    pub ip_addresses: String,
    pub agent_version: Option<String>,
    /// L'agent sait se mettre à jour à la demande du serveur.
    pub self_update: bool,
    pub reboot_required: i64,
    pub warnings: String,
    pub update_error: Option<String>,
    pub update_error_since: Option<String>,
    /// JSON `[{mount, total_bytes, free_bytes}]`.
    pub disks: String,
    pub hardware: Option<String>,
    /// JSON : services en échec au dernier inventaire, sans ceux à ne pas signaler.
    pub failed_units: String,
    /// JSON : services dont l'échec n'est plus signalé.
    pub ignored_units: String,
    pub reboot_pending_since: Option<String>,
    pub reboot_job_id: Option<i64>,
    /// JSON : bilan du dernier redémarrage lancé par Homeostat.
    pub reboot_check: Option<String>,
    #[serde(skip)]
    pub reboot_late_notified: i64,
    /// Absence déjà constatée (et signalée).
    #[serde(skip)]
    pub offline_notified: i64,
    /// Démarrage de la machine, relevé au dernier inventaire.
    pub boot_time: Option<String>,
    pub enrolled_at: Option<String>,
    pub cert_expires_at: Option<String>,
    pub last_seen: Option<String>,
    pub last_inventory_at: Option<String>,
    pub created_at: String,
    pub enroll_expires_at: Option<String>,
    /// Mode maintenance en cours, jusqu'à cette date.
    pub maintenance_until: Option<String>,
    pub pending_updates: i64,
    pub security_updates: i64,
    pub banned_updates: i64,
    /// MAJ de paquets retenus sur la machine (apt-mark hold).
    pub held_updates: i64,
    pub package_count: i64,
    pub last_patch_id: Option<i64>,
    pub last_patch_status: Option<String>,
    pub last_patch_at: Option<String>,
    pub last_patch_error: Option<String>,
    pub active_jobs: i64,
    /// Gestion des conteneurs activée, et dernier état de Docker (JSON).
    pub docker: bool,
    pub docker_report: Option<String>,
    pub container_count: i64,
    pub pending_containers: i64,
    /// Conteneurs à l'arrêt après une mise à jour ratée.
    pub broken_containers: i64,
    /// `nom : raison` des conteneurs à recréer, un par ligne.
    pub container_faults: Option<String>,
    pub last_containers_id: Option<i64>,
    pub last_containers_status: Option<String>,
    pub last_containers_at: Option<String>,
    pub last_containers_error: Option<String>,
    /// MAJ qui corrigent une faille exploitée dans la nature.
    pub exploited_updates: i64,
    /// Services à vérifier après un patch, et dernière vérification.
    pub has_checks: bool,
    pub last_check_id: Option<i64>,
    pub last_check_status: Option<String>,
    pub last_check_at: Option<String>,
    pub last_check_error: Option<String>,
    /// Scripts et vérifications : absent si l'agent est trop ancien, `false` si la machine
    /// refuse les scripts.
    pub hooks: Option<bool>,
    #[serde(skip)]
    pub smart: Option<String>,
    #[serde(skip)]
    pub support_notified: String,
    /// Santé des disques physiques, avec le verdict de chacun.
    #[sqlx(skip)]
    pub disk_health: Option<Value>,
    /// Fin de support du système, s'il est connu.
    #[sqlx(skip)]
    pub support: Option<crate::support::Support>,
    #[sqlx(skip)]
    pub state: String,
    /// Agent plus ancien que le serveur.
    #[sqlx(skip)]
    pub agent_old: bool,
    /// Systèmes de fichiers sous le seuil d'espace libre.
    #[sqlx(skip)]
    pub disk_alerts: Vec<String>,
    /// Pas revenue dans le délai après un redémarrage.
    #[sqlx(skip)]
    pub reboot_late: bool,
    /// Docker attendu mais inutilisable.
    #[sqlx(skip)]
    pub docker_issue: Option<homeostat_common::DockerIssue>,
    /// Adresse par laquelle l'agent joint le serveur.
    pub via: Option<String>,
    /// Droits du compte connecté sur ce host, par rubrique.
    #[sqlx(skip)]
    pub rights: Value,
}

impl HostRow {
    fn smart_report(&self) -> Option<homeostat_common::smart::SmartReport> {
        serde_json::from_str(self.smart.as_deref()?).ok()
    }

    pub fn bad_disks(&self) -> Option<crate::smart::Bad> {
        crate::smart::bad(&self.smart_report()?)
    }

    /// La dernière vérification a échoué, et il y a toujours quelque chose à vérifier.
    pub fn check_failed(&self) -> bool {
        self.has_checks && self.last_check_status.as_deref() == Some("failed")
    }

    /// Ne garde que ce que le compte peut lire. `None` : host invisible pour lui.
    fn seen_by(mut self, u: &CurrentUser) -> Option<Self> {
        let a = &u.access;
        if a.on(Area::Hosts, self.group_id) < Right::Read {
            return None;
        }
        self.rights = a.rights_on(self.group_id);
        if a.on(Area::Patches, self.group_id) < Right::Read {
            self.pending_updates = 0;
            self.security_updates = 0;
            self.banned_updates = 0;
            self.held_updates = 0;
            self.exploited_updates = 0;
            self.last_check_id = None;
            self.last_check_status = None;
            self.last_check_at = None;
            self.last_check_error = None;
            self.last_patch_id = None;
            self.last_patch_status = None;
            self.last_patch_at = None;
            self.last_patch_error = None;
        }
        if a.on(Area::Containers, self.group_id) < Right::Read {
            self.docker = false;
            self.docker_report = None;
            self.docker_issue = None;
            self.container_count = 0;
            self.pending_containers = 0;
            self.broken_containers = 0;
            self.container_faults = None;
            self.last_containers_id = None;
            self.last_containers_status = None;
            self.last_containers_at = None;
            self.last_containers_error = None;
        }
        Some(self)
    }
}

const HOST_SELECT: &str = "
SELECT h.id, h.name, h.os, h.group_id, g.name AS group_name, g.color AS group_color, h.status, h.notes, h.hostname, h.os_name, h.os_version,
       h.kernel, h.arch, h.ip_addresses, h.agent_version, h.self_update, h.reboot_required, h.warnings, h.update_error, h.update_error_since,
       h.disks, h.hardware, h.failed_units, h.ignored_units, h.reboot_pending_since, h.reboot_job_id, h.reboot_check, h.reboot_late_notified, h.offline_notified, h.last_seen, h.last_inventory_at,
       h.boot_time, h.enrolled_at, h.cert_expires_at, h.via,
       h.created_at, h.enroll_expires_at, h.maintenance_until,
       (SELECT COUNT(*) FROM updates u WHERE u.host_id = h.id AND u.banned IS NULL) AS pending_updates,
       (SELECT COUNT(*) FROM updates u WHERE u.host_id = h.id AND u.banned IS NULL AND u.security = 1) AS security_updates,
       (SELECT COUNT(*) FROM updates u WHERE u.host_id = h.id AND u.banned IS NOT NULL AND u.held = 0) AS banned_updates,
       (SELECT COUNT(*) FROM updates u WHERE u.host_id = h.id AND u.held = 1) AS held_updates,
       (SELECT COUNT(*) FROM packages p WHERE p.host_id = h.id) AS package_count,
       (SELECT j.id FROM jobs j WHERE j.host_id = h.id AND j.kind = 'upgrade' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_patch_id,
       (SELECT j.status FROM jobs j WHERE j.host_id = h.id AND j.kind = 'upgrade' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_patch_status,
       (SELECT j.finished_at FROM jobs j WHERE j.host_id = h.id AND j.kind = 'upgrade' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_patch_at,
       (SELECT j.error FROM jobs j WHERE j.host_id = h.id AND j.kind = 'upgrade' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_patch_error,
       (SELECT COUNT(*) FROM jobs j WHERE j.host_id = h.id AND j.status IN ('queued','sent','running')) AS active_jobs,
       h.docker, h.docker_report,
       (SELECT COUNT(*) FROM containers c WHERE c.host_id = h.id) AS container_count,
       (SELECT COUNT(*) FROM containers c WHERE c.host_id = h.id AND c.state = 'available' AND c.banned IS NULL) AS pending_containers,
       (SELECT COUNT(*) FROM containers c WHERE c.host_id = h.id AND c.rejected IS NOT NULL AND c.running = 0) AS broken_containers,
       (SELECT GROUP_CONCAT(c.name || ' : ' || c.fault, char(10)) FROM containers c WHERE c.host_id = h.id AND c.fault IS NOT NULL) AS container_faults,
       (SELECT j.id FROM jobs j WHERE j.host_id = h.id AND j.kind = 'containers' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_containers_id,
       (SELECT j.status FROM jobs j WHERE j.host_id = h.id AND j.kind = 'containers' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_containers_status,
       (SELECT j.finished_at FROM jobs j WHERE j.host_id = h.id AND j.kind = 'containers' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_containers_at,
       (SELECT j.error FROM jobs j WHERE j.host_id = h.id AND j.kind = 'containers' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_containers_error,
       (SELECT COUNT(*) FROM updates u WHERE u.host_id = h.id AND u.banned IS NULL AND u.exploited = 1) AS exploited_updates,
       {HAS_CHECKS} AS has_checks,
       (SELECT j.id FROM jobs j WHERE j.host_id = h.id AND j.kind = 'check' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_check_id,
       (SELECT j.status FROM jobs j WHERE j.host_id = h.id AND j.kind = 'check' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_check_status,
       (SELECT j.finished_at FROM jobs j WHERE j.host_id = h.id AND j.kind = 'check' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_check_at,
       (SELECT j.error FROM jobs j WHERE j.host_id = h.id AND j.kind = 'check' AND j.status IN ('success','failed') ORDER BY j.id DESC LIMIT 1) AS last_check_error,
       h.hooks, h.smart, h.support_notified
FROM hosts h LEFT JOIN groups g ON g.id = h.group_id";

fn host_select() -> String {
    HOST_SELECT.replace("{HAS_CHECKS}", crate::hooks::HAS_CHECKS)
}

/// Host en ligne ? Tant que le serveur vient de démarrer, les agents n'ont pas encore rappelé :
/// l'état d'avant l'arrêt est gardé. Sinon la console et Zabbix annonceraient tout le parc
/// hors ligne.
fn reachable(silent: Option<i64>, uptime: i64, limit: i64, known_offline: bool) -> bool {
    silent.is_some_and(|s| s < limit || (uptime < limit && !known_offline))
}

fn compute_state(st: &AppState, h: &mut HostRow) {
    h.maintenance_until = h.maintenance_until.take().filter(|t| *t > db::now());
    h.agent_old = h.status == "active"
        && older(
            h.agent_version.as_deref().unwrap_or_default(),
            scripts::VERSION,
        );
    let disks: Vec<homeostat_common::DiskUsage> =
        serde_json::from_str(&h.disks).unwrap_or_default();
    h.disk_alerts = crate::health::disk_alerts(&st.cfg.agents, &h.os, &disks);
    let list = |s: &str| serde_json::from_str::<Vec<String>>(s).unwrap_or_default();
    h.failed_units = json!(crate::health::reported_units(
        &list(&h.failed_units),
        &list(&h.ignored_units)
    ))
    .to_string();
    h.disk_health = h.smart_report().map(|r| crate::smart::describe(&r));
    h.support = crate::support::of(
        &h.os,
        h.os_name.as_deref().unwrap_or_default(),
        h.os_version.as_deref().unwrap_or_default(),
        crate::support::today(),
    );
    h.reboot_late =
        h.reboot_pending_since.is_some() && h.reboot_late_notified == crate::health::LATE_ALERTED;
    h.docker_issue = h
        .docker_report
        .as_deref()
        .and_then(|r| serde_json::from_str::<homeostat_common::DockerReport>(r).ok())
        .and_then(|r| r.issue);
    let now = Utc::now();
    let online = reachable(
        h.last_seen
            .as_deref()
            .and_then(db::parse)
            .map(|t| (now - t).num_seconds()),
        (now - st.started_at).num_seconds(),
        st.cfg.agents.offline_after_secs,
        h.offline_notified != 0,
    );
    h.state = if h.status == "pending" {
        "pending".into()
    } else if !online {
        "offline".into()
    } else if h.last_patch_status.as_deref() == Some("failed")
        || h.update_error.is_some()
        || h.reboot_late
        || h.check_failed()
    {
        "error".into()
    } else {
        "online".into()
    };
}

pub async fn load_hosts(st: &AppState) -> sqlx::Result<Vec<HostRow>> {
    let mut rows: Vec<HostRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY h.name",
        host_select()
    )))
    .fetch_all(&st.db)
    .await?;
    rows.iter_mut().for_each(|h| compute_state(st, h));
    Ok(rows)
}

pub async fn load_host(st: &AppState, id: &str) -> ApiResult<HostRow> {
    let mut h: HostRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE h.id = ?",
        host_select()
    )))
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    compute_state(st, &mut h);
    Ok(h)
}

/// Hosts lisibles par ce compte.
async fn hosts_for(st: &AppState, u: &CurrentUser) -> sqlx::Result<Vec<HostRow>> {
    Ok(load_hosts(st)
        .await?
        .into_iter()
        .filter_map(|h| h.seen_by(u))
        .collect())
}

/// Host, si le compte a ce droit dessus.
pub async fn host_for(
    st: &AppState,
    u: &CurrentUser,
    id: &str,
    area: Area,
    want: Right,
) -> ApiResult<HostRow> {
    let h = load_host(st, id).await?;
    u.need_on(area, want, h.group_id)?;
    h.seen_by(u).ok_or_else(ApiError::not_found)
}

#[derive(Deserialize)]
pub struct HostFilter {
    search: Option<String>,
    os: Option<String>,
    group: Option<i64>,
    state: Option<String>,
}

pub async fn list_hosts(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(f): Query<HostFilter>,
) -> ApiResult<Json<Vec<HostRow>>> {
    let q = f.search.unwrap_or_default().to_lowercase();
    let rows = hosts_for(&st, &u)
        .await?
        .into_iter()
        .filter(|h| {
            (q.is_empty()
                || h.name.to_lowercase().contains(&q)
                || h.hostname
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || h.ip_addresses.contains(&q))
                && f.os
                    .as_deref()
                    .map(|o| o.is_empty() || h.os == o)
                    .unwrap_or(true)
                && f.group.map(|g| h.group_id == Some(g)).unwrap_or(true)
                && f.state
                    .as_deref()
                    .map(|s| s.is_empty() || h.state == s)
                    .unwrap_or(true)
        })
        .collect();
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct NewHost {
    name: String,
    os: String,
    group_id: Option<i64>,
    #[serde(default)]
    notes: String,
    /// Suivre et mettre à jour les conteneurs Docker de la machine (Debian).
    #[serde(default)]
    docker: bool,
}

#[derive(Serialize)]
pub struct EnrollInfo {
    token: String,
    expires_at: String,
    /// Une commande par adresse du serveur, le nom d'abord.
    commands: Vec<InstallCommands>,
}

async fn new_token(st: &AppState, host_id: &str) -> ApiResult<EnrollInfo> {
    let token = random_token(24);
    let expires = Utc::now() + Duration::hours(st.cfg.agents.enroll_token_hours);
    sqlx::query("UPDATE hosts SET enroll_token_hash = ?, enroll_expires_at = ? WHERE id = ?")
        .bind(hash_token(&token))
        .bind(db::fmt(expires))
        .bind(host_id)
        .execute(&st.db)
        .await?;
    Ok(EnrollInfo {
        commands: scripts::install_commands(st, &token).await?,
        token,
        expires_at: db::fmt(expires),
    })
}

fn valid_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad("nom invalide"));
    }
    Ok(name)
}

const DOCKER_DEBIAN_ONLY: &str = "conteneurs gérés uniquement sur les hosts Debian";

/// Ajouter ou ranger un host dans un groupe demande la modification de ce groupe ; sans
/// groupe, celle de tout le parc.
fn enough_for_group(u: &CurrentUser, group: Option<i64>) -> ApiResult<()> {
    if u.access.on(Area::Hosts, group) >= Right::Write {
        return Ok(());
    }
    u.need(Area::Hosts, Right::Write)?;
    Err(ApiError::bad(match group {
        None => "choisissez un groupe : vos droits ne couvrent pas les hosts sans groupe",
        Some(_) => "vos droits ne couvrent pas ce groupe",
    }))
}

pub async fn create_host(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(n): Json<NewHost>,
) -> ApiResult<Json<Value>> {
    enough_for_group(&u, n.group_id)?;
    let name = valid_name(&n.name)?;
    let os =
        OsKind::parse(&n.os).ok_or_else(|| ApiError::bad("OS invalide (debian ou windows)"))?;
    if n.docker {
        u.need_on(Area::Containers, Right::Write, n.group_id)?;
    }
    if n.docker && os != OsKind::Debian {
        return Err(ApiError::bad(DOCKER_DEBIAN_ONLY));
    }
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO hosts (id, name, os, group_id, notes, docker) VALUES (?,?,?,?,?,?)")
        .bind(&id)
        .bind(name)
        .bind(os.as_str())
        .bind(n.group_id)
        .bind(&n.notes)
        .bind(n.docker)
        .execute(&st.db)
        .await?;
    let enroll = new_token(&st, &id).await?;
    db::audit(
        &st.db,
        &u.username,
        "host.created",
        name,
        format!("os={}", os.as_str()),
    )
    .await;
    Ok(Json(
        json!({ "host": load_host(&st, &id).await?.seen_by(&u), "enroll": enroll }),
    ))
}

pub async fn get_host(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let h = host_for(&st, &u, &id, Area::Hosts, Right::Read).await?;
    let eff = policy::effective(&st.db, &h.id, h.group_id).await?;
    let late =
        h.status == "active" && inventory_late(h.last_inventory_at.as_deref(), eff.scan_interval);
    if u.access.on(Area::Policies, h.group_id) < Right::Read {
        return Ok(Json(
            json!({ "host": h, "policy": null, "inventory_late": late }),
        ));
    }
    let own = policy::get(&st.db, "host", &h.id).await?;
    let inherited_from = if own.is_some() {
        "host"
    } else if eff.scope == "group" {
        "group"
    } else {
        "global"
    };
    let next = eff.next_run(Utc::now()).map(db::fmt);
    Ok(Json(json!({
        "host": h,
        "policy": eff,
        "policy_source": inherited_from,
        "next_run": next,
        "inventory_late": late,
    })))
}

/// Inventaire plus vieux que le rythme prévu, avec de quoi laisser un scan se terminer.
fn inventory_late(last: Option<&str>, interval: i64) -> bool {
    let margin = (interval / 4).max(30);
    last.and_then(db::parse)
        .is_some_and(|t| t < Utc::now() - Duration::minutes(interval + margin))
}

/// Champ présent, même à `null` : `Some(None)`. Sans cela, serde confond « retirer du groupe »
/// et « ne pas changer ».
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Deserialize)]
pub struct HostPatch {
    name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    group_id: Option<Option<i64>>,
    notes: Option<String>,
    docker: Option<bool>,
}

pub async fn update_host(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Json(p): Json<HostPatch>,
) -> ApiResult<Json<HostRow>> {
    let h = host_for(&st, &u, &id, Area::Hosts, Right::Read).await?;
    if p.name.is_some() || p.group_id.is_some() || p.notes.is_some() {
        u.need_on(Area::Hosts, Right::Write, h.group_id)?;
    }
    if p.docker.is_some() {
        u.need_on(Area::Containers, Right::Write, h.group_id)?;
    }
    if let Some(g) = p.group_id {
        enough_for_group(&u, g)?;
    }
    if p.docker == Some(true) && h.os != "debian" {
        return Err(ApiError::bad(DOCKER_DEBIAN_ONLY));
    }
    let mut details = String::new();
    let name = p.name.as_deref().map(valid_name).transpose()?;
    if let Some(n) = name.filter(|n| *n != h.name) {
        details = format!("renommé en {n}");
        sqlx::query("UPDATE hosts SET name = ? WHERE id = ?")
            .bind(n)
            .bind(&id)
            .execute(&st.db)
            .await?;
    }
    if let Some(g) = p.group_id {
        sqlx::query("UPDATE hosts SET group_id = ? WHERE id = ?")
            .bind(g)
            .bind(&id)
            .execute(&st.db)
            .await?;
    }
    if let Some(n) = &p.notes {
        sqlx::query("UPDATE hosts SET notes = ? WHERE id = ?")
            .bind(n)
            .bind(&id)
            .execute(&st.db)
            .await?;
    }
    if let Some(on) = p.docker {
        if containers::set_enabled(&st.db, &id, on).await? {
            details = if on {
                "gestion des conteneurs activée"
            } else {
                "gestion des conteneurs désactivée"
            }
            .into();
            if on && h.status == "active" {
                // Un scan déjà en attente convient aussi.
                let _ = policy::create_job(&st, &id, &JobKind::Scan, "system", &u.username).await;
            }
        }
    }
    db::audit(&st.db, &u.username, "host.updated", &h.name, details).await;
    let h = load_host(&st, &id).await?;
    // Changement de groupe = autre politique héritée.
    policy::refresh_banned(&st.db, &id, h.group_id).await?;
    crate::alerts::check_host(&st, &id).await;
    load_host(&st, &id)
        .await?
        .seen_by(&u)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

#[derive(Deserialize)]
pub struct MoveReq {
    host_ids: Vec<String>,
    /// Absent ou `null` : sans groupe.
    group_id: Option<i64>,
}

/// Range plusieurs hosts dans un groupe. Mêmes droits, host par host, que depuis leur fiche.
pub async fn move_hosts(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(m): Json<MoveReq>,
) -> ApiResult<Json<Value>> {
    enough_for_group(&u, m.group_id)?;
    let to: Option<String> = match m.group_id {
        None => None,
        Some(g) => Some(
            sqlx::query_scalar("SELECT name FROM groups WHERE id = ?")
                .bind(g)
                .fetch_optional(&st.db)
                .await?
                .ok_or_else(ApiError::not_found)?,
        ),
    };
    let (mut moved, mut skipped) = (vec![], vec![]);
    for h in hosts_for(&st, &u).await? {
        if !m.host_ids.contains(&h.id) || h.group_id == m.group_id {
            continue;
        }
        if u.access.on(Area::Hosts, h.group_id) < Right::Write {
            skipped.push(json!({"host": h.name, "reason": "hors de vos droits"}));
            continue;
        }
        sqlx::query("UPDATE hosts SET group_id = ? WHERE id = ?")
            .bind(m.group_id)
            .bind(&h.id)
            .execute(&st.db)
            .await?;
        // Changement de groupe = autre politique héritée.
        policy::refresh_banned(&st.db, &h.id, m.group_id).await?;
        crate::alerts::check_host(&st, &h.id).await;
        db::audit(
            &st.db,
            &u.username,
            "host.moved",
            &h.name,
            format!(
                "{} → {}",
                h.group_name.as_deref().unwrap_or("sans groupe"),
                to.as_deref().unwrap_or("sans groupe")
            ),
        )
        .await;
        moved.push(h.name);
    }
    Ok(Json(json!({ "moved": moved, "skipped": skipped })))
}

#[derive(Deserialize)]
pub struct UnitReq {
    unit: String,
    ignored: bool,
}

/// Ne plus signaler l'échec d'un service sur ce host, ou le signaler de nouveau.
pub async fn ignore_unit(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Json(r): Json<UnitReq>,
) -> ApiResult<StatusCode> {
    let h = host_for(&st, &u, &id, Area::Alerts, Right::Write).await?;
    let unit = r.unit.trim();
    if unit.is_empty() || unit.len() > 256 {
        return Err(ApiError::bad("service invalide"));
    }
    let mut list: Vec<String> = serde_json::from_str(&h.ignored_units).unwrap_or_default();
    list.retain(|x| !x.eq_ignore_ascii_case(unit));
    if r.ignored {
        list.push(unit.into());
        list.sort_unstable();
    }
    if list.len() > 100 {
        return Err(ApiError::bad("100 services ignorés au plus"));
    }
    sqlx::query("UPDATE hosts SET ignored_units = ? WHERE id = ?")
        .bind(json!(list).to_string())
        .bind(&id)
        .execute(&st.db)
        .await?;
    db::audit(
        &st.db,
        &u.username,
        if r.ignored {
            "host.unit_ignored"
        } else {
            "host.unit_watched"
        },
        &h.name,
        unit,
    )
    .await;
    crate::alerts::check_host(&st, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_host(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let h = host_for(&st, &u, &id, Area::Hosts, Right::Write).await?;
    sqlx::query("DELETE FROM policies WHERE scope = 'host' AND scope_id = ?")
        .bind(&id)
        .execute(&st.db)
        .await?;
    crate::hooks::remove(&st.db, "host", &id).await?;
    sqlx::query("DELETE FROM hosts WHERE id = ?")
        .bind(&id)
        .execute(&st.db)
        .await?;
    db::audit(
        &st.db,
        &u.username,
        "host.deleted",
        &h.name,
        "certificat agent révoqué",
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn regen_token(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<EnrollInfo>> {
    let h = host_for(&st, &u, &id, Area::Hosts, Right::Write).await?;
    let info = new_token(&st, &id).await?;
    db::audit(
        &st.db,
        &u.username,
        "host.token",
        &h.name,
        "nouveau jeton d'enrôlement",
    )
    .await;
    Ok(Json(info))
}

#[derive(Deserialize)]
pub struct SearchQ {
    search: Option<String>,
    source: Option<String>,
}

pub async fn host_packages(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Query(q): Query<SearchQ>,
) -> ApiResult<Json<Value>> {
    host_for(&st, &u, &id, Area::Hosts, Right::Read).await?;
    let like = format!("%{}%", q.search.unwrap_or_default());
    let rows: Vec<(String, String, String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT name, version, source, publisher, arch, user_name FROM packages WHERE host_id = ? AND name LIKE ?
         AND (? = '' OR source = ?) ORDER BY name LIMIT 5000",
    )
    .bind(&id)
    .bind(&like)
    .bind(q.source.clone().unwrap_or_default())
    .bind(q.source.unwrap_or_default())
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(name, version, source, publisher, arch, user)| {
            json!({"name": name, "version": version, "source": source, "publisher": publisher, "arch": arch, "user": user})
        })
        .collect::<Vec<_>>())))
}

#[derive(sqlx::FromRow)]
struct HostUpdateRow {
    update_id: String,
    name: String,
    current_version: Option<String>,
    new_version: Option<String>,
    source: String,
    security: bool,
    kb: Option<String>,
    severity: Option<String>,
    origin: Option<String>,
    category: Option<String>,
    banned: Option<String>,
    held: bool,
    repo: Option<String>,
    cves: String,
}

pub async fn host_updates(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    host_for(&st, &u, &id, Area::Patches, Right::Read).await?;
    let rows: Vec<HostUpdateRow> = sqlx::query_as(
        "SELECT update_id, name, current_version, new_version, source, security, kb, severity, origin, category, banned, held, repo, cves
         FROM updates WHERE host_id = ? ORDER BY held, banned IS NOT NULL, exploited DESC, security DESC, name",
    )
    .bind(&id)
    .fetch_all(&st.db)
    .await?;
    let list = rows.into_iter().map(|r| {
        let u = homeostat_common::AvailableUpdate {
            id: r.update_id,
            name: r.name,
            current_version: r.current_version,
            new_version: r.new_version,
            source: serde_json::from_value(json!(r.source)).unwrap_or_default(),
            kb: r.kb,
            origin: r.origin,
            category: r.category,
            ..Default::default()
        };
        let cats: Vec<Value> = homeostat_common::update_categories(&u)
            .into_iter()
            .map(|c| json!({"id": c.as_str(), "label": c.label()}))
            .collect();
        let cves: Value = serde_json::from_str(&r.cves).unwrap_or(json!([]));
        json!({
            "id": u.id, "name": u.name, "current_version": u.current_version, "new_version": u.new_version,
            "source": r.source, "security": r.security, "kb": u.kb, "severity": r.severity,
            "origin": u.origin, "repo": r.repo, "cves": cves, "categories": cats, "banned": r.banned,
            "held": r.held
        })
    });
    Ok(Json(list.collect()))
}

/// Dépôts apt de la machine. `null` : agent trop ancien, ou Windows.
pub async fn host_repos(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    host_for(&st, &u, &id, Area::Patches, Right::Read).await?;
    let repos: Option<String> = sqlx::query_scalar("SELECT repos FROM hosts WHERE id = ?")
        .bind(&id)
        .fetch_one(&st.db)
        .await?;
    Ok(Json(
        repos
            .and_then(|r| serde_json::from_str(&r).ok())
            .unwrap_or(Value::Null),
    ))
}

pub async fn host_containers(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<ContainerRow>>> {
    host_for(&st, &u, &id, Area::Containers, Right::Read).await?;
    let rows = sqlx::query_as(
        "SELECT name, image, project, service, running, version, state, current, latest, note, banned, fault,
                rejected IS NOT NULL AS rejected
         FROM containers WHERE host_id = ? ORDER BY project IS NULL, project, name",
    )
    .bind(&id)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct ContainerRow {
    name: String,
    image: String,
    project: Option<String>,
    service: Option<String>,
    running: bool,
    version: Option<String>,
    state: String,
    current: Option<String>,
    latest: Option<String>,
    note: Option<String>,
    banned: Option<String>,
    fault: Option<String>,
    /// Cette version n'a pas démarré : elle n'est plus proposée automatiquement.
    rejected: bool,
}

// ---------------------------------------------------------------------------
// Bannissements par host
// ---------------------------------------------------------------------------

pub async fn list_bans(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let h = host_for(&st, &u, &id, Area::Hosts, Right::Read).await?;
    if [Area::Policies, Area::Patches, Area::Containers]
        .into_iter()
        .all(|a| u.access.on(a, h.group_id) < Right::Read)
    {
        return Err(ApiError::forbidden());
    }
    let rows: Vec<(i64, String, String, String, String)> =
        sqlx::query_as("SELECT id, pattern, note, created_by, created_at FROM host_bans WHERE host_id = ? ORDER BY pattern")
            .bind(&id)
            .fetch_all(&st.db)
            .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(bid, pattern, note, by, at)| json!({"id": bid, "pattern": pattern, "note": note, "created_by": by, "created_at": at}))
        .collect::<Vec<_>>())))
}

#[derive(Deserialize)]
pub struct BanReq {
    pattern: String,
    #[serde(default)]
    note: String,
}

pub async fn add_ban(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Json(b): Json<BanReq>,
) -> ApiResult<StatusCode> {
    let h = host_for(&st, &u, &id, Area::Policies, Right::Write).await?;
    let pattern = b.pattern.trim();
    if pattern.is_empty() || pattern.chars().count() > 200 || pattern.contains([',', ';', '\n']) {
        return Err(ApiError::bad(
            "motif invalide (nom, Id ou KB ; « * » en fin accepté ; 200 caractères max.)",
        ));
    }
    if pattern == "*" || pattern.replace(' ', "").eq_ignore_ascii_case("docker:*") {
        return Err(ApiError::bad(
            "« * » bannirait tout : passez plutôt la politique du host en mode manuel",
        ));
    }
    sqlx::query("INSERT INTO host_bans (host_id, pattern, note, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING")
        .bind(&id)
        .bind(pattern)
        .bind(b.note.chars().take(300).collect::<String>())
        .bind(&u.username)
        .bind(db::now())
        .execute(&st.db)
        .await?;
    policy::refresh_banned(&st.db, &id, h.group_id).await?;
    db::audit(
        &st.db,
        &u.username,
        "host.ban",
        &h.name,
        format!("motif={pattern}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_ban(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((id, ban)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let h = host_for(&st, &u, &id, Area::Policies, Right::Write).await?;
    let pattern: Option<String> =
        sqlx::query_scalar("DELETE FROM host_bans WHERE id = ? AND host_id = ? RETURNING pattern")
            .bind(ban)
            .bind(&id)
            .fetch_optional(&st.db)
            .await?;
    let pattern = pattern.ok_or_else(ApiError::not_found)?;
    policy::refresh_banned(&st.db, &id, h.group_id).await?;
    db::audit(
        &st.db,
        &u.username,
        "host.unban",
        &h.name,
        format!("motif={pattern}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ActionReq {
    action: String,
    scope: Option<String>,
    reboot: Option<String>,
    #[serde(default)]
    only: Vec<String>,
    /// Réparation : `false` = aperçu, `true` = application de l'aperçu `from_job`.
    #[serde(default)]
    apply: bool,
    from_job: Option<i64>,
}

/// Droit demandé par une action. Un scan sert aux patchs comme aux conteneurs.
fn check_action(u: &CurrentUser, action: &str, group: Option<i64>) -> ApiResult<()> {
    if action == "scan" && u.access.on(Area::Containers, group) == Right::Write {
        return u.need_on(Area::Containers, Right::Write, group);
    }
    u.need_on(job_area(action), Right::Write, group)
}

async fn build_kind(
    st: &AppState,
    host_id: &str,
    group_id: Option<i64>,
    a: &ActionReq,
) -> ApiResult<JobKind> {
    Ok(match a.action.as_str() {
        "scan" => JobKind::Scan,
        "agent" => scripts::agent_job(st, host_id).await?,
        "check" => crate::hooks::check_job(&st.db, host_id).await?,
        "disk_tools" => {
            let missing: bool = sqlx::query_scalar(
                "SELECT COALESCE(json_extract(smart, '$.tool_missing'), 0) FROM hosts WHERE id = ?",
            )
            .bind(host_id)
            .fetch_one(&st.db)
            .await?;
            if !missing {
                return Err(ApiError::bad(
                    "smartmontools : seulement pour une machine Debian physique qui ne l'a pas",
                ));
            }
            JobKind::DiskTools
        }
        "containers" => containers::manual(st, host_id, group_id, &a.only).await?,
        "reboot" => JobKind::Reboot,
        "upgrade" => {
            let p = policy::effective(&st.db, host_id, group_id).await?;
            let bans = policy::host_bans(&st.db, host_id).await?;
            let JobKind::Upgrade {
                scope,
                reboot,
                exclusions,
                sources,
                blocked,
                autoremove,
                before,
                after,
                ..
            } = p.job_kind(&bans)
            else {
                unreachable!()
            };
            JobKind::Upgrade {
                scope: match a.scope.as_deref() {
                    Some("security") => UpdateScope::Security,
                    Some("all") => UpdateScope::All,
                    _ => scope,
                },
                reboot: match a.reboot.as_deref() {
                    Some("never") => RebootPolicy::Never,
                    Some("if_required") => RebootPolicy::IfRequired,
                    Some("always") => RebootPolicy::Always,
                    _ => reboot,
                },
                // Une sélection explicite passe outre la portée et les sources, jamais les
                // bannissements (catégories, exclusions, bans du host).
                exclusions,
                sources: if a.only.is_empty() { sources } else { vec![] },
                only: a.only.clone(),
                blocked,
                autoremove,
                before,
                after,
            }
        }
        "repair" if !a.apply => JobKind::Repair {
            apply: false,
            allow_remove: vec![],
        },
        "repair" => {
            // On n'applique qu'un aperçu réussi de CE host ; les suppressions autorisées
            // sont celles de l'aperçu, lues en base (jamais fournies par le navigateur).
            let from = a.from_job.ok_or_else(|| {
                ApiError::bad("from_job requis : appliquez un aperçu de réparation")
            })?;
            let row: Option<(String, String, String, String)> = sqlx::query_as(
                "SELECT kind, status, params, removed FROM jobs WHERE id = ? AND host_id = ?",
            )
            .bind(from)
            .bind(host_id)
            .fetch_optional(&st.db)
            .await?;
            let Some((kind, status, params, removed)) = row else {
                return Err(ApiError::not_found());
            };
            let preview = matches!(
                serde_json::from_str::<JobKind>(&params),
                Ok(JobKind::Repair { apply: false, .. })
            );
            if kind != "repair" || !preview || status != "success" {
                return Err(ApiError::bad(
                    "ce job n'est pas un aperçu de réparation réussi",
                ));
            }
            JobKind::Repair {
                apply: true,
                allow_remove: serde_json::from_str(&removed).unwrap_or_default(),
            }
        }
        _ => return Err(ApiError::bad(
            "action inconnue (scan, upgrade, reboot, repair, containers, agent, check, disk_tools)",
        )),
    })
}

pub async fn host_action(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Json(a): Json<ActionReq>,
) -> ApiResult<Json<Value>> {
    let h = load_host(&st, &id).await?;
    check_action(&u, &a.action, h.group_id)?;
    if h.status != "active" {
        return Err(ApiError::bad("l'agent n'est pas encore enrôlé"));
    }
    if a.action == "repair" && h.os != "debian" {
        return Err(ApiError::bad("réparation disponible uniquement sur Debian"));
    }
    let kind = build_kind(&st, &id, h.group_id, &a).await?;
    let job = policy::create_job(&st, &id, &kind, "manual", &u.username).await?;
    db::audit(
        &st.db,
        &u.username,
        &format!("job.{}", a.action),
        &h.name,
        format!("job #{job}"),
    )
    .await;
    Ok(Json(json!({ "job_id": job })))
}

#[derive(Deserialize)]
pub struct BulkReq {
    #[serde(default)]
    host_ids: Vec<String>,
    group_id: Option<i64>,
    #[serde(flatten)]
    action: ActionReq,
}

pub async fn bulk_action(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(b): Json<BulkReq>,
) -> ApiResult<Json<Value>> {
    let hosts = hosts_for(&st, &u).await?;
    let mut targets: Vec<&HostRow> = hosts
        .iter()
        .filter(|h| h.status == "active")
        .filter(|h| {
            b.host_ids.contains(&h.id) || (b.group_id.is_some() && h.group_id == b.group_id)
        })
        .collect();
    let mut created = vec![];
    let mut jobs: Vec<i64> = vec![];
    let mut skipped = vec![];
    for h in hosts.iter().filter(|h| h.status != "active") {
        if b.host_ids.contains(&h.id) {
            skipped.push(json!({"host": h.name, "reason": "agent pas encore enrôlé"}));
        }
    }
    if b.action.action == "repair" {
        return Err(ApiError::bad(
            "la réparation se lance host par host, après aperçu",
        ));
    }
    // Agent : un host d'essai par système, de préférence en ligne ; les autres attendent sa réussite.
    let trial = b.action.action == "agent";
    let mut first: HashMap<&str, i64> = HashMap::new();
    if trial {
        targets.sort_by_key(|h| h.state == "offline");
    }
    for h in targets {
        if let Err(e) = check_action(&u, &b.action.action, h.group_id) {
            skipped.push(json!({"host": h.name, "reason": e.1}));
            continue;
        }
        let kind = match build_kind(&st, &h.id, h.group_id, &b.action).await {
            Ok(k) => k,
            Err(e) => {
                skipped.push(json!({"host": h.name, "reason": e.1}));
                continue;
            }
        };
        let after = first.get(h.os.as_str()).copied();
        match policy::create_job_until(&st, &h.id, &kind, "manual", &u.username, None, after).await
        {
            Ok(j) => {
                if trial {
                    first.entry(&h.os).or_insert(j);
                }
                created.push(json!({"host": h.name, "job_id": j}));
                jobs.push(j);
            }
            Err(e) => skipped.push(json!({"host": h.name, "reason": e.1})),
        }
    }
    db::audit(
        &st.db,
        &u.username,
        &format!("bulk.{}", b.action.action),
        "",
        format!("{} job(s)", created.len()),
    )
    .await;
    // Un seul host n'est pas un lot.
    let batch = jobs.first().copied().filter(|_| jobs.len() > 1);
    if let Some(first) = batch {
        sqlx::query("UPDATE jobs SET batch = ? WHERE id IN (SELECT value FROM json_each(?))")
            .bind(first)
            .bind(json!(jobs).to_string())
            .execute(&st.db)
            .await?;
    }
    Ok(Json(
        json!({ "created": created, "skipped": skipped, "batch": batch }),
    ))
}

// ---------------------------------------------------------------------------
// Politiques
// ---------------------------------------------------------------------------

/// Droit sur une politique : celui du groupe ou du host visé, ou de tout le parc.
async fn check_policy(
    st: &AppState,
    u: &CurrentUser,
    scope: &str,
    id: &str,
    want: Right,
) -> ApiResult<()> {
    match scope {
        "host" => {
            let h = load_host(st, id).await?;
            u.need_on(Area::Policies, want, h.group_id)
        }
        "group" => {
            let g: Option<i64> = sqlx::query_scalar("SELECT id FROM groups WHERE id = ?")
                .bind(id)
                .fetch_optional(&st.db)
                .await?;
            u.need_on(
                Area::Policies,
                want,
                Some(g.ok_or_else(ApiError::not_found)?),
            )
        }
        // La politique globale se lit partout : tous les hosts en héritent.
        "global" if want == Right::Read => u.need(Area::Policies, want),
        "global" => u.need_everywhere(Area::Policies, want),
        _ => Err(ApiError::bad("portée invalide")),
    }
}

pub async fn get_policy(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
) -> ApiResult<Json<Option<Policy>>> {
    check_policy(&st, &u, &scope, &id, Right::Read).await?;
    let id = if scope == "global" { "0".into() } else { id };
    Ok(Json(policy::get(&st.db, &scope, &id).await?))
}

pub async fn put_policy(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
    Json(p): Json<PolicyInput>,
) -> ApiResult<Json<Policy>> {
    check_policy(&st, &u, &scope, &id, Right::Write).await?;
    let id = if scope == "global" { "0".into() } else { id };
    let saved = policy::upsert(&st.db, &scope, &id, &p).await?;
    db::audit(
        &st.db,
        &u.username,
        "policy.updated",
        &format!("{scope}:{id}"),
        format!(
            "mode={} jours={} heure={} portée={} reboot={} bannies={}",
            saved.mode, saved.days, saved.time, saved.update_scope, saved.reboot, saved.blocked
        ),
    )
    .await;
    refresh_for_scope(&st, &scope, &id).await?;
    Ok(Json(saved))
}

/// Recalcule les MAJ bannies des hôtes concernés par une politique.
async fn refresh_for_scope(st: &AppState, scope: &str, id: &str) -> ApiResult<()> {
    match scope {
        "host" => {
            let g: Option<Option<i64>> =
                sqlx::query_scalar("SELECT group_id FROM hosts WHERE id = ?")
                    .bind(id)
                    .fetch_optional(&st.db)
                    .await?;
            if let Some(g) = g {
                policy::refresh_banned(&st.db, id, g).await?;
            }
        }
        "group" => policy::refresh_banned_many(&st.db, id.parse().ok()).await?,
        _ => policy::refresh_banned_many(&st.db, None).await?,
    }
    Ok(())
}

pub async fn delete_policy(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    check_policy(&st, &u, &scope, &id, Right::Write).await?;
    if scope == "global" {
        return Err(ApiError::bad(
            "la politique globale ne peut pas être supprimée",
        ));
    }
    policy::delete(&st.db, &scope, &id).await?;
    db::audit(
        &st.db,
        &u.username,
        "policy.deleted",
        &format!("{scope}:{id}"),
        "retour à l'héritage",
    )
    .await;
    refresh_for_scope(&st, &scope, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_policies(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Policies, Right::Read)?;
    let rows: Vec<Policy> = sqlx::query_as("SELECT * FROM policies ORDER BY scope, scope_id")
        .fetch_all(&st.db)
        .await?;
    let now = Utc::now();
    let mut out = vec![];
    for p in rows {
        match check_policy(&st, &u, &p.scope, &p.scope_id, Right::Read).await {
            Err(e) if [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&e.0) => continue,
            r => r?,
        }
        let label: Option<(String, String)> = match p.scope.as_str() {
            "group" => {
                sqlx::query_as("SELECT name, color FROM groups WHERE id = ?")
                    .bind(&p.scope_id)
                    .fetch_optional(&st.db)
                    .await?
            }
            "host" => {
                sqlx::query_as("SELECT name, '' FROM hosts WHERE id = ?")
                    .bind(&p.scope_id)
                    .fetch_optional(&st.db)
                    .await?
            }
            _ => Some(("Globale".into(), String::new())),
        };
        let (label, color) = label.unzip();
        out.push(json!({ "policy": p, "label": label, "color": color, "next_run": p.next_run(now).map(db::fmt) }));
    }
    Ok(Json(json!(out)))
}

// ---------------------------------------------------------------------------
// Groupes
// ---------------------------------------------------------------------------

pub async fn list_groups(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, String, String, i64, Option<String>)> = sqlx::query_as(
        "SELECT g.id, g.name, g.description, g.color, (SELECT COUNT(*) FROM hosts h WHERE h.group_id = g.id),
                (SELECT p.mode FROM policies p WHERE p.scope = 'group' AND p.scope_id = CAST(g.id AS TEXT))
         FROM groups g ORDER BY g.name",
    )
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .filter(|g| u.access.on(Area::Hosts, Some(g.0)) >= Right::Read)
        .map(|(id, name, desc, color, n, mode)| {
            let mode = mode.filter(|_| u.access.on(Area::Policies, Some(id)) >= Right::Read);
            json!({"id": id, "name": name, "description": desc, "color": color, "host_count": n, "policy_mode": mode, "rights": u.access.rights_on(Some(id))})
        })
        .collect::<Vec<_>>())))
}

/// Couleurs proposées pour un groupe (`style.css`, `.group-…`). À part elles, un code `#RRGGBB`.
const GROUP_COLORS: [(&str, &str); 10] = [
    ("gray", "gris"),
    ("blue", "bleu"),
    ("green", "vert"),
    ("orange", "orange"),
    ("red", "rouge"),
    ("violet", "violet"),
    ("yellow", "jaune"),
    ("turquoise", "turquoise"),
    ("pink", "rose"),
    ("brown", "marron"),
];

/// `#` et six chiffres hexadécimaux, rien d'autre : la valeur entre dans le style de la page.
fn hex_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Deserialize)]
pub struct GroupReq {
    name: String,
    #[serde(default)]
    description: String,
    /// Absente : inchangée. Vide : aucune.
    color: Option<String>,
}

impl GroupReq {
    /// Nom, et détail pour l'audit si une couleur est donnée.
    fn check(&self) -> ApiResult<(&str, String)> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ApiError::bad("nom requis"));
        }
        let details = match self.color.as_deref() {
            None => String::new(),
            Some("") => "sans couleur".into(),
            Some(c) => match GROUP_COLORS.iter().find(|(k, _)| *k == c) {
                Some((_, label)) => format!("couleur : {label}"),
                None if hex_color(c) => format!("couleur : {c}"),
                None => {
                    return Err(ApiError::bad(
                        "couleur inconnue : un nom proposé, ou un code comme #FF0000",
                    ))
                }
            },
        };
        Ok((name, details))
    }
}

pub async fn create_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(g): Json<GroupReq>,
) -> ApiResult<Json<Value>> {
    u.need_everywhere(Area::Hosts, Right::Write)?;
    let (name, details) = g.check()?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO groups (name, description, color) VALUES (?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(&g.description)
    .bind(g.color.as_deref().unwrap_or_default())
    .fetch_one(&st.db)
    .await?;
    db::audit(&st.db, &u.username, "group.created", name, details).await;
    Ok(Json(json!({ "id": id })))
}

pub async fn update_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(g): Json<GroupReq>,
) -> ApiResult<StatusCode> {
    u.need_on(Area::Hosts, Right::Write, Some(id))?;
    let (name, details) = g.check()?;
    let r = sqlx::query(
        "UPDATE groups SET name = ?, description = ?, color = COALESCE(?, color) WHERE id = ?",
    )
    .bind(name)
    .bind(&g.description)
    .bind(&g.color)
    .bind(id)
    .execute(&st.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    db::audit(&st.db, &u.username, "group.updated", name, details).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    // Ses hosts repassent sans groupe, et les droits donnés sur lui disparaissent.
    u.need_everywhere(Area::Hosts, Right::Write)?;
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM groups WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    sqlx::query("DELETE FROM policies WHERE scope = 'group' AND scope_id = ?")
        .bind(id.to_string())
        .execute(&st.db)
        .await?;
    crate::hooks::remove(&st.db, "group", &id.to_string()).await?;
    sqlx::query("DELETE FROM groups WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(&st.db, &u.username, "group.deleted", &name, "").await;
    policy::refresh_banned_many(&st.db, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct JobFilter {
    host: Option<String>,
    status: Option<String>,
    kind: Option<String>,
    limit: Option<i64>,
}

/// Hosts dont les jobs sont lisibles : `(patchs, conteneurs)`.
pub async fn readable_jobs(st: &AppState, u: &CurrentUser) -> sqlx::Result<(String, String)> {
    Ok((
        u.readable(&st.db, Area::Patches).await?,
        u.readable(&st.db, Area::Containers).await?,
    ))
}

/// Droit sur un job, d'après son type et son host.
/// Renvoie le groupe du host.
pub async fn check_job(
    st: &AppState,
    u: &CurrentUser,
    id: i64,
    want: Right,
) -> ApiResult<Option<i64>> {
    let row: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT j.kind, h.group_id FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.id = ?",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    let (kind, group) = row.ok_or_else(ApiError::not_found)?;
    u.need_on(job_area(&kind), want, group)?;
    Ok(group)
}

pub async fn list_jobs(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(f): Query<JobFilter>,
) -> ApiResult<Json<Value>> {
    let (patches, containers) = readable_jobs(&st, &u).await?;
    // En cours d'abord. Un lot entamé par la limite est complété : ses comptes restent justes.
    let rows: Vec<(i64, String, String, String, String, String, String, String, Option<String>, Option<String>, i64, i64, Option<String>, Option<i64>)> =
        sqlx::query_as(
            "WITH seen AS (
               SELECT * FROM jobs j
               WHERE j.host_id IN (SELECT value FROM json_each(CASE WHEN j.kind = 'containers' THEN ?1 ELSE ?2 END))
                 AND (?3 = '' OR j.host_id = ?3) AND (?4 = '' OR j.status = ?4) AND (?5 = '' OR j.kind = ?5)),
             first AS (
               SELECT id, batch FROM seen ORDER BY status IN ('queued','sent','running') DESC, id DESC LIMIT ?6)
             SELECT j.id, j.host_id, h.name, j.kind, j.trigger, j.requested_by, j.status, j.created_at, j.started_at,
                    j.finished_at, j.applied_count, j.failed_count, j.error, j.batch
             FROM seen j JOIN hosts h ON h.id = j.host_id
             WHERE j.id IN (SELECT id FROM first) OR j.batch IN (SELECT batch FROM first)
             ORDER BY j.status IN ('queued','sent','running') DESC, j.id DESC",
        )
        .bind(containers)
        .bind(patches)
        .bind(f.host.unwrap_or_default())
        .bind(f.status.unwrap_or_default())
        .bind(f.kind.unwrap_or_default())
        .bind(f.limit.unwrap_or(200).clamp(1, 2000))
        .fetch_all(&st.db)
        .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({
            "id": r.0, "host_id": r.1, "host_name": r.2, "kind": r.3, "trigger": r.4, "requested_by": r.5,
            "status": r.6, "created_at": r.7, "started_at": r.8, "finished_at": r.9,
            "applied_count": r.10, "failed_count": r.11, "error": r.12, "batch": r.13,
            "progress": progress(&st, r.0)
        }))
        .collect::<Vec<_>>())))
}

/// Avancement d'un job suivi en direct : `[installées, total]`.
fn progress(st: &AppState, id: i64) -> Option<(usize, usize)> {
    st.live
        .read(id, |l| (l.done, l.total))
        .filter(|(_, total)| *total > 0)
}

pub async fn get_job(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let group = check_job(&st, &u, id, Right::Read).await?;
    type JobDetail = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
        Option<String>,
    );
    let r: Option<JobDetail> = sqlx::query_as(
        "SELECT j.id, j.host_id, h.name, j.kind, j.params, j.trigger, j.requested_by, j.status, j.created_at, j.started_at,
                j.finished_at, j.applied, j.output, j.error
         FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.id = ?",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    let r = r.ok_or_else(ApiError::not_found)?;
    let (not_after, removed, os, steps, agent_version, portainer): (Option<String>, String, String, String, Option<String>, bool) =
        sqlx::query_as("SELECT j.not_after, j.removed, h.os, j.steps, h.agent_version, j.portainer_id IS NOT NULL FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.id = ?")
            .bind(id)
            .fetch_one(&st.db)
            .await?;
    // Host d'essai dont ce job attend la réussite.
    let after: Option<Value> = sqlx::query_as::<_, (i64, String)>(
        "SELECT f.id, h.name FROM jobs j JOIN jobs f ON f.id = j.after_job JOIN hosts h ON h.id = f.host_id
         WHERE j.id = ? AND j.status = 'queued'",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .map(|(id, host)| json!({ "id": id, "host": host }));
    let h = load_host(&st, &r.1).await?;
    let check = h
        .reboot_check
        .as_deref()
        .and_then(|c| serde_json::from_str::<Value>(c).ok())
        .filter(|c| c["job_id"] == json!(id));
    // Suite du redémarrage lancé par ce job.
    let reboot = if h.reboot_job_id == Some(id) && h.reboot_pending_since.is_some() {
        json!({ "state": if h.reboot_late { "late" } else { "pending" }, "since": h.reboot_pending_since })
    } else if let Some(c) = check {
        json!({ "state": "done", "minutes": c["minutes"], "failed_units": c["failed_units"], "new_failed_units": c["new_failed_units"] })
    } else {
        Value::Null
    };
    Ok(Json(json!({
        "rights": u.access.rights_on(group),
        "id": r.0, "host_id": r.1, "host_name": r.2, "kind": r.3,
        "params": serde_json::from_str::<Value>(&r.4).unwrap_or(Value::Null),
        "trigger": r.5, "requested_by": r.6, "status": r.7, "created_at": r.8, "started_at": r.9, "finished_at": r.10,
        "applied": serde_json::from_str::<Value>(&r.11).unwrap_or(Value::Null), "output": r.12, "error": r.13,
        "not_after": not_after, "removed": serde_json::from_str::<Value>(&removed).unwrap_or(Value::Null), "host_os": os,
        "after": after,
        "steps": serde_json::from_str::<Value>(&steps).unwrap_or(Value::Null), "reboot": reboot, "portainer": portainer, "agent_version": agent_version
    })))
}

pub async fn cancel_job(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    check_job(&st, &u, id, Right::Write).await?;
    let mine: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE id = ? AND portainer_id IS NOT NULL AND status = 'running')",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    if mine {
        // Le serveur mène lui-même ce job à son terme, retour en arrière compris.
        return Err(ApiError::conflict(
            "ce redéploiement se termine seul : l'interrompre laisserait la stack à moitié déployée",
        ));
    }
    match policy::abandon_job(&st.db, id, &u.username)
        .await?
        .as_deref()
    {
        None => Err(ApiError::conflict("job déjà terminé ou inconnu")),
        Some("running") => {
            db::audit(
                &st.db,
                &u.username,
                "job.abandoned",
                &format!("#{id}"),
                "job en cours abandonné",
            )
            .await;
            crate::live::flush(&st).await?;
            let host: Option<String> = sqlx::query_scalar("SELECT host_id FROM jobs WHERE id = ?")
                .bind(id)
                .fetch_optional(&st.db)
                .await?;
            if let Some(h) = host {
                crate::alerts::check_host(&st, &h).await;
            }
            Ok(StatusCode::NO_CONTENT)
        }
        Some(_) => {
            db::audit(&st.db, &u.username, "job.cancelled", &format!("#{id}"), "").await;
            Ok(StatusCode::NO_CONTENT)
        }
    }
}

// ---------------------------------------------------------------------------
// Tableau de bord
// ---------------------------------------------------------------------------

/// « Debian 13 », « Windows 11 », « Server 2022 » : assez court pour un graphique.
fn system_label(os: &str, os_name: Option<&str>) -> String {
    let name = os_name.unwrap_or("").trim();
    if name.is_empty() {
        return if os == "windows" { "Windows" } else { "Debian" }.into();
    }
    let name = name
        .replace("GNU/Linux", "")
        .replace("Microsoft ", "")
        .replace("Windows Server", "Server");
    let words: Vec<&str> = name
        .split_whitespace()
        .take_while(|w| !w.starts_with('('))
        .collect();
    // On garde le nom jusqu'à la version : la suite (édition) n'aide pas à compter le parc.
    let end = words
        .iter()
        .position(|w| w.starts_with(|c: char| c.is_ascii_digit()))
        .map_or(words.len(), |i| i + 1);
    words[..end].join(" ")
}

pub async fn dashboard(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let hosts = hosts_for(&st, &u).await?;
    let (patches, containers) = readable_jobs(&st, &u).await?;
    let count = |s: &str| hosts.iter().filter(|h| h.state == s).count();
    let since30 = db::fmt(Utc::now() - Duration::days(30));
    let since7 = db::fmt(Utc::now() - Duration::days(7));
    let since14 = db::fmt(Utc::now() - Duration::days(14));
    let applied_30d: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(applied_count),0) FROM jobs WHERE host_id IN (SELECT value FROM json_each(CASE WHEN kind = 'containers' THEN ? ELSE ? END)) AND finished_at > ?")
            .bind(&containers)
            .bind(&patches)
            .bind(&since30)
            .fetch_one(&st.db)
            .await?;
    let applied_total: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(applied_count),0) FROM jobs WHERE host_id IN (SELECT value FROM json_each(CASE WHEN kind = 'containers' THEN ? ELSE ? END))")
            .bind(&containers)
            .bind(&patches)
        .fetch_one(&st.db)
        .await?;
    let jobs_failed_7d: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE host_id IN (SELECT value FROM json_each(CASE WHEN kind = 'containers' THEN ? ELSE ? END)) AND status = 'failed' AND finished_at > ?")
            .bind(&containers)
            .bind(&patches)
            .bind(&since7)
            .fetch_one(&st.db)
            .await?;
    let patch_jobs_30d: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE host_id IN (SELECT value FROM json_each(?)) AND kind = 'upgrade' AND status = 'success' AND finished_at > ?")
        .bind(&patches)
        .bind(&since30)
        .fetch_one(&st.db)
        .await?;
    let daily: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT substr(finished_at, 1, 10) AS d, COALESCE(SUM(applied_count),0), SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END)
         FROM jobs WHERE host_id IN (SELECT value FROM json_each(CASE WHEN kind = 'containers' THEN ? ELSE ? END)) AND finished_at > ? GROUP BY d ORDER BY d",
    )
    .bind(&containers)
    .bind(&patches)
    .bind(&since14)
    .fetch_all(&st.db)
    .await?;
    let recent: Vec<(i64, String, String, String, String, String, i64, Option<String>)> = sqlx::query_as(
        "SELECT j.id, h.name, j.kind, j.trigger, j.status, COALESCE(j.finished_at, j.created_at), j.applied_count, j.error
         FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.host_id IN (SELECT value FROM json_each(CASE WHEN j.kind = 'containers' THEN ? ELSE ? END))
           AND j.kind <> 'scan' ORDER BY j.id DESC LIMIT 10",
    )
    .bind(&containers)
    .bind(&patches)
    .fetch_all(&st.db)
    .await?;

    let patches_failed_30d: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE host_id IN (SELECT value FROM json_each(?)) AND kind = 'upgrade' AND status = 'failed' AND finished_at > ?")
        .bind(&patches)
        .bind(&since30)
        .fetch_one(&st.db)
        .await?;
    // L'historique compte tout le parc : réservé aux comptes qui le voient en entier.
    let history: Vec<(String, i64, i64)> = if u.access.everywhere(Area::Patches) >= Right::Read {
        sqlx::query_as("SELECT day, pending, security FROM fleet_daily WHERE day > ? ORDER BY day")
            .bind(&since30[..10])
            .fetch_all(&st.db)
            .await?
    } else {
        vec![]
    };
    // Répartition des systèmes ; un host jamais inventorié n'a que sa famille.
    let mut systems: std::collections::BTreeMap<String, i64> = Default::default();
    for h in &hosts {
        *systems
            .entry(system_label(&h.os, h.os_name.as_deref()))
            .or_default() += 1;
    }
    let mut systems: Vec<(String, i64)> = systems.into_iter().collect();
    systems.sort_by_key(|(_, n)| std::cmp::Reverse(*n));

    let mut top: Vec<&HostRow> = hosts.iter().filter(|h| h.pending_updates > 0).collect();
    top.sort_by_key(|h| std::cmp::Reverse(h.pending_updates));
    let top_hosts: Vec<Value> = top
        .into_iter()
        .take(8)
        .map(|h| json!({"id": h.id, "name": h.name, "os": h.os, "pending": h.pending_updates, "security": h.security_updates}))
        .collect();
    let mut by_os = serde_json::Map::new();
    for h in &hosts {
        let e = by_os.entry(h.os.clone()).or_insert(json!(0));
        *e = json!(e.as_i64().unwrap_or(0) + 1);
    }
    Ok(Json(json!({
        "hosts_total": hosts.len(),
        "hosts_up_to_date": hosts.iter().filter(|h| h.state == "online" && h.pending_updates == 0).count(),
        "hosts_to_patch": hosts.iter().filter(|h| h.state == "online" && h.pending_updates > 0).count(),
        "hosts_with_security": hosts.iter().filter(|h| h.security_updates > 0).count(),
        "reboot_hosts": hosts.iter().filter(|h| h.reboot_required != 0).map(|h| &h.name).collect::<Vec<_>>(),
        "patches_failed_30d": patches_failed_30d,
        "systems": systems,
        "history": history,
        "hosts_online": count("online") + count("error"),
        "hosts_offline": count("offline"),
        "hosts_pending": count("pending"),
        "hosts_error": count("error"),
        "hosts_disk_low": hosts.iter().filter(|h| !h.disk_alerts.is_empty()).count(),
        "hosts_with_updates": hosts.iter().filter(|h| h.pending_updates > 0).count(),
        "hosts_reboot_required": hosts.iter().filter(|h| h.reboot_required != 0).count(),
        "updates_pending": hosts.iter().map(|h| h.pending_updates).sum::<i64>(),
        "containers_pending": hosts.iter().map(|h| h.pending_containers).sum::<i64>(),
        "updates_security": hosts.iter().map(|h| h.security_updates).sum::<i64>(),
        "updates_applied_30d": applied_30d,
        "updates_applied_total": applied_total,
        "patch_jobs_30d": patch_jobs_30d,
        "jobs_failed_7d": jobs_failed_7d,
        "by_os": by_os,
        "daily": daily.into_iter().map(|(d, a, f)| json!({"date": d, "applied": a, "failed": f})).collect::<Vec<_>>(),
        "recent_jobs": recent.into_iter().map(|r| json!({
            "id": r.0, "host_name": r.1, "kind": r.2, "trigger": r.3, "status": r.4, "at": r.5, "applied_count": r.6, "error": r.7,
            "progress": progress(&st, r.0)
        })).collect::<Vec<_>>(),
        "error_hosts": hosts.iter().filter(|h| h.state == "error").map(|h| json!({
            "id": h.id, "name": h.name, "error": h.last_patch_error, "at": h.last_patch_at
        })).collect::<Vec<_>>(),
        "top_hosts": top_hosts,
    })))
}

// ---------------------------------------------------------------------------
// Logiciels (inventaire transverse)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SoftwareQ {
    q: Option<String>,
    name: Option<String>,
    source: Option<String>,
}

pub async fn software(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(q): Query<SoftwareQ>,
) -> ApiResult<Json<Value>> {
    let ids = u.readable(&st.db, Area::Hosts).await?;
    if let Some(name) = q.name {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT h.id, h.name, h.os, p.version FROM packages p JOIN hosts h ON h.id = p.host_id
             WHERE p.host_id IN (SELECT value FROM json_each(?)) AND p.name = ? AND (? = '' OR p.source = ?) ORDER BY h.name",
        )
        .bind(&ids)
        .bind(&name)
        .bind(q.source.clone().unwrap_or_default())
        .bind(q.source.unwrap_or_default())
        .fetch_all(&st.db)
        .await?;
        return Ok(Json(json!(rows
            .into_iter()
            .map(|r| json!({"host_id": r.0, "host_name": r.1, "os": r.2, "version": r.3}))
            .collect::<Vec<_>>())));
    }
    let like = format!("%{}%", q.q.unwrap_or_default());
    let rows: Vec<(String, String, i64, String)> = sqlx::query_as(
        "SELECT name, source, COUNT(DISTINCT host_id) AS n, GROUP_CONCAT(DISTINCT version) FROM packages
         WHERE host_id IN (SELECT value FROM json_each(?)) AND name LIKE ? GROUP BY name, source ORDER BY n DESC, name LIMIT 300",
    )
    .bind(&ids)
    .bind(&like)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"name": r.0, "source": r.1, "hosts": r.2, "versions": r.3}))
        .collect::<Vec<_>>())))
}

// ---------------------------------------------------------------------------
// Journaux / audit / paramètres
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LimitQ {
    limit: Option<i64>,
    q: Option<String>,
}

pub async fn audit(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(l): Query<LimitQ>,
) -> ApiResult<Json<Value>> {
    u.need(Area::Audit, Right::Read)?;
    let like = format!("%{}%", l.q.unwrap_or_default());
    let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, ts, actor, action, target, details FROM audit_log
         WHERE actor LIKE ? OR action LIKE ? OR target LIKE ? OR details LIKE ? ORDER BY id DESC LIMIT ?",
    )
    .bind(&like)
    .bind(&like)
    .bind(&like)
    .bind(&like)
    .bind(l.limit.unwrap_or(300).clamp(1, 5000))
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"id": r.0, "ts": r.1, "actor": r.2, "action": r.3, "target": r.4, "details": r.5}))
        .collect::<Vec<_>>())))
}

pub async fn server_logs(
    State(st): State<Shared>,
    u: CurrentUser,
    Query(l): Query<LimitQ>,
) -> ApiResult<Json<Vec<String>>> {
    u.need_admin()?;
    Ok(Json(logging::tail(
        &st.cfg.log,
        l.limit.unwrap_or(500).clamp(1, 5000) as usize,
    )))
}

pub async fn settings(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let timezones: Vec<&str> = chrono_tz::TZ_VARIANTS.iter().map(|t| t.name()).collect();
    // Version et fuseaux servent à toute l'interface.
    if u.access.anywhere(Area::Settings) < Right::Read {
        return Ok(Json(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "timezones": timezones,
            "agent_archs": scripts::agent_archs(&st),
        })));
    }
    let a = &st.cfg.auth;
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "started_at": db::fmt(st.started_at),
        "agent_url": st.cfg.agent_url(),
        "ca_fingerprint": st.pki.ca_fingerprint,
        "server_cert_sha256": st.pki.server_cert_sha256,
        "agent_archs": scripts::agent_archs(&st),
        "downloads": scripts::list_downloads(&st),
        "auth": {
            "local": a.local.enabled,
            "ldap": { "enabled": a.ldap.enabled, "url": a.ldap.url },
            "oidc": { "enabled": a.oidc.enabled, "issuer": a.oidc.issuer_url, "label": a.oidc.label },
        },
        "notify": { "webhook": !st.cfg.notify.webhook_url.is_empty(), "on_failure": st.cfg.notify.on_failure, "on_success": st.cfg.notify.on_success },
    });
    if u.access.admin {
        v["paths"] = json!({
            "data_dir": st.cfg.server.data_dir,
            "log_dir": st.cfg.log.dir,
            "downloads_dir": st.cfg.server.downloads_dir,
        });
    }
    v["mfa_required"] = json!(super::mfa::required(&st.db).await?);
    v["agents"] = crate::addresses::describe(&st).await?;
    v["timezones"] = json!(timezones);
    Ok(Json(v))
}

#[cfg(test)]
mod tests {
    use super::reachable;
    use super::system_label;

    #[test]
    fn short_system_names() {
        let l = |n| system_label("debian", Some(n));
        assert_eq!(l("Debian GNU/Linux 13 (trixie)"), "Debian 13");
        assert_eq!(l("Windows 11 Pro"), "Windows 11");
        assert_eq!(l("Microsoft Windows Server 2022 Standard"), "Server 2022");
        assert_eq!(system_label("windows", None), "Windows");
    }

    /// Retour 4, point S : pas de fausse absence au retour du serveur.
    #[test]
    fn hosts_keep_their_state_while_the_server_starts() {
        assert!(reachable(Some(400), 20, 180, false));
        assert!(!reachable(Some(400), 20, 180, true));
        assert!(!reachable(Some(400), 200, 180, false));
        assert!(reachable(Some(30), 200, 180, true));
        assert!(!reachable(None, 20, 180, false));
    }
}
