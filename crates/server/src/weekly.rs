//! Résumé de la semaine, envoyé aux notifications qui ont l'événement `weekly`.

use crate::access::{Area, Right};
use crate::contacts::{self, Level, Notice};
use crate::db;
use crate::policy::next_slot;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::api::{load_hosts, HostRow};
use crate::web::auth::CurrentUser;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const TOPIC: &str = "weekly";
const KEY: &str = "weekly_report";
/// Noms de machines cités par ligne.
const MAX_NAMES: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    /// 1 = lundi … 7 = dimanche.
    day: u32,
    time: String,
    timezone: String,
    #[serde(default)]
    next_at: Option<String>,
}

impl Schedule {
    fn plan(&mut self, now: DateTime<Utc>) {
        self.next_at = next_slot(&[self.day], &self.time, &self.timezone, now).map(db::fmt);
    }
}

async fn load(st: &AppState) -> sqlx::Result<Schedule> {
    let saved = db::setting(&st.db, KEY).await?;
    Ok(saved
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| Schedule {
            day: 1,
            time: "08:00".into(),
            timezone: "Europe/Paris".into(),
            next_at: None,
        }))
}

async fn store(st: &AppState, s: &Schedule) -> sqlx::Result<()> {
    db::set_setting(&st.db, KEY, &json!(s).to_string()).await
}

async fn wanted(st: &AppState) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM contacts, json_each(contacts.events) e WHERE enabled = 1 AND e.value = ?)",
    )
    .bind(TOPIC)
    .fetch_one(&st.db)
    .await
}

/// Envoie le résumé à l'heure choisie ; au retour du serveur s'il était arrêté.
pub async fn tick(st: &AppState, now: DateTime<Utc>) -> anyhow::Result<()> {
    let mut s = load(st).await?;
    let due = s.next_at.as_deref().and_then(db::parse);
    if due.is_some_and(|t| t > now) {
        return Ok(());
    }
    // L'heure suivante d'abord : un envoi qui échoue ne se répète pas toutes les 30 s.
    s.plan(now);
    store(st, &s).await?;
    if due.is_some() && wanted(st).await? {
        send(st, now).await?;
    }
    Ok(())
}

async fn send(st: &AppState, now: DateTime<Utc>) -> sqlx::Result<()> {
    let since = db::fmt(now - Duration::days(7));
    let done: Done = sqlx::query_as(
        "SELECT COALESCE(SUM(status = 'success'), 0) AS ok, COALESCE(SUM(status = 'failed'), 0) AS failed,
                COALESCE(SUM(applied_count), 0) AS applied
         FROM jobs WHERE kind IN ('upgrade','containers') AND finished_at > ?",
    )
    .bind(since)
    .fetch_one(&st.db)
    .await?;
    let (level, lines) = summary(&load_hosts(st).await?, &done);
    let title = "Résumé de la semaine";
    let text = lines.join("\n");
    let full = format!("📊 Homeostat — {title}\n{text}");
    contacts::push(
        st,
        Notice {
            topic: TOPIC,
            level,
            title: title.into(),
            text,
            link: st.cfg.web_url(),
            body: json!({
                "event": "report.weekly", "text": full, "content": full,
                "patches": done.ok, "failed": done.failed, "applied": done.applied,
            }),
        },
    );
    Ok(())
}

#[derive(Debug, Default, sqlx::FromRow)]
struct Done {
    ok: i64,
    failed: i64,
    applied: i64,
}

fn summary(hosts: &[HostRow], done: &Done) -> (Level, Vec<String>) {
    let mut lines = vec![format!(
        "{} patch(s) réussi(s), {} en échec, {} mise(s) à jour appliquée(s)",
        done.ok, done.failed, done.applied
    )];
    let mut level = Level::Good;
    let mut add = |what: &str, l: Level, test: &dyn Fn(&HostRow) -> bool| {
        let v: Vec<&str> = hosts
            .iter()
            .filter(|h| h.status == "active" && test(h))
            .map(|h| h.name.as_str())
            .collect();
        if v.is_empty() {
            return;
        }
        level = level.max(l);
        let more = match v.len().saturating_sub(MAX_NAMES) {
            0 => String::new(),
            n => format!(" (+{n})"),
        };
        let names = v[..v.len().min(MAX_NAMES)].join(", ");
        lines.push(format!("{what} ({}) : {names}{more}", v.len()));
    };
    add("Hors ligne", Level::Warning, &|h| h.state == "offline");
    add("Dernier patch en échec", Level::Critical, &|h| {
        h.last_patch_status.as_deref() == Some("failed")
    });
    add("Disque presque plein", Level::Warning, &|h| {
        !h.disk_alerts.is_empty()
    });
    add("Disque en mauvais état", Level::Critical, &|h| {
        h.bad_disks().is_some()
    });
    add("Services qui ne répondent pas", Level::Critical, &|h| {
        h.check_failed()
    });
    add(
        "Failles activement exploitées à corriger",
        Level::Critical,
        &|h| h.exploited_updates > 0,
    );
    add("Fin de support proche ou passée", Level::Warning, &|h| {
        h.support.as_ref().is_some_and(|s| s.warning().is_some())
    });
    add(
        "Mises à jour de sécurité en attente",
        Level::Warning,
        &|h| h.security_updates > 0,
    );
    add("Autres mises à jour en attente", Level::Good, &|h| {
        h.security_updates == 0 && h.pending_updates + h.pending_containers > 0
    });
    add("Redémarrage à faire", Level::Good, &|h| {
        h.reboot_required != 0
    });
    if lines.len() == 1 {
        lines.push("Rien à faire : toutes les machines sont à jour.".into());
    }
    (level, lines)
}

pub async fn get(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Settings, Right::Read)?;
    let mut s = load(&st).await?;
    if s.next_at.is_none() {
        s.plan(Utc::now());
    }
    let mut v = json!(s);
    v["wanted"] = json!(wanted(&st).await?);
    Ok(Json(v))
}

pub async fn save(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(mut s): Json<Schedule>,
) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    if !(1..=7).contains(&s.day) {
        return Err(ApiError::bad("jours invalides (1..7)"));
    }
    NaiveTime::parse_from_str(&s.time, "%H:%M").map_err(|_| ApiError::bad("heure invalide"))?;
    s.plan(Utc::now());
    if s.next_at.is_none() {
        return Err(ApiError::bad("fuseau horaire inconnu"));
    }
    store(&st, &s).await?;
    let details = format!("{} {} {}", s.day, s.time, s.timezone);
    db::audit(&st.db, &u.username, "weekly.saved", "", details).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Envoi immédiat, sans toucher au prochain.
pub async fn run_now(State(st): State<Shared>, u: CurrentUser) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    if !wanted(&st).await? {
        return Err(ApiError::bad(
            "aucune notification active n'a l'événement « Résumé hebdomadaire »",
        ));
    }
    send(&st, Utc::now()).await?;
    Ok(StatusCode::NO_CONTENT)
}
