//! Contacts prévenus des événements : e-mail, Discord, Telegram, ntfy, Gotify, webhook.
//! Réglés dans la console (Paramètres). Les secrets sont gardés en base et jamais rendus.

use crate::access::{Area, Right};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use lettre::message::{Mailbox, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

/// Catégories d'événements qu'un contact peut recevoir.
pub const TOPICS: [&str; 10] = [
    "patch_failed",
    "patch_success",
    "presence",
    "disk",
    "support",
    "reboot",
    "docker",
    "backup",
    "release",
    crate::weekly::TOPIC,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Good,
    Warning,
    Critical,
}

#[derive(Debug, Clone)]
pub struct Notice {
    pub topic: &'static str,
    pub level: Level,
    /// `srv-01 : patch en échec`
    pub title: String,
    pub text: String,
    pub link: String,
    /// Charge utile complète, pour les contacts de type webhook.
    pub body: Value,
}

/// Événements des dernières secondes : une panne réseau qui touche 40 hosts fait un seul
/// message, pas 40.
#[derive(Default)]
pub struct Queue(Mutex<Vec<Notice>>);

#[cfg(test)]
impl Queue {
    pub fn titles(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|n| n.title.clone())
            .collect()
    }
}

/// En test, rien ne part : les messages restent à lire dans la file.
const GROUP_FOR: Duration = Duration::from_secs(if cfg!(test) { 3600 } else { 5 });
/// Au-delà, les événements d'un même envoi sont réunis en un message.
const MAX_SEPARATE: usize = 3;
const RETRY_AFTER: [u64; 3] = [0, 15, 120];
const MAIL_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 45 });

// ---------------------------------------------------------------------------
// Réglages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// Port 587 : connexion en clair puis chiffrée ; refusée si le serveur ne le propose pas.
    #[default]
    Starttls,
    /// Port 465.
    Tls,
    /// Relais interne sans chiffrement.
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Email {
        host: String,
        port: u16,
        #[serde(default)]
        security: Security,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        from: String,
        to: String,
    },
    Discord {
        #[serde(default)]
        url: String,
    },
    Telegram {
        #[serde(default)]
        token: String,
        chat_id: String,
    },
    Ntfy {
        url: String,
        topic: String,
        #[serde(default)]
        token: String,
    },
    Gotify {
        url: String,
        #[serde(default)]
        token: String,
    },
    Webhook {
        #[serde(default)]
        url: String,
    },
}

fn check_url(url: &str) -> ApiResult<()> {
    let ok =
        url::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad("adresse invalide (https://…)"))
    }
}

fn mailboxes(list: &str) -> ApiResult<Vec<Mailbox>> {
    list.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.parse()
                .map_err(|_| ApiError::bad(format!("adresse e-mail invalide : {a}")))
        })
        .collect()
}

impl Target {
    fn validate(&self) -> ApiResult<()> {
        let need = |v: &str, what: &str| {
            if v.trim().is_empty() {
                Err(ApiError::bad(format!("{what} requis")))
            } else {
                Ok(())
            }
        };
        match self {
            Target::Email {
                host,
                port,
                from,
                to,
                username,
                password,
                ..
            } => {
                need(host, "serveur SMTP")?;
                need(from, "expéditeur")?;
                need(to, "destinataire")?;
                if *port == 0 {
                    return Err(ApiError::bad("port SMTP invalide"));
                }
                if !username.is_empty() {
                    need(password, "mot de passe SMTP")?;
                }
                if mailboxes(from)?.len() != 1 {
                    return Err(ApiError::bad("un seul expéditeur"));
                }
                mailboxes(to).map(|_| ())
            }
            Target::Discord { url } | Target::Webhook { url } => check_url(url),
            Target::Telegram { token, chat_id } => {
                need(token, "jeton du bot")?;
                need(chat_id, "identifiant de la conversation")?;
                // Placé dans l'URL appelée.
                let ok = |c: char| c.is_ascii_alphanumeric() || ":_-".contains(c);
                if token.chars().all(ok) {
                    Ok(())
                } else {
                    Err(ApiError::bad("jeton du bot invalide"))
                }
            }
            Target::Ntfy { url, topic, .. } => {
                need(topic, "sujet ntfy")?;
                check_url(url)
            }
            Target::Gotify { url, token } => {
                need(token, "jeton d'application Gotify")?;
                check_url(url)
            }
        }
    }

    /// Secret du contact, et serveur auquel il est destiné.
    fn secret(&mut self) -> (&mut String, String) {
        match self {
            Target::Email { password, host, .. } => (password, host.clone()),
            Target::Discord { url } | Target::Webhook { url } => (url, String::new()),
            Target::Telegram { token, .. } => (token, String::new()),
            Target::Ntfy { token, url, .. } | Target::Gotify { token, url } => (token, url.clone()),
        }
    }

    /// Un secret laissé vide garde l'ancien, sauf si le serveur a changé : il ne doit pas
    /// partir ailleurs que là où il a été saisi.
    fn keep_secret(&mut self, old: &Target) {
        if std::mem::discriminant(self) != std::mem::discriminant(old) {
            return;
        }
        let mut old = old.clone();
        let (old_secret, old_server) = old.secret();
        let (secret, server) = self.secret();
        if secret.is_empty() && server == old_server {
            *secret = std::mem::take(old_secret);
        }
    }

    /// Réglages affichables : sans le secret, avec `has_secret`.
    fn public(&self) -> Value {
        let mut t = self.clone();
        let has = !std::mem::take(t.secret().0).is_empty();
        let mut v = serde_json::to_value(&t).unwrap_or(Value::Null);
        v["has_secret"] = json!(has);
        v
    }
}

// ---------------------------------------------------------------------------
// Envoi
// ---------------------------------------------------------------------------

/// Échec d'un envoi ; `retry` : la cause peut être passagère.
#[derive(Debug)]
struct SendError {
    message: String,
    retry: bool,
}

/// `réponse 403 Forbidden : détail`, sans répéter un détail qui ne dit que le nom du code.
fn refusal(status: reqwest::StatusCode, detail: &str) -> String {
    let detail = detail.trim();
    if detail.is_empty() || status.canonical_reason() == Some(detail) {
        format!("réponse {status}")
    } else {
        format!("réponse {status} : {detail}")
    }
}

/// Refus de Telegram, en clair. Un jeton mal formé donne 404, un jeton inconnu 401.
fn telegram_refusal(message: String) -> String {
    let m = message.to_lowercase();
    if m.starts_with("réponse 401") || m.starts_with("réponse 404") {
        "jeton du bot refusé par Telegram".into()
    } else if m.contains("chat not found") {
        "conversation introuvable : vérifiez son identifiant, et que le bot y a été ajouté ou a reçu un message".into()
    } else {
        message
    }
}

async fn http(req: reqwest::RequestBuilder) -> Result<(), SendError> {
    // L'adresse peut contenir un jeton : jamais dans un message d'erreur.
    let r = req.timeout(Duration::from_secs(20)).send().await;
    let r = r.map_err(|e| SendError {
        message: format!("{:#}", anyhow::Error::from(e.without_url())),
        retry: true,
    })?;
    let status = r.status();
    if status.is_success() {
        return Ok(());
    }
    let body = r.text().await.unwrap_or_default();
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let detail = ["message", "description", "errorDescription", "error"]
        .iter()
        .find_map(|k| v[*k].as_str())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect::<String>();
    Err(SendError {
        message: refusal(status, &detail),
        retry: status.is_server_error() || status.as_u16() == 429,
    })
}

async fn email(target: &Target, n: &Notice) -> Result<(), SendError> {
    let Target::Email {
        host,
        port,
        security,
        username,
        password,
        from,
        to,
    } = target
    else {
        return Ok(());
    };
    let permanent = |e: String| SendError {
        message: e,
        retry: false,
    };
    let transient = |e: lettre::transport::smtp::Error| SendError {
        retry: !e.is_permanent(),
        message: e.to_string(), // cause comprise
    };
    let from = mailboxes(from).map_err(|e| permanent(e.1))?.remove(0);
    let mut m = Message::builder().from(from);
    for a in mailboxes(to).map_err(|e| permanent(e.1))? {
        m = m.to(a);
    }
    let text = [n.text.as_str(), n.link.as_str()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    let m = m
        .subject(format!("[Homeostat] {}", n.title))
        .singlepart(SinglePart::plain(text + "\n"))
        .map_err(|e| permanent(e.to_string()))?;
    type Smtp = AsyncSmtpTransport<Tokio1Executor>;
    let mut t = match security {
        Security::Starttls => Smtp::starttls_relay(host).map_err(transient)?,
        Security::Tls => Smtp::relay(host).map_err(transient)?,
        Security::None => Smtp::builder_dangerous(host),
    }
    .port(*port)
    .timeout(Some(Duration::from_secs(20)));
    if !username.is_empty() {
        t = t.credentials(Credentials::new(username.clone(), password.clone()));
    }
    // Le délai de lettre ne couvre que la connexion : un serveur muet bloquerait l'envoi.
    match tokio::time::timeout(MAIL_TIMEOUT, t.build().send(m)).await {
        Ok(r) => r.map(|_| ()).map_err(transient),
        Err(_) => Err(SendError {
            message: "le serveur SMTP a cessé de répondre".into(),
            retry: true,
        }),
    }
}

fn icon(l: Level) -> &'static str {
    match l {
        Level::Good => "✅",
        Level::Warning => "⚠️",
        Level::Critical => "❌",
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max - 1).chain(['…']).collect()
}

/// Corps des messages des services HTTP : `(adresse, contenu)`.
fn payload(target: &Target, telegram_api: &str, n: &Notice) -> Option<(String, Value)> {
    Some(match target {
        Target::Email { .. } => return None,
        Target::Discord { url } => {
            let color = match n.level {
                Level::Good => 0x2e9e6b,
                Level::Warning => 0xd9921a,
                Level::Critical => 0xd0393e,
            };
            let embed = json!({
                "title": cut(&n.title, 250), "description": cut(&n.text, 4000), "url": n.link, "color": color,
            });
            // Un nom de host ne doit pouvoir appeler personne (@everyone).
            let body = json!({ "username": "Homeostat", "embeds": [embed], "allowed_mentions": { "parse": [] } });
            (url.clone(), body)
        }
        Target::Telegram { token, chat_id } => (
            format!(
                "{}/bot{token}/sendMessage",
                telegram_api.trim_end_matches('/')
            ),
            json!({
                "chat_id": chat_id.trim(),
                "text": cut(&format!("{} {}\n{}\n{}", icon(n.level), n.title, cut(&n.text, 3500), n.link), 4000),
                "link_preview_options": { "is_disabled": true },
            }),
        ),
        Target::Ntfy { url, topic, .. } => (
            url.trim_end_matches('/').to_string(),
            json!({
                "topic": topic.trim(), "title": format!("{} {}", icon(n.level), n.title),
                "message": cut(if n.text.is_empty() { &n.title } else { &n.text }, 3500), "click": n.link,
                "priority": match n.level { Level::Good => 3, Level::Warning => 4, Level::Critical => 5 },
            }),
        ),
        Target::Gotify { url, .. } => (
            format!("{}/message", url.trim_end_matches('/')),
            json!({
                "title": n.title, "message": format!("{}\n{}", n.text, n.link).trim(),
                "priority": match n.level { Level::Good => 3, Level::Warning => 5, Level::Critical => 8 },
                "extras": { "client::notification": { "click": { "url": n.link } } },
            }),
        ),
        Target::Webhook { url } => (url.clone(), n.body.clone()),
    })
}

async fn send(st: &AppState, target: &Target, n: &Notice) -> Result<(), SendError> {
    let mut n = n.clone();
    n.title = st.language.tr(&n.title);
    n.text = st.language.tr(&n.text);
    st.language.json(&mut n.body);
    let n = &n;
    let Some((url, body)) = payload(target, &st.cfg.notify.telegram_api, n) else {
        return email(target, n).await;
    };
    let req = st.http.post(url).json(&body);
    http(match target {
        Target::Ntfy { token, .. } if !token.is_empty() => req.bearer_auth(token),
        Target::Gotify { token, .. } => req.header("X-Gotify-Key", token),
        _ => req,
    })
    .await
    .map_err(|e| match target {
        Target::Telegram { .. } => SendError {
            message: telegram_refusal(e.message),
            ..e
        },
        _ => e,
    })
}

/// Réunit des événements en un message, du plus grave au moins grave.
fn digest(mut list: Vec<Notice>, web_url: &str) -> Notice {
    list.sort_by_key(|n| std::cmp::Reverse(n.level));
    let text = list
        .iter()
        .map(|n| format!("{} {}", icon(n.level), n.title))
        .collect::<Vec<_>>()
        .join("\n");
    let title = format!("{} événements", list.len());
    Notice {
        topic: list[0].topic,
        level: list[0].level,
        link: format!("{web_url}/#/alerts"),
        body: json!({
            "event": "digest", "text": format!("Homeostat — {title}\n{text}"),
            "content": format!("Homeostat — {title}\n{text}"),
            "events": list.iter().map(|n| n.body.clone()).collect::<Vec<_>>(),
        }),
        title,
        text,
    }
}

/// Un événement à transmettre aux contacts qui l'ont choisi.
pub fn push(st: &AppState, n: Notice) {
    let first = {
        let mut q = st.notices.0.lock().unwrap();
        q.push(n);
        q.len() == 1
    };
    if first {
        // `AppState` est toujours partagé ; la tâche en garde sa propre référence.
        if let Some(st) = st.this.upgrade() {
            tokio::spawn(async move {
                tokio::time::sleep(GROUP_FOR).await;
                let list = std::mem::take(&mut *st.notices.0.lock().unwrap());
                if let Err(e) = dispatch(&st, list).await {
                    tracing::error!("contacts : {e}");
                }
            });
        }
    }
}

async fn dispatch(st: &Shared, list: Vec<Notice>) -> sqlx::Result<()> {
    let contacts: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, name, target, events FROM contacts WHERE enabled = 1")
            .fetch_all(&st.db)
            .await?;
    for (id, name, target, events) in contacts {
        let events: Vec<String> = serde_json::from_str(&events).unwrap_or_default();
        // Le résumé de la semaine garde son propre message.
        let (weekly, mine): (Vec<Notice>, Vec<Notice>) = list
            .iter()
            .filter(|n| events.iter().any(|e| e == n.topic))
            .cloned()
            .partition(|n| n.topic == crate::weekly::TOPIC);
        let target: Target = match serde_json::from_str(&target) {
            Ok(t) => t,
            Err(e) => {
                tracing::error!(contact = %name, "réglages illisibles : {e}");
                continue;
            }
        };
        let mut mine = if mine.len() > MAX_SEPARATE {
            vec![digest(mine, &st.cfg.web_url())]
        } else {
            mine
        };
        mine.extend(weekly);
        let st = st.clone();
        tokio::spawn(async move {
            for n in mine {
                let r = deliver(&st, &target, &n).await;
                if let Err(e) = &r {
                    tracing::warn!(contact = %name, "notification non envoyée : {e}");
                }
                if let Err(e) = record(&st, id, r).await {
                    tracing::error!("contacts : {e}");
                }
            }
        });
    }
    Ok(())
}

async fn deliver(st: &AppState, target: &Target, n: &Notice) -> Result<(), String> {
    let mut last = String::new();
    for wait in RETRY_AFTER {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        match send(st, target, n).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = e.message;
                if !e.retry {
                    break;
                }
            }
        }
    }
    Err(last)
}

async fn record(st: &AppState, id: i64, r: Result<(), String>) -> sqlx::Result<()> {
    let now = db::now();
    match r {
        Ok(()) => sqlx::query(
            "UPDATE contacts SET last_sent = ?, last_error = NULL, error_at = NULL WHERE id = ?",
        )
        .bind(now)
        .bind(id),
        Err(e) => sqlx::query("UPDATE contacts SET last_error = ?, error_at = ? WHERE id = ?")
            .bind(e)
            .bind(now)
            .bind(id),
    }
    .execute(&st.db)
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// API (administrateurs)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ContactInput {
    /// Contact déjà enregistré dont on reprend le secret (essai avant enregistrement).
    id: Option<i64>,
    #[serde(default)]
    name: String,
    target: Target,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

async fn load_target(st: &AppState, id: i64) -> ApiResult<Target> {
    let t: Option<String> = sqlx::query_scalar("SELECT target FROM contacts WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    let t = t.ok_or_else(ApiError::not_found)?;
    Ok(serde_json::from_str(&t).map_err(anyhow::Error::from)?)
}

pub async fn list(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Settings, Right::Read)?;
    type Row = (
        i64,
        String,
        String,
        String,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, name, target, events, enabled, last_sent, last_error, error_at FROM contacts ORDER BY name",
    )
    .fetch_all(&st.db)
    .await?;
    let v: Vec<Value> = rows
        .into_iter()
        .map(|c| {
            json!({
                "id": c.0, "name": c.1,
                "target": serde_json::from_str::<Target>(&c.2).map(|t| t.public()).unwrap_or(Value::Null),
                "events": serde_json::from_str::<Value>(&c.3).unwrap_or(json!([])),
                "enabled": c.4, "last_sent": c.5, "last_error": c.6, "error_at": c.7,
            })
        })
        .collect();
    Ok(Json(json!(v)))
}

async fn save(
    st: &AppState,
    u: &CurrentUser,
    id: Option<i64>,
    mut c: ContactInput,
) -> ApiResult<i64> {
    u.need(Area::Settings, Right::Write)?;
    let name = c.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad("nom requis (100 caractères max.)"));
    }
    if c.events.is_empty() {
        return Err(ApiError::bad("choisissez au moins un événement"));
    }
    if let Some(e) = c.events.iter().find(|e| !TOPICS.contains(&e.as_str())) {
        return Err(ApiError::bad(format!("événement inconnu : {e}")));
    }
    if let Some(id) = id {
        c.target.keep_secret(&load_target(st, id).await?);
    }
    c.target.validate()?;
    let target = serde_json::to_string(&c.target).unwrap();
    let events = serde_json::to_string(&c.events).unwrap();
    let id = match id {
        Some(id) => {
            sqlx::query("UPDATE contacts SET name = ?, target = ?, events = ?, enabled = ?, last_error = NULL, error_at = NULL WHERE id = ?")
                .bind(name)
                .bind(target)
                .bind(events)
                .bind(c.enabled)
                .bind(id)
                .execute(&st.db)
                .await?;
            id
        }
        None => {
            sqlx::query_scalar("INSERT INTO contacts (name, target, events, enabled, created_at) VALUES (?,?,?,?,?) RETURNING id")
                .bind(name)
                .bind(target)
                .bind(events)
                .bind(c.enabled)
                .bind(db::now())
                .fetch_one(&st.db)
                .await?
        }
    };
    db::audit(
        &st.db,
        &u.username,
        "contact.saved",
        name,
        c.events.join(", "),
    )
    .await;
    Ok(id)
}

pub async fn create(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<ContactInput>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "id": save(&st, &u, None, c).await? })))
}

pub async fn update(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(c): Json<ContactInput>,
) -> ApiResult<StatusCode> {
    save(&st, &u, Some(id), c).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM contacts WHERE id = ? RETURNING name")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    db::audit(&st.db, &u.username, "contact.deleted", &name, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Envoie un message d'essai, sans rien enregistrer.
pub async fn test(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(mut c): Json<ContactInput>,
) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    if let Some(id) = c.id {
        c.target.keep_secret(&load_target(&st, id).await?);
    }
    c.target.validate()?;
    let text = "Message d'essai : les notifications d'Homeostat arriveront bien ici.";
    let n = Notice {
        topic: "patch_success",
        level: Level::Good,
        title: "Essai de notification".into(),
        text: text.into(),
        link: st.cfg.web_url(),
        body: json!({ "event": "test", "text": text, "content": text }),
    };
    send(&st, &c.target, &n).await.map_err(|e| {
        ApiError(
            StatusCode::BAD_GATEWAY,
            format!("envoi impossible : {}", e.message),
        )
    })?;
    if let Some(id) = c.id {
        record(&st, id, Ok(())).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(level: Level) -> Notice {
        Notice {
            topic: "disk",
            level,
            title: "srv @everyone".into(),
            text: "é".repeat(9000),
            link: "https://h:7272/#/x".into(),
            body: json!({ "event": "e" }),
        }
    }

    #[test]
    fn secrets_are_masked_and_never_follow_another_server() {
        let gotify = |url: &str, token: &str| Target::Gotify {
            url: url.into(),
            token: token.into(),
        };
        let old = gotify("https://a", "s3cret");
        let shown = old.public();
        assert!(!shown.to_string().contains("s3cret"));
        assert_eq!(shown["has_secret"], json!(true));
        let mut same = gotify("https://a", "");
        same.keep_secret(&old);
        assert_eq!(same, old);
        let mut moved = gotify("https://voleur", "");
        moved.keep_secret(&old);
        assert_eq!(moved, gotify("https://voleur", ""));
        assert!(moved.validate().is_err());
        // L'adresse d'un webhook Discord est elle-même un secret.
        let d = Target::Discord {
            url: "https://discord.com/api/webhooks/1/abc".into(),
        };
        assert!(!d.public().to_string().contains("abc"));
        let mut edited = Target::Discord { url: String::new() };
        edited.keep_secret(&d);
        assert_eq!(edited, d);
    }

    #[test]
    fn invalid_contacts_are_refused() {
        let t = |v: Value| serde_json::from_value::<Target>(v).unwrap().validate();
        let mail = |to: &str| json!({ "kind": "email", "host": "smtp.lan", "port": 587, "from": "Homeostat <h@lan.fr>", "to": to });
        assert!(t(mail("a@b.fr, c@d.fr")).is_ok());
        assert!(t(mail("a@b.fr, pas une adresse")).is_err());
        assert!(t(mail("")).is_err());
        assert!(t(json!({ "kind": "discord", "url": "file:///etc/passwd" })).is_err());
        assert!(t(json!({ "kind": "telegram", "token": "1:a/../b", "chat_id": "1" })).is_err());
        assert!(t(json!({ "kind": "telegram", "token": "1:aB-_", "chat_id": "-100" })).is_ok());
    }

    #[test]
    fn messages_fit_the_limits_of_each_service() {
        let n = notice(Level::Critical);
        let d = Target::Discord { url: "u".into() };
        let (_, b) = payload(&d, "", &n).unwrap();
        assert!(
            b["embeds"][0]["description"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 4096
        );
        assert_eq!(b["allowed_mentions"]["parse"], json!([]));
        let t = Target::Telegram {
            token: "T".into(),
            chat_id: "5".into(),
        };
        let (url, b) = payload(&t, "https://api/", &n).unwrap();
        assert_eq!(url, "https://api/botT/sendMessage");
        let text = b["text"].as_str().unwrap();
        assert!(text.chars().count() <= 4096 && text.ends_with("https://h:7272/#/x"));
    }

    #[test]
    fn many_events_make_one_message() {
        let d = digest(
            vec![notice(Level::Good), notice(Level::Critical)],
            "https://h",
        );
        assert_eq!(
            (d.level, d.title.as_str()),
            (Level::Critical, "2 événements")
        );
        assert!(d.text.starts_with("❌"));
        assert_eq!(d.body["events"].as_array().unwrap().len(), 2);
    }

    /// Retour 4, point Q : « réponse 401 Unauthorized Unauthorized ».
    #[test]
    fn refusals_are_readable() {
        use reqwest::StatusCode as S;
        let r = |s, d| refusal(s, d);
        assert_eq!(
            r(S::UNAUTHORIZED, "Unauthorized"),
            "réponse 401 Unauthorized"
        );
        assert_eq!(r(S::FORBIDDEN, "banni"), "réponse 403 Forbidden : banni");
        for (s, d) in [
            (S::UNAUTHORIZED, "Unauthorized"),
            (S::NOT_FOUND, "Not Found"),
        ] {
            assert_eq!(
                telegram_refusal(r(s, d)),
                "jeton du bot refusé par Telegram"
            );
        }
        assert!(
            telegram_refusal(r(S::BAD_REQUEST, "Bad Request: chat not found"))
                .starts_with("conversation introuvable")
        );
    }

    /// Un serveur qui accepte la connexion puis se tait ne bloque pas l'envoi.
    #[tokio::test]
    async fn silent_smtp_server_times_out() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"220 muet\r\n").await.unwrap();
            std::future::pending::<()>().await;
        });
        let t = Target::Email {
            host: "127.0.0.1".into(),
            port,
            security: Security::None,
            username: String::new(),
            password: String::new(),
            from: "h@example.com".into(),
            to: "a@example.com".into(),
        };
        let e = email(&t, &notice(Level::Good)).await.unwrap_err();
        assert!(e.retry);
        assert_eq!(e.message, "le serveur SMTP a cessé de répondre");
    }
}
