//! Double authentification par application (TOTP, RFC 6238) et codes de secours.
//!
//! * secret de 160 bits, chiffré en base ;
//! * un code accepté ne l'est jamais une seconde fois ;
//! * après le mot de passe, un ticket de 5 min et 5 essais donne accès à la seconde étape ;
//!   les échecs bloquent aussi le compte, comme pour le mot de passe.

use super::auth::{
    create_session, load_user, password_ok, random_token, session_cookie, CurrentUser,
};
use crate::access::{Access, Area, Right};
use crate::agent_api::hash_token;
use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::tlsserve::ClientAddr;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PERIOD: i64 = 30;
const RECOVERY_CODES: usize = 10;
const TICKET_LIFE: Duration = Duration::from_secs(300);
const TICKET_TRIES: u32 = 5;
const REQUIRED_KEY: &str = "mfa_required";

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

fn code_at(secret: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let at = (h[19] & 0xf) as usize;
    (u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]) & 0x7fff_ffff) % 1_000_000
}

/// Pas de temps du code, s'il est valable (± 30 s) et plus récent que `last`.
fn matching_step(secret: &[u8], code: u32, now: i64, last: i64) -> Option<i64> {
    let step = now / PERIOD;
    [step, step - 1, step + 1]
        .into_iter()
        .find(|s| *s > last && code_at(secret, *s) == code)
}

/// Code valable à `shift` périodes d'ici.
#[cfg(test)]
pub fn test_code(secret: &[u8], shift: i64) -> String {
    let step = chrono::Utc::now().timestamp() / PERIOD + shift;
    format!("{:06}", code_at(secret, step))
}

fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut acc, mut bits, mut out) = (0u32, 0, String::new());
    for b in data {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(acc >> bits & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

fn context(user: i64) -> String {
    format!("totp:{user}")
}

fn digits(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_uppercase()
}

/// Vérifie un code de l'application, ou un code de secours, et le consomme.
/// Renvoie le nom de la méthode.
async fn consume(st: &AppState, user: i64, code: &str) -> ApiResult<Option<&'static str>> {
    let code = digits(code);
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT totp_secret, totp_step FROM users WHERE id = ? AND totp_secret IS NOT NULL",
    )
    .bind(user)
    .fetch_optional(&st.db)
    .await?;
    let Some((sealed, last)) = row else {
        return Ok(None);
    };
    if code.len() == 6 {
        let Ok(n) = code.parse::<u32>() else {
            return Ok(None);
        };
        let secret = st.vault.open(&sealed, &context(user))?;
        let Some(step) = matching_step(&secret, n, chrono::Utc::now().timestamp(), last) else {
            return Ok(None);
        };
        // Deux requêtes simultanées avec le même code : une seule passe.
        let r = sqlx::query("UPDATE users SET totp_step = ?1 WHERE id = ?2 AND totp_step < ?1")
            .bind(step)
            .bind(user)
            .execute(&st.db)
            .await?;
        return Ok((r.rows_affected() == 1).then_some("application"));
    }
    let r = sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
        .bind(user)
        .bind(hash_token(&code))
        .execute(&st.db)
        .await?;
    Ok((r.rows_affected() == 1).then_some("code de secours"))
}

async fn new_recovery_codes(db: &Db, user: i64) -> ApiResult<Vec<String>> {
    let mut tx = crate::db::write(db).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let mut out = vec![];
    for _ in 0..RECOVERY_CODES {
        // 80 bits : 16 caractères, jamais confondus avec un code à 6 chiffres.
        let code = base32(&rand::random::<[u8; 10]>());
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(user)
            .bind(hash_token(&code))
            .execute(&mut *tx)
            .await?;
        let part = |i: usize| &code[i * 4..i * 4 + 4];
        out.push(format!("{}-{}-{}-{}", part(0), part(1), part(2), part(3)));
    }
    tx.commit().await?;
    Ok(out)
}

/// Retire la double authentification d'un compte (téléphone perdu).
pub async fn remove(db: &Db, user: i64) -> sqlx::Result<()> {
    let mut tx = crate::db::write(db).await?;
    sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_since = NULL WHERE id = ?",
    )
    .bind(user)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

// ---------------------------------------------------------------------------
// Obligation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Required {
    /// Chacun choisit.
    #[default]
    None,
    /// Les comptes qui peuvent modifier quelque chose.
    Write,
    All,
}

impl Required {
    /// Le SSO a sa propre double authentification.
    pub fn applies(self, source: &str, access: &Access) -> bool {
        source != "oidc"
            && match self {
                Required::None => false,
                Required::Write => access.can_write(),
                Required::All => true,
            }
    }
}

pub async fn required(db: &Db) -> sqlx::Result<Required> {
    let v = db::setting(db, REQUIRED_KEY).await?;
    Ok(v.and_then(|v| serde_json::from_value(json!(v)).ok())
        .unwrap_or_default())
}

#[derive(Deserialize)]
pub struct RequiredReq {
    required: Required,
}

pub async fn set_required(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<RequiredReq>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let v = json!(r.required).as_str().unwrap_or("none").to_string();
    db::set_setting(&st.db, REQUIRED_KEY, &v).await?;
    db::audit(&st.db, &u.username, "mfa.required", "", &v).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Seconde étape de la connexion
// ---------------------------------------------------------------------------

struct Ticket {
    user: i64,
    username: String,
    method: &'static str,
    until: Instant,
    tries: u32,
}

/// Mot de passe déjà vérifié, code attendu. En mémoire.
#[derive(Default)]
pub struct Tickets(Mutex<HashMap<String, Ticket>>);

impl Tickets {
    pub fn issue(&self, user: i64, username: &str, method: &'static str) -> String {
        let token = random_token(32);
        let now = Instant::now();
        let mut map = self.0.lock().unwrap();
        map.retain(|_, t| t.until > now);
        map.insert(
            hash_token(&token),
            Ticket {
                user,
                username: username.to_string(),
                method,
                until: now + TICKET_LIFE,
                tries: 0,
            },
        );
        token
    }

    /// Compte un essai. `None` : ticket inconnu, expiré ou épuisé.
    fn attempt(&self, token: &str) -> Option<(i64, String, &'static str)> {
        let key = hash_token(token);
        let mut map = self.0.lock().unwrap();
        let t = map.get_mut(&key)?;
        t.tries += 1;
        if t.until <= Instant::now() || t.tries > TICKET_TRIES {
            map.remove(&key);
            return None;
        }
        Some((t.user, t.username.clone(), t.method))
    }

    fn close(&self, token: &str) -> bool {
        self.0.lock().unwrap().remove(&hash_token(token)).is_some()
    }
}

pub fn locked(secs: u64) -> ApiError {
    ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        format!(
            "trop de tentatives échouées, réessayez dans {} min",
            secs.div_ceil(60)
        ),
    )
}

#[derive(Deserialize)]
pub struct CodeReq {
    ticket: String,
    code: String,
}

pub async fn login(
    State(st): State<Shared>,
    jar: CookieJar,
    headers: HeaderMap,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Json(req): Json<CodeReq>,
) -> ApiResult<(CookieJar, Json<CurrentUser>)> {
    let ip = st.proxies.client_ip(addr.0, &headers);
    let g = &st.guards;
    if let Some(s) = g.login_ip.blocked(&ip.to_string()) {
        return Err(locked(s));
    }
    let Some((user, username, method)) = st.tickets.attempt(&req.ticket) else {
        return Err(ApiError(
            StatusCode::GONE,
            "délai dépassé, recommencez la connexion".into(),
        ));
    };
    let key = user.to_string();
    if let Some(s) = g.mfa.blocked(&key) {
        return Err(locked(s));
    }
    let Some(second) = consume(&st, user, &req.code).await? else {
        tracing::warn!(user = %username, %ip, "code de double authentification refusé");
        db::audit(&st.db, &username, "mfa.failed", "", format!("ip={ip}")).await;
        g.login_ip.fail(&ip.to_string());
        if g.mfa.fail(&key) {
            tracing::warn!(user = %username, %ip, "SÉCURITÉ : le mot de passe est bon mais les codes sont faux, compte bloqué temporairement");
            db::audit(
                &st.db,
                "system",
                "login.locked",
                &username,
                format!("ip={ip} double authentification"),
            )
            .await;
        }
        if let Some(s) = g.mfa.blocked(&key) {
            return Err(locked(s));
        }
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "code refusé (vérifiez l'heure du téléphone, un code ne sert qu'une fois)".into(),
        ));
    };
    // Le ticket ne sert qu'une fois, et le compte a pu être désactivé entre-temps.
    let active: Option<i64> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = ? AND disabled = 0")
            .bind(user)
            .fetch_optional(&st.db)
            .await?;
    if !st.tickets.close(&req.ticket) || active.is_none() {
        return Err(ApiError::unauthorized());
    }
    g.mfa.reset(&key);
    g.login_user_ip
        .reset(&format!("{}|{ip}", username.to_lowercase()));
    let (token, csrf) = create_session(&st, user).await?;
    crate::integrations::release::on_login(&st).await;
    db::audit(
        &st.db,
        &username,
        "login",
        "",
        format!("méthode={method} + {second} ip={ip}"),
    )
    .await;
    let u = load_user(&st, user, csrf).await?;
    Ok((jar.add(session_cookie(&st, token)), Json(u)))
}

// ---------------------------------------------------------------------------
// Réglage par l'utilisateur
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Confirm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

/// Une session volée ne suffit pas à toucher à la double authentification.
async fn check_password(st: &AppState, u: &CurrentUser, password: &str) -> ApiResult<()> {
    if u.source == "oidc" {
        return Err(ApiError::bad(
            "la double authentification d'un compte SSO se règle chez le fournisseur d'identité",
        ));
    }
    confirm_password(st, u, password).await
}

/// Redemande le mot de passe du compte avant une action sensible (sans objet pour le SSO).
pub async fn confirm_password(st: &AppState, u: &CurrentUser, password: &str) -> ApiResult<()> {
    if u.source == "oidc" {
        return Ok(());
    }
    let key = format!("moi|{}", u.id);
    if let Some(s) = st.guards.login_user_ip.blocked(&key) {
        return Err(locked(s));
    }
    if password_ok(st, u, password).await? {
        return Ok(());
    }
    st.guards.login_user_ip.fail(&key);
    Err(ApiError::bad("mot de passe de votre compte incorrect"))
}

async fn check_code(st: &AppState, u: &CurrentUser, code: &str) -> ApiResult<()> {
    let key = u.id.to_string();
    if let Some(s) = st.guards.mfa.blocked(&key) {
        return Err(locked(s));
    }
    if consume(st, u.id, code).await?.is_some() {
        return Ok(());
    }
    st.guards.mfa.fail(&key);
    Err(ApiError::bad("code refusé"))
}

async fn drop_other_sessions(st: &AppState, u: &CurrentUser) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND csrf <> ?")
        .bind(u.id)
        .bind(&u.csrf)
        .execute(&st.db)
        .await?;
    Ok(())
}

pub async fn status(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    let since: Option<String> = sqlx::query_scalar("SELECT totp_since FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    let codes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    let required = required(&st.db).await?.applies(&u.source, &u.access);
    Ok(Json(
        json!({ "since": since, "recovery_codes": codes, "required": required }),
    ))
}

pub async fn setup(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<Confirm>,
) -> ApiResult<Json<Value>> {
    check_password(&st, &u, &c.password).await?;
    let secret: [u8; 20] = rand::random();
    let sealed = st.vault.seal(&secret, &context(u.id))?;
    let r = sqlx::query("UPDATE users SET totp_pending = ? WHERE id = ? AND totp_secret IS NULL")
        .bind(sealed)
        .bind(u.id)
        .execute(&st.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "déjà active : désactivez-la d'abord pour changer de téléphone",
        ));
    }
    let key = base32(&secret);
    let enc = |s: &str| -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    let uri = format!(
        "otpauth://totp/{}:{}?secret={key}&issuer={}&algorithm=SHA1&digits=6&period={PERIOD}",
        enc("Homeostat"),
        enc(&u.username),
        enc("Homeostat")
    );
    let qr = qrcode::QrCode::new(uri.as_bytes())
        .map_err(|e| anyhow::anyhow!("QR code : {e}"))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    // Seulement l'élément <svg> : il est inséré dans la page.
    let qr = qr[qr.find("<svg").unwrap_or(0)..].to_string();
    Ok(Json(json!({ "key": key, "uri": uri, "qr": qr })))
}

pub async fn enable(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<Confirm>,
) -> ApiResult<Json<Value>> {
    let pending: Option<String> = sqlx::query_scalar("SELECT totp_pending FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    let sealed = pending.ok_or_else(|| ApiError::bad("recommencez la configuration"))?;
    let secret = st.vault.open(&sealed, &context(u.id))?;
    let now = chrono::Utc::now().timestamp();
    let step = digits(&c.code)
        .parse()
        .ok()
        .and_then(|code| matching_step(&secret, code, now, 0))
        .ok_or_else(|| {
            ApiError::bad("code refusé : vérifiez l'heure du téléphone et celle du serveur")
        })?;
    sqlx::query(
        "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_step = ?, totp_since = ? WHERE id = ?",
    )
    .bind(step)
    .bind(db::now())
    .bind(u.id)
    .execute(&st.db)
    .await?;
    let codes = new_recovery_codes(&st.db, u.id).await?;
    drop_other_sessions(&st, &u).await?;
    db::audit(&st.db, &u.username, "mfa.enabled", &u.username, "").await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

pub async fn disable(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<Confirm>,
) -> ApiResult<StatusCode> {
    check_password(&st, &u, &c.password).await?;
    check_code(&st, &u, &c.code).await?;
    remove(&st.db, u.id).await?;
    drop_other_sessions(&st, &u).await?;
    db::audit(&st.db, &u.username, "mfa.disabled", &u.username, "").await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn renew_codes(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<Confirm>,
) -> ApiResult<Json<Value>> {
    check_code(&st, &u, &c.code).await?;
    let codes = new_recovery_codes(&st.db, u.id).await?;
    db::audit(&st.db, &u.username, "mfa.codes", &u.username, "").await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

/// Téléphone perdu : un gestionnaire de comptes retire la double authentification d'un autre.
pub async fn reset(
    State(st): State<Shared>,
    u: CurrentUser,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> ApiResult<StatusCode> {
    u.need(Area::Users, Right::Write)?;
    if id == u.id {
        return Err(ApiError::bad(
            "pour votre propre compte, passez par « Mon compte »",
        ));
    }
    let username = super::users::manageable(&st, &u, id).await?;
    remove(&st.db, id).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(&st.db, &u.username, "mfa.reset", &username, "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::auth::Role;

    /// Vecteurs de la RFC 6238 (SHA-1, 6 derniers chiffres).
    #[test]
    fn totp_reference_vectors() {
        let secret = b"12345678901234567890";
        for (t, code) in [
            (59, 287082),
            (1111111109, 81804),
            (1234567890, 5924),
            (20000000000, 353130),
        ] {
            assert_eq!(code_at(secret, t / PERIOD), code);
        }
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn a_code_serves_once() {
        let secret = b"12345678901234567890";
        let now = 1111111109;
        let step = matching_step(secret, 81804, now, 0).unwrap();
        assert_eq!(matching_step(secret, 81804, now, step), None);
        // Horloge décalée de 30 s : accepté ; de 90 s : refusé.
        assert!(matching_step(secret, 81804, now + 30, 0).is_some());
        assert!(matching_step(secret, 81804, now + 90, 0).is_none());
    }

    #[test]
    fn tickets_run_out() {
        let t = Tickets::default();
        let k = t.issue(7, "a", "local");
        for _ in 0..TICKET_TRIES {
            assert_eq!(t.attempt(&k).unwrap().0, 7);
        }
        assert!(t.attempt(&k).is_none());
        assert!(!t.close(&k));
        assert!(t.attempt("inconnu").is_none());
    }

    #[test]
    fn who_must_use_it() {
        let viewer = Access::new(Role::Viewer, vec![]);
        let op = Access::new(Role::Operator, vec![]);
        assert!(!Required::None.applies("local", &op));
        assert!(Required::Write.applies("local", &op));
        assert!(!Required::Write.applies("local", &viewer));
        assert!(Required::All.applies("ldap", &viewer));
        assert!(!Required::All.applies("oidc", &op));
    }
}
