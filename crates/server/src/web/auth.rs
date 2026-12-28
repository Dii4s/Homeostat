//! Authentification de l'interface : comptes locaux, LDAP/Active Directory, OIDC.

use super::mfa;
use crate::access::{self, Access};
use crate::agent_api::hash_token;
use crate::config::{LdapAuth, OidcAuth};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::tlsserve::ClientAddr;
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Cookie de session. Préfixe `__Host-` quand il est Secure : le navigateur refuse alors
/// qu'il soit posé par un sous-domaine ou sur un autre chemin.
pub fn session_cookie_name(st: &AppState) -> &'static str {
    if st.cfg.secure_cookies() {
        "__Host-homeostat_session"
    } else {
        "homeostat_session"
    }
}

/// Cookie liant le flux OIDC au navigateur qui l'a lancé (anti « login CSRF »).
const OIDC_COOKIE: &str = "homeostat_oidc";

/// En-tête posé par l'interface pour les rafraîchissements automatiques :
/// ils ne comptent pas comme une activité de l'utilisateur.
const BACKGROUND_HEADER: &str = "x-homeostat-background";

/// Empreinte Argon2 factice : vérifiée quand le compte n'existe pas, pour que la
/// durée de réponse ne révèle pas l'existence d'un identifiant.
static DUMMY_HASH: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hash_password("homeostat-dummy-password").unwrap_or_default());

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Aucun droit de base : seulement ceux des groupes d'utilisateurs.
    Custom,
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "operator" => Some(Role::Operator),
            "viewer" => Some(Role::Viewer),
            "custom" => Some(Role::Custom),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
            Role::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub source: String,
    pub role: String,
    pub csrf: String,
    /// Mot de passe initial ou réinitialisé : tant qu'il n'est pas changé, seules
    /// `/auth/me`, `/auth/logout` et `/me/password` répondent.
    pub must_change_password: bool,
    pub mfa: bool,
    /// Double authentification imposée et pas encore activée : seule sa mise en place répond.
    pub must_setup_mfa: bool,
    pub access: Access,
}

pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    B64URL.encode(b)
}

/// Comparaison en temps constant (jetons CSRF / state).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

pub fn check_password_strength(pw: &str, username: &str) -> ApiResult<()> {
    match crate::security::password_problem(pw, username) {
        Some(p) => Err(ApiError::bad(p)),
        None => Ok(()),
    }
}

impl FromRequestParts<Shared> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar
            .get(session_cookie_name(st))
            .map(|c| c.value().to_string())
            .ok_or_else(ApiError::unauthorized)?;
        let token_hash = hash_token(&token);
        type Row = (
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            i64,
            i64,
            bool,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT u.id, u.username, u.display_name, u.source, u.role, s.csrf, s.expires_at, s.last_used, u.disabled, u.must_change_password, u.totp_secret IS NOT NULL
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        )
        .bind(&token_hash)
        .fetch_optional(&st.db)
        .await?;
        let Some((
            id,
            username,
            display_name,
            source,
            role,
            csrf,
            expires,
            last_used,
            disabled,
            must_change,
            mfa,
        )) = row
        else {
            return Err(ApiError::unauthorized());
        };
        let now = Utc::now();
        let last = last_used.as_deref().and_then(db::parse);
        let idle = st.cfg.web.session_idle_minutes;
        let idle_expired = idle > 0
            && last
                .map(|l| now - l > Duration::minutes(idle))
                .unwrap_or(false);
        if disabled != 0 || idle_expired || db::parse(&expires).map(|e| e < now).unwrap_or(true) {
            sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
                .bind(&token_hash)
                .execute(&st.db)
                .await?;
            return Err(ApiError::unauthorized());
        }
        if parts.method != Method::GET && parts.method != Method::HEAD {
            let sent = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !constant_time_eq(sent.as_bytes(), csrf.as_bytes()) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "jeton CSRF invalide".into(),
                ));
            }
        }
        // Activité réelle : prolonge la session (écriture au plus toutes les 30 s).
        let background = parts.headers.contains_key(BACKGROUND_HEADER);
        if !background
            && last
                .map(|l| now - l > Duration::seconds(30))
                .unwrap_or(true)
        {
            sqlx::query("UPDATE sessions SET last_used = ? WHERE token_hash = ?")
                .bind(db::fmt(now))
                .bind(&token_hash)
                .execute(&st.db)
                .await?;
        }
        let must_change_password = must_change != 0;
        if must_change_password && !password_change_allowed(parts.uri.path()) {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "changement de mot de passe obligatoire avant toute autre action".into(),
            ));
        }
        let access = access::load(&st.db, id, parse_role(&role)).await?;
        let must_setup_mfa = !mfa && mfa::required(&st.db).await?.applies(&source, &access);
        if must_setup_mfa && !mfa_setup_allowed(parts.uri.path()) {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "double authentification à activer avant toute autre action".into(),
            ));
        }
        Ok(CurrentUser {
            id,
            username,
            display_name,
            source,
            role,
            csrf,
            must_change_password,
            mfa,
            must_setup_mfa,
            access,
        })
    }
}

/// Un rôle inconnu ne donne aucun droit.
fn parse_role(role: &str) -> Role {
    Role::parse(role).unwrap_or(Role::Custom)
}

/// Routes accessibles tant que la double authentification imposée n'est pas activée.
pub fn mfa_setup_allowed(path: &str) -> bool {
    password_change_allowed(path)
        || ["/me/mfa", "/me/mfa/setup", "/me/mfa/enable"]
            .iter()
            .any(|p| path.ends_with(p))
}

/// Routes accessibles tant que le mot de passe initial n'a pas été changé.
pub fn password_change_allowed(path: &str) -> bool {
    ["/auth/me", "/auth/logout", "/me/password"]
        .iter()
        .any(|p| path.ends_with(p))
}

pub async fn create_session(st: &AppState, user_id: i64) -> ApiResult<(String, String)> {
    let token = random_token(32);
    let csrf = random_token(24);
    let now = Utc::now();
    sqlx::query("INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at, last_used) VALUES (?,?,?,?,?,?)")
        .bind(hash_token(&token))
        .bind(user_id)
        .bind(&csrf)
        .bind(db::fmt(now))
        .bind(db::fmt(now + Duration::hours(st.cfg.web.session_hours)))
        .bind(db::fmt(now))
        .execute(&st.db)
        .await?;
    sqlx::query("UPDATE users SET last_login = ? WHERE id = ?")
        .bind(db::now())
        .bind(user_id)
        .execute(&st.db)
        .await?;
    Ok((token, csrf))
}

pub fn session_cookie(st: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((session_cookie_name(st), token))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(st.cfg.secure_cookies())
        .path("/")
        .max_age(time::Duration::hours(st.cfg.web.session_hours))
        .build()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct Providers {
    local: bool,
    ldap: bool,
    oidc: bool,
    oidc_label: String,
}

pub async fn providers(State(st): State<Shared>) -> Json<Providers> {
    let a = &st.cfg.auth;
    Json(Providers {
        local: a.local.enabled,
        ldap: a.ldap.enabled,
        oidc: a.oidc.enabled,
        oidc_label: a.oidc.label.clone(),
    })
}

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
}

pub async fn login(
    State(st): State<Shared>,
    jar: CookieJar,
    headers: HeaderMap,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Json(req): Json<LoginReq>,
) -> ApiResult<Response> {
    let username = req.username.trim().to_string();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad("identifiant et mot de passe requis"));
    }
    if username.chars().count() > 128 || req.password.chars().count() > 256 {
        return Err(ApiError::bad("identifiant ou mot de passe trop long"));
    }
    let ip = st.proxies.client_ip(addr.0, &headers);
    let user_key = username.to_lowercase();
    let user_ip_key = format!("{user_key}|{ip}");
    let g = &st.guards;
    let wait = [
        g.login_user_ip.blocked(&user_ip_key),
        g.login_ip.blocked(&ip.to_string()),
        g.login_user.blocked(&user_key),
    ]
    .into_iter()
    .flatten()
    .max();
    if let Some(secs) = wait {
        tracing::warn!(user = %username, %ip, "connexion refusée : trop de tentatives");
        return Err(mfa::locked(secs));
    }
    let existing: Option<(i64, Option<String>, String, i64)> =
        sqlx::query_as("SELECT id, password_hash, source, disabled FROM users WHERE username = ?")
            .bind(&username)
            .fetch_optional(&st.db)
            .await?;

    let mut user_id: Option<i64> = None;
    let mut method = "local";
    match &existing {
        Some((id, Some(hash), source, disabled))
            if source == "local" && st.cfg.auth.local.enabled =>
        {
            // Vérification toujours effectuée (même compte désactivé) : durée constante.
            if verify_password(&req.password, hash) && *disabled == 0 {
                user_id = Some(*id);
            }
        }
        // Compte inconnu ou non local : calcul Argon2 factice pour ne pas révéler son existence.
        _ => {
            let _ = verify_password(&req.password, &DUMMY_HASH);
        }
    }
    let local_owned = matches!(&existing, Some((_, _, s, _)) if s == "local");
    if user_id.is_none() && st.cfg.auth.ldap.enabled && !local_owned {
        method = "ldap";
        match ldap_authenticate(&st.cfg.auth.ldap, &username, &req.password).await {
            Ok(Some((display, role))) => {
                user_id = Some(upsert_external(&st, &username, &display, "ldap", role).await?);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(user = %username, "LDAP: {e:#}"),
        }
    }
    let Some(uid) = user_id else {
        tracing::warn!(user = %username, %ip, "échec de connexion");
        db::audit(&st.db, &username, "login.failed", "", format!("ip={ip}")).await;
        let locked = [
            g.login_user_ip.fail(&user_ip_key),
            g.login_ip.fail(&ip.to_string()),
            g.login_user.fail(&user_key),
        ];
        if locked.iter().any(|l| *l) {
            tracing::warn!(user = %username, %ip, "SÉCURITÉ : blocage temporaire après échecs de connexion répétés");
            db::audit(
                &st.db,
                "system",
                "login.locked",
                &username,
                format!("ip={ip}"),
            )
            .await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(
            300 + (rand::random::<u64>() % 400),
        ))
        .await;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "identifiants invalides".into(),
        ));
    };
    let with_mfa: bool =
        sqlx::query_scalar("SELECT totp_secret IS NOT NULL FROM users WHERE id = ?")
            .bind(uid)
            .fetch_one(&st.db)
            .await?;
    if with_mfa {
        if let Some(secs) = g.mfa.blocked(&uid.to_string()) {
            return Err(mfa::locked(secs));
        }
        // Les compteurs d'échecs ne repartent de zéro qu'après le code.
        let ticket = st.tickets.issue(uid, &username, method);
        return Ok(Json(serde_json::json!({ "mfa": true, "ticket": ticket })).into_response());
    }
    g.login_user_ip.reset(&user_ip_key);
    let (token, csrf) = create_session(&st, uid).await?;
    crate::integrations::release::on_login(&st).await;
    db::audit(
        &st.db,
        &username,
        "login",
        "",
        format!("méthode={method} ip={ip}"),
    )
    .await;
    let user = load_user(&st, uid, csrf).await?;
    Ok((jar.add(session_cookie(&st, token)), Json(user)).into_response())
}

pub async fn load_user(st: &AppState, id: i64, csrf: String) -> ApiResult<CurrentUser> {
    let (username, display_name, source, role, must_change, mfa): (
        String,
        String,
        String,
        String,
        i64,
        bool,
    ) = sqlx::query_as(
        "SELECT username, display_name, source, role, must_change_password, totp_secret IS NOT NULL FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    let access = access::load(&st.db, id, parse_role(&role)).await?;
    let must_setup_mfa = !mfa && mfa::required(&st.db).await?.applies(&source, &access);
    Ok(CurrentUser {
        id,
        username,
        display_name,
        source,
        role,
        csrf,
        must_change_password: must_change != 0,
        mfa,
        must_setup_mfa,
        access,
    })
}

/// Mot de passe du compte connecté, vérifié en base ou auprès de l'annuaire.
pub async fn password_ok(st: &AppState, u: &CurrentUser, password: &str) -> ApiResult<bool> {
    if password.chars().count() > 256 {
        return Ok(false);
    }
    if u.source == "ldap" {
        let r = ldap_authenticate(&st.cfg.auth.ldap, &u.username, password).await?;
        return Ok(r.is_some());
    }
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    Ok(hash.is_some_and(|h| verify_password(password, &h)))
}

pub async fn logout(
    State(st): State<Shared>,
    jar: CookieJar,
    user: CurrentUser,
) -> ApiResult<(CookieJar, StatusCode)> {
    let name = session_cookie_name(&st);
    if let Some(c) = jar.get(name) {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(hash_token(c.value()))
            .execute(&st.db)
            .await?;
    }
    db::audit(&st.db, &user.username, "logout", "", "").await;
    Ok((
        jar.remove(Cookie::build(name).path("/").build()),
        StatusCode::NO_CONTENT,
    ))
}

pub async fn me(user: CurrentUser) -> Json<CurrentUser> {
    Json(user)
}

async fn upsert_external(
    st: &AppState,
    username: &str,
    display: &str,
    source: &str,
    role: Role,
) -> ApiResult<i64> {
    let existing: Option<(i64, String, i64)> =
        sqlx::query_as("SELECT id, source, disabled FROM users WHERE username = ?")
            .bind(username)
            .fetch_optional(&st.db)
            .await?;
    match existing {
        Some((_, s, _)) if s != source => Err(ApiError(
            StatusCode::CONFLICT,
            format!("un compte « {username} » existe déjà avec la source {s}"),
        )),
        Some((_, _, disabled)) if disabled != 0 => {
            Err(ApiError(StatusCode::FORBIDDEN, "compte désactivé".into()))
        }
        Some((id, _, _)) => {
            sqlx::query("UPDATE users SET display_name = ?, role = ? WHERE id = ?")
                .bind(display)
                .bind(role.as_str())
                .bind(id)
                .execute(&st.db)
                .await?;
            Ok(id)
        }
        None => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO users (username, display_name, source, role) VALUES (?,?,?,?) RETURNING id",
            )
            .bind(username)
            .bind(display)
            .bind(source)
            .bind(role.as_str())
            .fetch_one(&st.db)
            .await?;
            db::audit(
                &st.db,
                "system",
                "user.provisioned",
                username,
                format!("source={source} rôle={}", role.as_str()),
            )
            .await;
            Ok(id)
        }
    }
}

/// Correspondance groupes → rôle. Les groupes sont comparés au DN complet ou au CN.
pub fn map_role(
    groups: &[String],
    admin: &[String],
    operator: &[String],
    viewer: &[String],
    default: &str,
) -> Option<Role> {
    let norm = |s: &str| s.trim().to_ascii_lowercase();
    let cn = |s: &str| {
        let l = norm(s);
        l.strip_prefix("cn=")
            .map(|r| r.split(',').next().unwrap_or("").to_string())
            .unwrap_or(l)
    };
    let member = |list: &[String]| {
        list.iter().any(|want| {
            groups
                .iter()
                .any(|g| norm(g) == norm(want) || cn(g) == cn(want))
        })
    };
    if member(admin) {
        Some(Role::Admin)
    } else if member(operator) {
        Some(Role::Operator)
    } else if member(viewer) {
        Some(Role::Viewer)
    } else {
        Role::parse(default)
    }
}

// ---------------------------------------------------------------------------
// LDAP / Active Directory
// ---------------------------------------------------------------------------

async fn ldap_authenticate(
    cfg: &LdapAuth,
    username: &str,
    password: &str,
) -> anyhow::Result<Option<(String, Role)>> {
    use ldap3::{ldap_escape, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
    if password.is_empty() {
        return Ok(None); // un bind avec mot de passe vide serait anonyme
    }
    let settings = LdapConnSettings::new()
        .set_starttls(cfg.starttls)
        .set_no_tls_verify(cfg.insecure_skip_verify)
        .set_conn_timeout(std::time::Duration::from_secs(10));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url).await?;
    ldap3::drive!(conn);
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await?
        .success()?;
    let filter = cfg
        .user_filter
        .replace("{username}", &ldap_escape(username));
    let (entries, _) = ldap
        .search(
            &cfg.user_base_dn,
            Scope::Subtree,
            &filter,
            vec![cfg.display_name_attr.as_str(), cfg.group_attr.as_str()],
        )
        .await?
        .success()?;
    if entries.len() != 1 {
        let _ = ldap.unbind().await;
        return Ok(None);
    }
    let entry = SearchEntry::construct(entries.into_iter().next().unwrap());
    let ok = ldap
        .simple_bind(&entry.dn, password)
        .await?
        .success()
        .is_ok();
    let _ = ldap.unbind().await;
    if !ok {
        return Ok(None);
    }
    let groups = entry
        .attrs
        .get(&cfg.group_attr)
        .cloned()
        .unwrap_or_default();
    let display = entry
        .attrs
        .get(&cfg.display_name_attr)
        .and_then(|v| v.first().cloned())
        .unwrap_or_else(|| username.to_string());
    match map_role(
        &groups,
        &cfg.admin_groups,
        &cfg.operator_groups,
        &cfg.viewer_groups,
        &cfg.default_role,
    ) {
        Some(r) => Ok(Some((display, r))),
        None => {
            tracing::warn!(
                user = username,
                "LDAP: authentifié mais dans aucun groupe autorisé"
            );
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// OIDC (authorization code + PKCE)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
}

async fn discover(st: &AppState, cfg: &OidcAuth) -> anyhow::Result<Discovery> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer_url.trim_end_matches('/')
    );
    Ok(st
        .http
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

fn redirect_url(st: &AppState, peer: std::net::SocketAddr, headers: &HeaderMap) -> String {
    let o = &st.cfg.auth.oidc;
    if !o.redirect_url.is_empty() {
        return o.redirect_url.clone();
    }
    format!("{}/auth/oidc/callback", public_base(st, peer, headers))
}

/// URL publique de l'interface. X-Forwarded-Host/-Proto ne sont pris en compte
/// que s'ils viennent d'un reverse proxy de confiance (`web.trusted_proxies`).
pub fn public_base(st: &AppState, peer: std::net::SocketAddr, headers: &HeaderMap) -> String {
    if !st.cfg.server.public_url.is_empty() {
        return st.cfg.server.public_url.trim_end_matches('/').to_string();
    }
    let host = st
        .proxies
        .forwarded(peer, headers, "x-forwarded-host")
        .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
        .filter(|h| {
            h.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-.:[]".contains(c))
        })
        .unwrap_or("localhost:7272");
    let proto = st
        .proxies
        .forwarded(peer, headers, "x-forwarded-proto")
        .filter(|p| *p == "http" || *p == "https")
        .unwrap_or(if st.cfg.web.tls == crate::config::WebTls::Off {
            "http"
        } else {
            "https"
        });
    format!("{proto}://{host}")
}

pub async fn oidc_login(
    State(st): State<Shared>,
    jar: CookieJar,
    headers: HeaderMap,
    axum::Extension(addr): axum::Extension<ClientAddr>,
) -> ApiResult<(CookieJar, Redirect)> {
    let o = &st.cfg.auth.oidc;
    if !o.enabled {
        return Err(ApiError::not_found());
    }
    let d = discover(&st, o)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("OIDC discovery: {e}")))?;
    let state = random_token(24);
    let nonce = random_token(24);
    let verifier = random_token(48);
    let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
    sqlx::query("INSERT INTO oidc_states (state, nonce, verifier, created_at) VALUES (?,?,?,?)")
        .bind(&state)
        .bind(&nonce)
        .bind(&verifier)
        .bind(db::now())
        .execute(&st.db)
        .await?;
    let mut url =
        url::Url::parse(&d.authorization_endpoint).map_err(|e| ApiError::bad(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &o.client_id)
        .append_pair("redirect_uri", &redirect_url(&st, addr.0, &headers))
        .append_pair("scope", &o.scopes.join(" "))
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    // Le state est aussi posé dans un cookie du navigateur : un lien de callback
    // forgé par un tiers (avec son propre code) sera refusé.
    let c = Cookie::build((OIDC_COOKIE, state))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(st.cfg.secure_cookies())
        .path("/auth/oidc")
        .max_age(time::Duration::minutes(10))
        .build();
    Ok((jar.add(c), Redirect::to(url.as_str())))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    access_token: Option<String>,
}

pub async fn oidc_callback(
    State(st): State<Shared>,
    jar: CookieJar,
    headers: HeaderMap,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let browser_state = jar.get(OIDC_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(Cookie::build(OIDC_COOKIE).path("/auth/oidc").build());
    match oidc_callback_inner(&st, addr.0, &headers, browser_state, q).await {
        Ok(uid) => match create_session(&st, uid).await {
            Ok((token, _)) => {
                crate::integrations::release::on_login(&st).await;
                (jar.add(session_cookie(&st, token)), Redirect::to("/")).into_response()
            }
            Err(e) => e.into_response(),
        },
        Err(e) => {
            tracing::warn!("OIDC: {e:#}");
            Redirect::to(&format!(
                "/#/login?error={}",
                urlencode(&st.language.tr(&format!("{e:#}")))
            ))
            .into_response()
        }
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn oidc_callback_inner(
    st: &AppState,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    browser_state: Option<String>,
    q: CallbackQuery,
) -> anyhow::Result<i64> {
    let o = &st.cfg.auth.oidc;
    anyhow::ensure!(o.enabled, "OIDC désactivé");
    if let Some(e) = q.error {
        anyhow::bail!("{e}: {}", q.error_description.unwrap_or_default());
    }
    let state = q.state.ok_or_else(|| anyhow::anyhow!("state manquant"))?;
    let code = q.code.ok_or_else(|| anyhow::anyhow!("code manquant"))?;
    anyhow::ensure!(
        browser_state.map(|b| constant_time_eq(b.as_bytes(), state.as_bytes())).unwrap_or(false),
        "session de connexion SSO absente ou différente : relancez la connexion depuis la page d'accueil"
    );
    let row: Option<(String, String, String)> = sqlx::query_as(
        "DELETE FROM oidc_states WHERE state = ? RETURNING nonce, verifier, created_at",
    )
    .bind(&state)
    .fetch_optional(&st.db)
    .await?;
    let (nonce, verifier, created) =
        row.ok_or_else(|| anyhow::anyhow!("state inconnu ou expiré"))?;
    anyhow::ensure!(
        db::parse(&created)
            .map(|c| Utc::now() - c < Duration::minutes(10))
            .unwrap_or(false),
        "connexion SSO expirée, recommencez"
    );

    let d = discover(st, o).await?;
    let tok: TokenResponse = st
        .http
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_url(st, peer, headers).as_str()),
            ("client_id", o.client_id.as_str()),
            ("client_secret", o.client_secret.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id_token = tok
        .id_token
        .ok_or_else(|| anyhow::anyhow!("id_token absent"))?;
    // L'id_token est reçu directement du token endpoint en TLS avec authentification
    // client : la validation TLS remplace la vérification de signature (OIDC Core §3.1.3.7).
    let payload = id_token
        .split('.')
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("id_token mal formé"))?;
    let mut claims: serde_json::Value =
        serde_json::from_slice(&B64URL.decode(payload.trim_end_matches('='))?)?;
    anyhow::ensure!(
        claims["iss"].as_str() == Some(d.issuer.as_str()),
        "issuer inattendu"
    );
    let aud_ok = match &claims["aud"] {
        serde_json::Value::String(a) => a == &o.client_id,
        serde_json::Value::Array(v) => v.iter().any(|a| a.as_str() == Some(&o.client_id)),
        _ => false,
    };
    anyhow::ensure!(aud_ok, "audience inattendue");
    anyhow::ensure!(
        claims["nonce"].as_str() == Some(nonce.as_str()),
        "nonce invalide"
    );
    anyhow::ensure!(
        claims["exp"]
            .as_i64()
            .map(|e| e > Utc::now().timestamp())
            .unwrap_or(false),
        "id_token expiré"
    );

    if claims.get(&o.groups_claim).is_none() || claims.get(&o.username_claim).is_none() {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, &tok.access_token) {
            let info: serde_json::Value = st
                .http
                .get(ui)
                .bearer_auth(at)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if info["sub"] == claims["sub"] {
                if let (Some(c), Some(i)) = (claims.as_object_mut(), info.as_object()) {
                    for (k, v) in i {
                        c.entry(k.clone()).or_insert(v.clone());
                    }
                }
            }
        }
    }
    let username = claims[&o.username_claim]
        .as_str()
        .or_else(|| claims["email"].as_str())
        .or_else(|| claims["sub"].as_str())
        .ok_or_else(|| anyhow::anyhow!("aucun identifiant utilisateur dans les claims"))?
        .to_string();
    let display = claims["name"].as_str().unwrap_or(&username).to_string();
    let groups: Vec<String> = match &claims[&o.groups_claim] {
        serde_json::Value::Array(v) => v
            .iter()
            .filter_map(|g| g.as_str().map(String::from))
            .collect(),
        serde_json::Value::String(s) => vec![s.clone()],
        _ => vec![],
    };
    let role = map_role(
        &groups,
        &o.admin_groups,
        &o.operator_groups,
        &o.viewer_groups,
        &o.default_role,
    )
    .ok_or_else(|| anyhow::anyhow!("utilisateur {username} non autorisé (aucun groupe mappé)"))?;
    let uid = upsert_external(st, &username, &display, "oidc", role)
        .await
        .map_err(|e| anyhow::anyhow!(e.1))?;
    db::audit(&st.db, &username, "login", "", "méthode=oidc").await;
    Ok(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Point 12 : avant le changement du mot de passe initial, presque tout est refusé.
    #[test]
    fn forced_password_change_routes() {
        assert!(password_change_allowed("/auth/me"));
        assert!(password_change_allowed("/api/me/password"));
        assert!(password_change_allowed("/auth/logout"));
        assert!(!password_change_allowed("/hosts"));
        assert!(!password_change_allowed("/users/1"));
        assert!(!password_change_allowed("/me/mfa/setup"));
    }

    #[test]
    fn forced_mfa_routes() {
        assert!(mfa_setup_allowed("/api/me/mfa/setup"));
        assert!(mfa_setup_allowed("/auth/logout"));
        assert!(!mfa_setup_allowed("/hosts"));
        assert!(!mfa_setup_allowed("/me/mfa/disable"));
        assert!(!mfa_setup_allowed("/users/1/mfa"));
    }

    #[test]
    fn roles_from_groups() {
        let g = vec!["CN=PW-Admins,OU=Groups,DC=corp,DC=lan".to_string()];
        assert_eq!(
            map_role(&g, &["PW-Admins".into()], &[], &[], "none"),
            Some(Role::Admin)
        );
        assert_eq!(map_role(&g, &[], &[], &[], "viewer"), Some(Role::Viewer));
        assert_eq!(map_role(&g, &[], &[], &[], "none"), None);
    }

    #[test]
    fn passwords() {
        let h = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
    }
}
