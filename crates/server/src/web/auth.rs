//! Authentification de l'interface : comptes locaux, LDAP/Active Directory, OIDC.

use crate::config::{LdapAuth, OidcAuth};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::tlsserve::ClientAddr;
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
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

pub const SESSION_COOKIE: &str = "pw_session";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer = 0,
    Operator = 1,
    Admin = 2,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "operator" => Some(Role::Operator),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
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
}

impl CurrentUser {
    pub fn role(&self) -> Role {
        Role::parse(&self.role).unwrap_or(Role::Viewer)
    }
    pub fn require(&self, r: Role) -> ApiResult<()> {
        if self.role() >= r {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
}

pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    B64URL.encode(b)
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default().hash_password(pw.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

pub fn check_password_strength(pw: &str) -> ApiResult<()> {
    if pw.chars().count() < 10 {
        return Err(ApiError::bad("le mot de passe doit contenir au moins 10 caractères"));
    }
    Ok(())
}

impl FromRequestParts<Shared> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar.get(SESSION_COOKIE).map(|c| c.value().to_string()).ok_or_else(ApiError::unauthorized)?;
        let row: Option<(i64, String, String, String, String, String, String, i64)> = sqlx::query_as(
            "SELECT u.id, u.username, u.display_name, u.source, u.role, s.csrf, s.expires_at, u.disabled
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        )
        .bind(sha256_hex(&token))
        .fetch_optional(&st.db)
        .await?;
        let Some((id, username, display_name, source, role, csrf, expires, disabled)) = row else {
            return Err(ApiError::unauthorized());
        };
        if disabled != 0 || db::parse(&expires).map(|e| e < Utc::now()).unwrap_or(true) {
            return Err(ApiError::unauthorized());
        }
        if parts.method != Method::GET && parts.method != Method::HEAD {
            let sent = parts.headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
            if sent != csrf {
                return Err(ApiError(StatusCode::FORBIDDEN, "jeton CSRF invalide".into()));
            }
        }
        Ok(CurrentUser { id, username, display_name, source, role, csrf })
    }
}

async fn create_session(st: &AppState, user_id: i64) -> ApiResult<(String, String)> {
    let token = random_token(32);
    let csrf = random_token(24);
    let now = Utc::now();
    sqlx::query("INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at) VALUES (?,?,?,?,?)")
        .bind(sha256_hex(&token))
        .bind(user_id)
        .bind(&csrf)
        .bind(db::fmt(now))
        .bind(db::fmt(now + Duration::hours(st.cfg.web.session_hours)))
        .execute(&st.db)
        .await?;
    sqlx::query("UPDATE users SET last_login = ? WHERE id = ?").bind(db::now()).bind(user_id).execute(&st.db).await?;
    Ok((token, csrf))
}

fn session_cookie(st: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, token))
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
    Json(Providers { local: a.local.enabled, ldap: a.ldap.enabled, oidc: a.oidc.enabled, oidc_label: a.oidc.label.clone() })
}

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
}

pub async fn login(
    State(st): State<Shared>,
    jar: CookieJar,
    axum::Extension(addr): axum::Extension<ClientAddr>,
    Json(req): Json<LoginReq>,
) -> ApiResult<(CookieJar, Json<CurrentUser>)> {
    let username = req.username.trim().to_string();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad("identifiant et mot de passe requis"));
    }
    let existing: Option<(i64, Option<String>, String, i64)> =
        sqlx::query_as("SELECT id, password_hash, source, disabled FROM users WHERE username = ?")
            .bind(&username)
            .fetch_optional(&st.db)
            .await?;

    let mut user_id: Option<i64> = None;
    let mut method = "local";
    if let Some((id, hash, source, disabled)) = &existing {
        if source == "local"
            && st.cfg.auth.local.enabled
            && *disabled == 0
            && hash.as_deref().map(|h| verify_password(&req.password, h)).unwrap_or(false)
        {
            user_id = Some(*id);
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
        tracing::warn!(user = %username, ip = %addr.0.ip(), "échec de connexion");
        db::audit(&st.db, &username, "login.failed", "", format!("ip={}", addr.0.ip())).await;
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "identifiants invalides".into()));
    };
    let (token, csrf) = create_session(&st, uid).await?;
    db::audit(&st.db, &username, "login", "", format!("méthode={method} ip={}", addr.0.ip())).await;
    let user = load_user(&st, uid, csrf).await?;
    Ok((jar.add(session_cookie(&st, token)), Json(user)))
}

async fn load_user(st: &AppState, id: i64, csrf: String) -> ApiResult<CurrentUser> {
    let (username, display_name, source, role): (String, String, String, String) =
        sqlx::query_as("SELECT username, display_name, source, role FROM users WHERE id = ?").bind(id).fetch_one(&st.db).await?;
    Ok(CurrentUser { id, username, display_name, source, role, csrf })
}

pub async fn logout(State(st): State<Shared>, jar: CookieJar, user: CurrentUser) -> ApiResult<(CookieJar, StatusCode)> {
    if let Some(c) = jar.get(SESSION_COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?").bind(sha256_hex(c.value())).execute(&st.db).await?;
    }
    db::audit(&st.db, &user.username, "logout", "", "").await;
    Ok((jar.remove(Cookie::build(SESSION_COOKIE).path("/").build()), StatusCode::NO_CONTENT))
}

pub async fn me(user: CurrentUser) -> Json<CurrentUser> {
    Json(user)
}

async fn upsert_external(st: &AppState, username: &str, display: &str, source: &str, role: Role) -> ApiResult<i64> {
    let existing: Option<(i64, String, i64)> = sqlx::query_as("SELECT id, source, disabled FROM users WHERE username = ?")
        .bind(username)
        .fetch_optional(&st.db)
        .await?;
    match existing {
        Some((_, s, _)) if s != source => Err(ApiError(
            StatusCode::CONFLICT,
            format!("un compte « {username} » existe déjà avec la source {s}"),
        )),
        Some((_, _, disabled)) if disabled != 0 => Err(ApiError(StatusCode::FORBIDDEN, "compte désactivé".into())),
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
            db::audit(&st.db, "system", "user.provisioned", username, format!("source={source} rôle={}", role.as_str())).await;
            Ok(id)
        }
    }
}

/// Correspondance groupes → rôle. Les groupes sont comparés au DN complet ou au CN.
pub fn map_role(groups: &[String], admin: &[String], operator: &[String], viewer: &[String], default: &str) -> Option<Role> {
    let norm = |s: &str| s.trim().to_ascii_lowercase();
    let cn = |s: &str| {
        let l = norm(s);
        l.strip_prefix("cn=").map(|r| r.split(',').next().unwrap_or("").to_string()).unwrap_or(l)
    };
    let member = |list: &[String]| {
        list.iter().any(|want| groups.iter().any(|g| norm(g) == norm(want) || cn(g) == cn(want)))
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

async fn ldap_authenticate(cfg: &LdapAuth, username: &str, password: &str) -> anyhow::Result<Option<(String, Role)>> {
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
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password).await?.success()?;
    let filter = cfg.user_filter.replace("{username}", &ldap_escape(username));
    let (entries, _) = ldap
        .search(&cfg.user_base_dn, Scope::Subtree, &filter, vec![cfg.display_name_attr.as_str(), cfg.group_attr.as_str()])
        .await?
        .success()?;
    if entries.len() != 1 {
        let _ = ldap.unbind().await;
        return Ok(None);
    }
    let entry = SearchEntry::construct(entries.into_iter().next().unwrap());
    let ok = ldap.simple_bind(&entry.dn, password).await?.success().is_ok();
    let _ = ldap.unbind().await;
    if !ok {
        return Ok(None);
    }
    let groups = entry.attrs.get(&cfg.group_attr).cloned().unwrap_or_default();
    let display = entry.attrs.get(&cfg.display_name_attr).and_then(|v| v.first().cloned()).unwrap_or_else(|| username.to_string());
    match map_role(&groups, &cfg.admin_groups, &cfg.operator_groups, &cfg.viewer_groups, &cfg.default_role) {
        Some(r) => Ok(Some((display, r))),
        None => {
            tracing::warn!(user = username, "LDAP: authentifié mais dans aucun groupe autorisé");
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
    let url = format!("{}/.well-known/openid-configuration", cfg.issuer_url.trim_end_matches('/'));
    Ok(st.http.get(url).send().await?.error_for_status()?.json().await?)
}

fn redirect_url(st: &AppState, headers: &HeaderMap) -> String {
    let o = &st.cfg.auth.oidc;
    if !o.redirect_url.is_empty() {
        return o.redirect_url.clone();
    }
    format!("{}/auth/oidc/callback", public_base(st, headers))
}

pub fn public_base(st: &AppState, headers: &HeaderMap) -> String {
    if !st.cfg.server.public_url.is_empty() {
        return st.cfg.server.public_url.trim_end_matches('/').to_string();
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:7272");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or(
        if st.cfg.web.tls == crate::config::WebTls::Off { "http" } else { "https" },
    );
    format!("{proto}://{host}")
}

pub async fn oidc_login(State(st): State<Shared>, headers: HeaderMap) -> ApiResult<Redirect> {
    let o = &st.cfg.auth.oidc;
    if !o.enabled {
        return Err(ApiError::not_found());
    }
    let d = discover(&st, o).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("OIDC discovery: {e}")))?;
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
    let mut url = url::Url::parse(&d.authorization_endpoint).map_err(|e| ApiError::bad(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &o.client_id)
        .append_pair("redirect_uri", &redirect_url(&st, &headers))
        .append_pair("scope", &o.scopes.join(" "))
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(Redirect::to(url.as_str()))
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
    Query(q): Query<CallbackQuery>,
) -> Response {
    match oidc_callback_inner(&st, &headers, q).await {
        Ok(uid) => match create_session(&st, uid).await {
            Ok((token, _)) => (jar.add(session_cookie(&st, token)), Redirect::to("/")).into_response(),
            Err(e) => e.into_response(),
        },
        Err(e) => {
            tracing::warn!("OIDC: {e:#}");
            Redirect::to(&format!("/#/login?error={}", urlencode(&e.to_string()))).into_response()
        }
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn oidc_callback_inner(st: &AppState, headers: &HeaderMap, q: CallbackQuery) -> anyhow::Result<i64> {
    let o = &st.cfg.auth.oidc;
    anyhow::ensure!(o.enabled, "OIDC désactivé");
    if let Some(e) = q.error {
        anyhow::bail!("{e}: {}", q.error_description.unwrap_or_default());
    }
    let state = q.state.ok_or_else(|| anyhow::anyhow!("state manquant"))?;
    let code = q.code.ok_or_else(|| anyhow::anyhow!("code manquant"))?;
    let row: Option<(String, String)> = sqlx::query_as("DELETE FROM oidc_states WHERE state = ? RETURNING nonce, verifier")
        .bind(&state)
        .fetch_optional(&st.db)
        .await?;
    let (nonce, verifier) = row.ok_or_else(|| anyhow::anyhow!("state inconnu ou expiré"))?;

    let d = discover(st, o).await?;
    let tok: TokenResponse = st
        .http
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_url(st, headers).as_str()),
            ("client_id", o.client_id.as_str()),
            ("client_secret", o.client_secret.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id_token = tok.id_token.ok_or_else(|| anyhow::anyhow!("id_token absent"))?;
    // L'id_token est reçu directement du token endpoint en TLS avec authentification
    // client : la validation TLS remplace la vérification de signature (OIDC Core §3.1.3.7).
    let payload = id_token.split('.').nth(1).ok_or_else(|| anyhow::anyhow!("id_token mal formé"))?;
    let mut claims: serde_json::Value = serde_json::from_slice(&B64URL.decode(payload.trim_end_matches('='))?)?;
    anyhow::ensure!(claims["iss"].as_str() == Some(d.issuer.as_str()), "issuer inattendu");
    let aud_ok = match &claims["aud"] {
        serde_json::Value::String(a) => a == &o.client_id,
        serde_json::Value::Array(v) => v.iter().any(|a| a.as_str() == Some(&o.client_id)),
        _ => false,
    };
    anyhow::ensure!(aud_ok, "audience inattendue");
    anyhow::ensure!(claims["nonce"].as_str() == Some(nonce.as_str()), "nonce invalide");
    anyhow::ensure!(claims["exp"].as_i64().map(|e| e > Utc::now().timestamp()).unwrap_or(false), "id_token expiré");

    if claims.get(&o.groups_claim).is_none() || claims.get(&o.username_claim).is_none() {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, &tok.access_token) {
            let info: serde_json::Value = st.http.get(ui).bearer_auth(at).send().await?.error_for_status()?.json().await?;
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
        serde_json::Value::Array(v) => v.iter().filter_map(|g| g.as_str().map(String::from)).collect(),
        serde_json::Value::String(s) => vec![s.clone()],
        _ => vec![],
    };
    let role = map_role(&groups, &o.admin_groups, &o.operator_groups, &o.viewer_groups, &o.default_role)
        .ok_or_else(|| anyhow::anyhow!("utilisateur {username} non autorisé (aucun groupe mappé)"))?;
    let uid = upsert_external(st, &username, &display, "oidc", role).await.map_err(|e| anyhow::anyhow!(e.1))?;
    db::audit(&st.db, &username, "login", "", "méthode=oidc").await;
    Ok(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_from_groups() {
        let g = vec!["CN=PW-Admins,OU=Groups,DC=corp,DC=lan".to_string()];
        assert_eq!(map_role(&g, &["PW-Admins".into()], &[], &[], "none"), Some(Role::Admin));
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
