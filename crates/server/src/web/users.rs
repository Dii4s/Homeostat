//! Gestion des utilisateurs (admin) et changement de mot de passe.

use super::auth::{check_password_strength, hash_password, verify_password, CurrentUser, Role};
use crate::db;
use crate::state::{ApiError, ApiResult, Shared};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

pub async fn list(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.require(Role::Admin)?;
    let rows: Vec<(i64, String, String, String, String, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT id, username, display_name, source, role, disabled, created_at, last_login FROM users ORDER BY username",
    )
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({
            "id": r.0, "username": r.1, "display_name": r.2, "source": r.3, "role": r.4,
            "disabled": r.5 != 0, "created_at": r.6, "last_login": r.7
        }))
        .collect::<Vec<_>>())))
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
    role: String,
}

pub async fn create(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(n): Json<NewUser>,
) -> ApiResult<Json<Value>> {
    u.require(Role::Admin)?;
    let username = n.username.trim();
    if username.is_empty()
        || username.chars().count() > 64
        || !username
            .chars()
            .all(|c| c.is_alphanumeric() || "._-@".contains(c))
    {
        return Err(ApiError::bad(
            "identifiant invalide (lettres, chiffres, . _ - @ ; 64 caractères max.)",
        ));
    }
    Role::parse(&n.role).ok_or_else(|| ApiError::bad("rôle invalide"))?;
    check_password_strength(&n.password, username)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, password_hash, source, role, must_change_password) VALUES (?,?,?,'local',?,1) RETURNING id",
    )
    .bind(username)
    .bind(if n.display_name.is_empty() { username } else { &n.display_name })
    .bind(hash_password(&n.password)?)
    .bind(&n.role)
    .fetch_one(&st.db)
    .await?;
    db::audit(
        &st.db,
        &u.username,
        "user.created",
        username,
        format!("rôle={}", n.role),
    )
    .await;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
pub struct UserPatch {
    display_name: Option<String>,
    role: Option<String>,
    disabled: Option<bool>,
    password: Option<String>,
}

pub async fn update(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(p): Json<UserPatch>,
) -> ApiResult<StatusCode> {
    u.require(Role::Admin)?;
    let (username, source): (String, String) =
        sqlx::query_as("SELECT username, source FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&st.db)
            .await?
            .ok_or_else(ApiError::not_found)?;
    if id == u.id
        && (p.disabled == Some(true) || p.role.as_deref().map(|r| r != "admin").unwrap_or(false))
    {
        return Err(ApiError::bad(
            "vous ne pouvez pas vous désactiver ni retirer votre propre rôle admin",
        ));
    }
    if let Some(d) = &p.display_name {
        sqlx::query("UPDATE users SET display_name = ? WHERE id = ?")
            .bind(d)
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    if let Some(r) = &p.role {
        Role::parse(r).ok_or_else(|| ApiError::bad("rôle invalide"))?;
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(r)
            .bind(id)
            .execute(&st.db)
            .await?;
        db::audit(
            &st.db,
            &u.username,
            "user.role",
            &username,
            format!("rôle={r}"),
        )
        .await;
    }
    if let Some(d) = p.disabled {
        sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
            .bind(d as i64)
            .bind(id)
            .execute(&st.db)
            .await?;
        if d {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(id)
                .execute(&st.db)
                .await?;
        }
    }
    if let Some(pw) = &p.password {
        if source != "local" {
            return Err(ApiError::bad(
                "le mot de passe d'un compte LDAP/OIDC se gère dans l'annuaire",
            ));
        }
        check_password_strength(pw, &username)?;
        // Mot de passe fixé par un admin pour un autre compte : à changer à la connexion.
        sqlx::query("UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?")
            .bind(hash_password(pw)?)
            .bind((id != u.id) as i64)
            .bind(id)
            .execute(&st.db)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND user_id <> ?")
            .bind(id)
            .bind(u.id)
            .execute(&st.db)
            .await?;
    }
    db::audit(&st.db, &u.username, "user.updated", &username, "").await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    u.require(Role::Admin)?;
    if id == u.id {
        return Err(ApiError::bad(
            "vous ne pouvez pas supprimer votre propre compte",
        ));
    }
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(ApiError::not_found)?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(&st.db, &u.username, "user.deleted", &username, "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PasswordChange {
    current: String,
    new: String,
}

pub async fn change_password(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(p): Json<PasswordChange>,
) -> ApiResult<StatusCode> {
    if u.source != "local" {
        return Err(ApiError::bad(
            "le mot de passe d'un compte LDAP/OIDC se gère dans l'annuaire",
        ));
    }
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    if !hash
        .map(|h| verify_password(&p.current, &h))
        .unwrap_or(false)
    {
        return Err(ApiError::bad("mot de passe actuel incorrect"));
    }
    check_password_strength(&p.new, &u.username)?;
    if p.new == p.current {
        return Err(ApiError::bad(
            "le nouveau mot de passe doit être différent de l'actuel",
        ));
    }
    sqlx::query("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?")
        .bind(hash_password(&p.new)?)
        .bind(u.id)
        .execute(&st.db)
        .await?;
    // Déconnecte les autres sessions de ce compte (la session courante est identifiée par son jeton CSRF).
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND csrf <> ?")
        .bind(u.id)
        .bind(&u.csrf)
        .execute(&st.db)
        .await?;
    // Le fichier du mot de passe initial n'a plus de raison d'exister.
    if u.username == "admin" {
        let f = st.cfg.server.data_dir.join("initial-admin-password");
        if f.exists() && std::fs::remove_file(&f).is_ok() {
            tracing::info!(
                "{} supprimé après changement du mot de passe admin",
                f.display()
            );
        }
    }
    db::audit(&st.db, &u.username, "user.password", &u.username, "").await;
    Ok(StatusCode::NO_CONTENT)
}
