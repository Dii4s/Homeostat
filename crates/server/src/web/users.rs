//! Gestion des comptes, des groupes d'utilisateurs et de leurs droits ; changement de mot de passe.

use super::auth::{check_password_strength, hash_password, verify_password, CurrentUser, Role};
use crate::access::{self, Access, Area, Right, Rights};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

const TOO_STRONG: &str = "ce compte ou ces droits dépassent les vôtres";

fn parse_role(r: &str) -> ApiResult<Role> {
    Role::parse(r).ok_or_else(|| ApiError::bad("rôle invalide"))
}

/// Les droits demandés ne doivent pas dépasser ceux de l'auteur de la demande.
async fn check_given(st: &AppState, u: &CurrentUser, role: Role, groups: &[i64]) -> ApiResult<()> {
    let future = Access::new(role, access::grants(&st.db, groups).await?);
    if u.access.covers(&future) {
        Ok(())
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, TOO_STRONG.into()))
    }
}

/// Nom d'un compte que `u` a le droit de gérer : un compte plus puissant est hors de portée,
/// sinon changer son mot de passe suffirait à prendre ses droits.
pub async fn manageable(st: &AppState, u: &CurrentUser, id: i64) -> ApiResult<String> {
    let (username, role): (String, String) =
        sqlx::query_as("SELECT username, role FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&st.db)
            .await?
            .ok_or_else(ApiError::not_found)?;
    let theirs = access::load(&st.db, id, parse_role(&role)?).await?;
    if u.access.covers(&theirs) {
        Ok(username)
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, TOO_STRONG.into()))
    }
}

async fn set_groups(st: &AppState, user: i64, groups: &[i64]) -> ApiResult<()> {
    let mut tx = crate::db::write(&st.db).await?;
    sqlx::query("DELETE FROM user_group_members WHERE user_id = ?")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    // Un groupe supprimé entre-temps est ignoré.
    sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) SELECT id, ? FROM user_groups WHERE id IN (SELECT value FROM json_each(?))")
        .bind(user)
        .bind(json!(groups).to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Users, Right::Read)?;
    let rows: Vec<(i64, String, String, String, String, i64, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, username, display_name, source, role, disabled, created_at, last_login, totp_secret IS NOT NULL FROM users ORDER BY username",
    )
    .fetch_all(&st.db)
    .await?;
    let mut out = vec![];
    for r in rows {
        let role = Role::parse(&r.4).unwrap_or(Role::Custom);
        let theirs = access::load(&st.db, r.0, role).await?;
        out.push(json!({
            "id": r.0, "username": r.1, "display_name": r.2, "source": r.3, "role": r.4,
            "disabled": r.5 != 0, "created_at": r.6, "last_login": r.7, "mfa": r.8,
            "groups": access::groups_of(&st.db, r.0).await?,
            "manageable": u.access.anywhere(Area::Users) == Right::Write && u.access.covers(&theirs),
        }));
    }
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
    role: String,
    #[serde(default)]
    groups: Vec<i64>,
}

pub async fn create(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(n): Json<NewUser>,
) -> ApiResult<Json<Value>> {
    u.need(Area::Users, Right::Write)?;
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
    let role = parse_role(&n.role)?;
    check_given(&st, &u, role, &n.groups).await?;
    check_password_strength(&n.password, username)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, password_hash, source, role, must_change_password) VALUES (?,?,?,'local',?,1) RETURNING id",
    )
    .bind(username)
    .bind(&n.display_name)
    .bind(hash_password(&n.password)?)
    .bind(role.as_str())
    .fetch_one(&st.db)
    .await?;
    set_groups(&st, id, &n.groups).await?;
    db::audit(
        &st.db,
        &u.username,
        "user.created",
        username,
        format!("rôle={} groupes={:?}", n.role, n.groups),
    )
    .await;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
pub struct UserPatch {
    display_name: Option<String>,
    role: Option<String>,
    groups: Option<Vec<i64>>,
    disabled: Option<bool>,
    password: Option<String>,
}

pub async fn update(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(p): Json<UserPatch>,
) -> ApiResult<StatusCode> {
    u.need(Area::Users, Right::Write)?;
    let username = manageable(&st, &u, id).await?;
    let (source, role): (String, String) =
        sqlx::query_as("SELECT source, role FROM users WHERE id = ?")
            .bind(id)
            .fetch_one(&st.db)
            .await?;
    let role_changes = p.role.as_ref().is_some_and(|r| *r != role);
    if id == u.id && (p.disabled == Some(true) || role_changes) {
        return Err(ApiError::bad(
            "vous ne pouvez pas vous désactiver ni changer votre propre rôle",
        ));
    }
    // Tout est vérifié avant la première écriture.
    if p.role.is_some() || p.groups.is_some() {
        let groups = match &p.groups {
            Some(g) => g.clone(),
            None => access::groups_of(&st.db, id).await?,
        };
        let role = parse_role(p.role.as_deref().unwrap_or(&role))?;
        check_given(&st, &u, role, &groups).await?;
    }
    if let Some(pw) = &p.password {
        if source != "local" {
            return Err(ApiError::bad(
                "le mot de passe d'un compte LDAP/OIDC se gère dans l'annuaire",
            ));
        }
        check_password_strength(pw, &username)?;
    }
    if let Some(d) = &p.display_name {
        sqlx::query("UPDATE users SET display_name = ? WHERE id = ?")
            .bind(d)
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    if let Some(r) = &p.role {
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(r)
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    if let Some(g) = &p.groups {
        set_groups(&st, id, g).await?;
    }
    if p.role.is_some() || p.groups.is_some() {
        db::audit(
            &st.db,
            &u.username,
            "user.role",
            &username,
            format!(
                "rôle={} groupes={:?}",
                p.role.as_deref().unwrap_or(&role),
                access::groups_of(&st.db, id).await?
            ),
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
    u.need(Area::Users, Right::Write)?;
    if id == u.id {
        return Err(ApiError::bad(
            "vous ne pouvez pas supprimer votre propre compte",
        ));
    }
    let username = manageable(&st, &u, id).await?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    db::audit(&st.db, &u.username, "user.deleted", &username, "").await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Groupes d'utilisateurs
// ---------------------------------------------------------------------------

pub async fn list_groups(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need(Area::Users, Right::Read)?;
    let rows: Vec<(i64, String, String, String, bool, String, String)> = sqlx::query_as(
        "SELECT g.id, g.name, g.description, g.rights, g.all_hosts,
                (SELECT json_group_array(h.group_id) FROM user_group_hosts h WHERE h.user_group_id = g.id),
                (SELECT json_group_array(m.user_id) FROM user_group_members m WHERE m.user_group_id = g.id)
         FROM user_groups g ORDER BY g.name",
    )
    .fetch_all(&st.db)
    .await?;
    // Noms compris : un gestionnaire de comptes ne voit pas forcément tous les groupes de hosts.
    let names: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM groups ORDER BY name")
        .fetch_all(&st.db)
        .await?;
    let val = |s: &str| serde_json::from_str::<Value>(s).unwrap_or(json!([]));
    Ok(Json(json!({
        "groups": rows.iter().map(|g| json!({
            "id": g.0, "name": g.1, "description": g.2, "rights": val(&g.3), "all_hosts": g.4,
            "host_groups": val(&g.5), "members": val(&g.6),
        })).collect::<Vec<_>>(),
        "host_groups": names.iter().map(|n| json!({"id": n.0, "name": n.1})).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct UserGroupReq {
    name: String,
    #[serde(default)]
    description: String,
    rights: Rights,
    #[serde(default)]
    all_hosts: bool,
    #[serde(default)]
    host_groups: Vec<i64>,
    #[serde(default)]
    members: Vec<i64>,
}

async fn save_group(
    st: &AppState,
    u: &CurrentUser,
    id: Option<i64>,
    g: UserGroupReq,
) -> ApiResult<i64> {
    // Définir des droits, c'est pouvoir tous se les donner.
    u.need_admin()?;
    let name = g.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad("nom requis (100 caractères max.)"));
    }
    let rights = access::normalize(g.rights);
    if rights.is_empty() {
        return Err(ApiError::bad("donnez au moins un droit"));
    }
    if !g.all_hosts && g.host_groups.is_empty() && rights.keys().any(|a| a.per_host()) {
        return Err(ApiError::bad(
            "choisissez tout le parc, ou au moins un groupe de hosts",
        ));
    }
    let rights = json!(rights).to_string();
    let mut tx = crate::db::write(&st.db).await?;
    let id: Option<i64> = match id {
        Some(id) => sqlx::query_scalar(
            "UPDATE user_groups SET name = ?, description = ?, rights = ?, all_hosts = ? WHERE id = ? RETURNING id",
        )
        .bind(name)
        .bind(g.description.trim())
        .bind(&rights)
        .bind(g.all_hosts)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?,
        None => Some(
            sqlx::query_scalar(
                "INSERT INTO user_groups (name, description, rights, all_hosts) VALUES (?,?,?,?) RETURNING id",
            )
            .bind(name)
            .bind(g.description.trim())
            .bind(&rights)
            .bind(g.all_hosts)
            .fetch_one(&mut *tx)
            .await?,
        ),
    };
    let id = id.ok_or_else(ApiError::not_found)?;
    let host_groups = if g.all_hosts { vec![] } else { g.host_groups };
    for (clear, fill, ids) in [
        (
            "DELETE FROM user_group_hosts WHERE user_group_id = ?",
            "INSERT INTO user_group_hosts (user_group_id, group_id) SELECT ?, id FROM groups WHERE id IN (SELECT value FROM json_each(?))",
            &host_groups,
        ),
        (
            "DELETE FROM user_group_members WHERE user_group_id = ?",
            "INSERT INTO user_group_members (user_group_id, user_id) SELECT ?, id FROM users WHERE id IN (SELECT value FROM json_each(?))",
            &g.members,
        ),
    ] {
        sqlx::query(clear).bind(id).execute(&mut *tx).await?;
        sqlx::query(fill)
            .bind(id)
            .bind(json!(ids).to_string())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    db::audit(
        &st.db,
        &u.username,
        "user_group.saved",
        name,
        format!(
            "droits={rights} hosts={} membres={:?}",
            if g.all_hosts {
                "tous".into()
            } else {
                format!("{host_groups:?}")
            },
            g.members
        ),
    )
    .await;
    Ok(id)
}

pub async fn create_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(g): Json<UserGroupReq>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "id": save_group(&st, &u, None, g).await? })))
}

pub async fn update_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
    Json(g): Json<UserGroupReq>,
) -> ApiResult<StatusCode> {
    save_group(&st, &u, Some(id), g).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_group(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM user_groups WHERE id = ? RETURNING name")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    db::audit(&st.db, &u.username, "user_group.deleted", &name, "").await;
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
