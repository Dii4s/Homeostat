//! Scripts lancés avant et après un patch, et services à vérifier ensuite. Réglés par groupe
//! ou par host ; les réglages d'un host remplacent ceux de son groupe. Un script tourne en
//! root : seuls les administrateurs les lisent et les écrivent.

use crate::db::{self, Db};
use crate::policy;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use homeostat_common::{JobKind, ServiceCheck};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_SCRIPT: usize = 64 * 1024;
const MAX_CHECKS: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hooks {
    #[serde(default)]
    pub before: String,
    #[serde(default)]
    pub after: String,
    #[serde(default)]
    pub checks: Vec<ServiceCheck>,
}

type Row = (String, String, String);

fn read((before, after, checks): Row) -> Hooks {
    Hooks {
        before,
        after,
        checks: serde_json::from_str(&checks).unwrap_or_default(),
    }
}

async fn get(db: &Db, scope: &str, id: &str) -> sqlx::Result<Option<Hooks>> {
    let row: Option<Row> =
        sqlx::query_as("SELECT before, after, checks FROM hooks WHERE scope = ? AND scope_id = ?")
            .bind(scope)
            .bind(id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(read))
}

/// Réglages d'un host, sinon ceux de son groupe.
pub async fn effective(db: &Db, host_id: &str) -> sqlx::Result<Hooks> {
    if let Some(h) = get(db, "host", host_id).await? {
        return Ok(h);
    }
    let group: Option<Option<i64>> = sqlx::query_scalar("SELECT group_id FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_optional(db)
        .await?;
    match group.flatten() {
        Some(g) => Ok(get(db, "group", &g.to_string()).await?.unwrap_or_default()),
        None => Ok(Hooks::default()),
    }
}

/// Expression SQL : ce host a des services à vérifier.
pub const HAS_CHECKS: &str = "(COALESCE(
    (SELECT k.checks FROM hooks k WHERE k.scope = 'host' AND k.scope_id = h.id),
    (SELECT k.checks FROM hooks k WHERE k.scope = 'group' AND k.scope_id = CAST(h.group_id AS TEXT)), '[]') <> '[]')";

/// L'agent sait-il lancer des scripts et vérifier un service ? `scripts` : il doit aussi les
/// accepter.
async fn able(db: &Db, host_id: &str, scripts: bool) -> ApiResult<()> {
    let hooks: Option<bool> = sqlx::query_scalar("SELECT hooks FROM hosts WHERE id = ?")
        .bind(host_id)
        .fetch_one(db)
        .await?;
    match hooks {
        None if scripts => Err(ApiError::bad(
            "l'agent est trop ancien pour lancer les scripts de ce patch : mettez-le à jour",
        )),
        None => Err(ApiError::bad(
            "l'agent est trop ancien pour vérifier les services : mettez-le à jour",
        )),
        Some(false) if scripts => Err(ApiError::bad(
            "scripts refusés par la configuration de cette machine (agent.toml) : patch annulé",
        )),
        _ => Ok(()),
    }
}

/// Ajoute les scripts à un patch au moment de le remettre. Un agent qui ne saurait pas les
/// lancer ne patche pas : il installerait sans prévenir l'application qu'ils protègent.
pub async fn complete(db: &Db, host_id: &str, mut kind: JobKind) -> ApiResult<JobKind> {
    let JobKind::Upgrade { before, after, .. } = &mut kind else {
        return Ok(kind);
    };
    let h = effective(db, host_id).await?;
    if !(h.before.is_empty() && h.after.is_empty()) {
        able(db, host_id, true).await?;
        (*before, *after) = (h.before, h.after);
    }
    Ok(kind)
}

/// Vérification à lancer sur ce host.
pub async fn check_job(db: &Db, host_id: &str) -> ApiResult<JobKind> {
    let checks = effective(db, host_id).await?.checks;
    if checks.is_empty() {
        return Err(ApiError::bad(
            "aucun service à vérifier : réglez-les dans l'onglet « Scripts »",
        ));
    }
    able(db, host_id, false).await?;
    Ok(JobKind::Check { checks })
}

/// Après un patch, ou au retour du redémarrage qui l'a suivi : vérifie les services réglés.
pub async fn check_after(st: &AppState, host_id: &str) -> sqlx::Result<()> {
    if effective(&st.db, host_id).await?.checks.is_empty() {
        return Ok(());
    }
    let r = match check_job(&st.db, host_id).await {
        Ok(kind) => policy::create_job(st, host_id, &kind, "system", "system").await,
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        tracing::warn!(host_id, "vérification des services : {}", e.1);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

/// Nom de la cible, pour l'audit, si elle existe.
async fn target(db: &Db, scope: &str, id: &str) -> ApiResult<String> {
    let q = match scope {
        "host" => "SELECT name FROM hosts WHERE id = ?",
        "group" => "SELECT name FROM groups WHERE CAST(id AS TEXT) = ?",
        _ => return Err(ApiError::bad("portée invalide")),
    };
    let name: Option<String> = sqlx::query_scalar(q).bind(id).fetch_optional(db).await?;
    name.ok_or_else(ApiError::not_found)
}

pub async fn show(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    target(&st.db, &scope, &id).await?;
    let own = get(&st.db, &scope, &id).await?;
    let mut group = Value::Null;
    if scope == "host" {
        let g: Option<(i64, String)> = sqlx::query_as(
            "SELECT g.id, g.name FROM hosts h JOIN groups g ON g.id = h.group_id WHERE h.id = ?",
        )
        .bind(&id)
        .fetch_optional(&st.db)
        .await?;
        if let Some((g, name)) = g {
            let hooks = get(&st.db, "group", &g.to_string()).await?;
            group = json!({ "id": g, "name": name, "hooks": hooks });
        }
    }
    Ok(Json(json!({ "own": own, "group": group })))
}

fn valid(mut h: Hooks) -> ApiResult<Hooks> {
    for s in [&mut h.before, &mut h.after] {
        *s = s.replace("\r\n", "\n");
        if s.trim().is_empty() {
            s.clear();
        }
        if s.len() > MAX_SCRIPT {
            return Err(ApiError::bad("script trop long (64 Kio au plus)"));
        }
        if s.contains('\0') {
            return Err(ApiError::bad("script invalide"));
        }
    }
    if h.checks.len() > MAX_CHECKS {
        return Err(ApiError::bad("20 vérifications au plus"));
    }
    for c in &mut h.checks {
        match c {
            ServiceCheck::Service { name } => {
                *name = name.trim().to_string();
                let ok = !name.is_empty()
                    && name.len() <= 256
                    && !name.starts_with('-')
                    && !name.chars().any(|c| c.is_control() || "/\\\"'".contains(c));
                if !ok {
                    return Err(ApiError::bad("nom de service invalide"));
                }
            }
            ServiceCheck::Port { port } if *port == 0 => {
                return Err(ApiError::bad("port invalide (1 à 65535)"))
            }
            ServiceCheck::Port { .. } => {}
            ServiceCheck::Web { url } => {
                *url = url.trim().to_string();
                let ok = url.len() <= 1024
                    && url::Url::parse(url).is_ok_and(|p| {
                        matches!(p.scheme(), "http" | "https")
                            && p.host().is_some()
                            && p.username().is_empty()
                            && p.password().is_none()
                    });
                if !ok {
                    return Err(ApiError::bad(
                        "adresse de page invalide : http:// ou https://, sans mot de passe",
                    ));
                }
            }
        }
    }
    let mut seen: Vec<ServiceCheck> = vec![];
    h.checks.retain(|c| {
        let new = !seen.contains(c);
        seen.push(c.clone());
        new
    });
    Ok(h)
}

pub async fn save(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
    Json(h): Json<Hooks>,
) -> ApiResult<Json<Hooks>> {
    u.need_admin()?;
    let name = target(&st.db, &scope, &id).await?;
    let h = valid(h)?;
    sqlx::query(
        "INSERT INTO hooks (scope, scope_id, before, after, checks, updated_at, updated_by) VALUES (?,?,?,?,?,?,?)
         ON CONFLICT (scope, scope_id) DO UPDATE SET before = excluded.before, after = excluded.after,
           checks = excluded.checks, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(&scope)
    .bind(&id)
    .bind(&h.before)
    .bind(&h.after)
    .bind(json!(h.checks).to_string())
    .bind(db::now())
    .bind(&u.username)
    .execute(&st.db)
    .await?;
    // Les scripts eux-mêmes ne vont pas dans l'audit, que d'autres comptes lisent.
    let yes = |s: &str| if s.is_empty() { "non" } else { "oui" };
    let details = format!(
        "script avant : {}, script après : {}, vérifications : {}",
        yes(&h.before),
        yes(&h.after),
        h.checks.len()
    );
    db::audit(&st.db, &u.username, "hooks.updated", &name, details).await;
    Ok(Json(h))
}

pub async fn delete(
    State(st): State<Shared>,
    u: CurrentUser,
    Path((scope, id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let name = target(&st.db, &scope, &id).await?;
    remove(&st.db, &scope, &id).await?;
    db::audit(&st.db, &u.username, "hooks.deleted", &name, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Aussi appelé quand le host ou le groupe est supprimé.
pub async fn remove(db: &Db, scope: &str, id: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM hooks WHERE scope = ? AND scope_id = ?")
        .bind(scope)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}
