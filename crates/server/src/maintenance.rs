//! Mode maintenance d'un host : jusqu'à l'heure choisie, ni nouvelle alerte ni notification.
//! Ce qui dure encore à la fin est signalé à ce moment-là. Les patchs continuent.

use crate::access::{Area, Right};
use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, Shared};
use crate::web::api::{host_for, HostRow};
use crate::web::auth::CurrentUser;
use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use serde::Deserialize;

const MAX_DAYS: i64 = 30;

pub async fn active(db: &Db, host_id: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM hosts WHERE id = ? AND maintenance_until > ?)")
        .bind(host_id)
        .bind(db::now())
        .fetch_one(db)
        .await
}

#[derive(Deserialize)]
pub struct Until {
    /// `null` : fin de la maintenance.
    until: Option<String>,
}

pub async fn set(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(id): Path<String>,
    Json(b): Json<Until>,
) -> ApiResult<Json<HostRow>> {
    let h = host_for(&st, &u, &id, Area::Alerts, Right::Write).await?;
    let until = match &b.until {
        None => None,
        Some(t) => {
            let now = Utc::now();
            let t = db::parse(t)
                .filter(|t| *t > now && *t <= now + Duration::days(MAX_DAYS))
                .ok_or_else(|| ApiError::bad("fin de maintenance invalide (30 jours au plus)"))?;
            Some(db::fmt(t))
        }
    };
    sqlx::query("UPDATE hosts SET maintenance_until = ? WHERE id = ?")
        .bind(&until)
        .bind(&id)
        .execute(&st.db)
        .await?;
    let details = match &until {
        Some(t) => format!("maintenance jusqu'au {t}"),
        None => "fin de la maintenance".into(),
    };
    db::audit(&st.db, &u.username, "host.maintenance", &h.name, details).await;
    crate::alerts::check_host(&st, &id).await;
    host_for(&st, &u, &id, Area::Alerts, Right::Read)
        .await
        .map(Json)
}
