//! API des sauvegardes : administrateurs seulement (un fichier contient tous les secrets).

use super::{container, restore, Settings, MIN_PASSWORD};
use crate::db;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use crate::web::mfa;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono_tz::Tz;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const MAX_UPLOAD: u64 = 4 << 30;

async fn dir(st: &AppState) -> sqlx::Result<PathBuf> {
    Ok(super::settings(&st.db)
        .await?
        .dir
        .unwrap_or_else(|| super::default_dir(&st.cfg)))
}

/// Accès au dossier hors des tâches async, sans attendre un partage réseau muet.
async fn on_disk<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> ApiResult<T> {
    tokio::time::timeout(Duration::from_secs(15), tokio::task::spawn_blocking(f))
        .await
        .map_err(|_| ApiError::bad("le dossier de sauvegarde ne répond pas"))?
        .map_err(|e| anyhow::Error::from(e).into())
}

fn bad(e: anyhow::Error) -> ApiError {
    ApiError::bad(format!("{e:#}"))
}

pub async fn list(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let d = dir(&st).await?;
    let data = st.cfg.server.data_dir.clone();
    let id = super::folder_id(&st.db, &d).await?;
    let files = on_disk(move || {
        let gone = id
            .filter(|id| super::missing(&d, id))
            .map(|_| super::not_ours(&d, &data));
        // Le dossier par défaut est créé à la première sauvegarde.
        let same = !d.exists() || super::on_server_disk(&d, &data);
        (super::list(&d), same, gone)
    })
    .await;
    let (files, same, dir_error) = match files {
        Ok(v) => v,
        Err(e) => (vec![], false, Some(e.1)),
    };
    Ok(Json(json!({
        "config": super::settings(&st.db).await?,
        "default_dir": super::default_dir(&st.cfg),
        "has_password": super::key(&st.db, &st.vault).await.ok().flatten().is_some(),
        "state": super::state(&st.db).await?,
        "running": st.backup_lock.try_lock().is_err(),
        "same_disk": same,
        "dir_error": dir_error,
        "files": files,
    })))
}

#[derive(Deserialize)]
pub struct ConfigReq {
    #[serde(flatten)]
    settings: Settings,
    /// Nouveau mot de passe des sauvegardes.
    #[serde(default)]
    password: Option<String>,
    /// Mot de passe du compte, demandé pour changer celui des sauvegardes.
    #[serde(default)]
    account_password: String,
    /// Garder ce dossier même si son témoin a disparu (disque remplacé, dossier vidé).
    #[serde(default)]
    accept_dir: bool,
}

pub async fn configure(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<ConfigReq>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let mut s = r.settings;
    if chrono::NaiveTime::parse_from_str(&s.time, "%H:%M").is_err() {
        return Err(ApiError::bad("heure invalide (HH:MM)"));
    }
    if s.timezone.parse::<Tz>().is_err() {
        return Err(ApiError::bad("fuseau horaire inconnu"));
    }
    if !(1..=365).contains(&s.keep) {
        return Err(ApiError::bad("gardez entre 1 et 365 sauvegardes"));
    }
    s.dir = s
        .dir
        .filter(|d| !d.as_os_str().is_empty() && *d != super::default_dir(&st.cfg));
    let mut new_folder = false;
    if let Some(d) = &s.dir {
        if !d.is_absolute() || d.components().any(|c| c == std::path::Component::ParentDir) {
            return Err(ApiError::bad(
                "indiquez un chemin complet, par exemple /mnt/nas/homeostat",
            ));
        }
        let private = [st.cfg.pki_dir(), st.cfg.server.data_dir.join("restore")];
        if *d == st.cfg.server.data_dir || private.iter().any(|p| d.starts_with(p)) {
            return Err(ApiError::bad("ce dossier est réservé au serveur"));
        }
        let id = super::folder_id(&st.db, d).await?;
        let (d, data, accept) = (d.clone(), st.cfg.server.data_dir.clone(), r.accept_dir);
        let known = on_disk(move || {
            let gone = id.as_ref().is_some_and(|id| super::missing(&d, id));
            if gone && !accept {
                return Err(ApiError::conflict(match super::on_server_disk(&d, &data) || !d.exists() {
                    true => format!("{} ne contient plus le fichier témoin de Homeostat : le partage n'est sans doute pas monté.", d.display()),
                    false => format!("{} n'est pas le dossier déjà utilisé : un autre disque ou partage est monté là, ou il a été vidé.", d.display()),
                }));
            }
            super::check_dir(&d).map_err(bad)?;
            Ok(id.is_some() && !gone)
        })
        .await??;
        new_folder = !known;
    }
    let new = r.password.filter(|p| !p.is_empty());
    if let Some(p) = &new {
        // Sans cette vérification, une session volée suffirait à emporter toute la base.
        mfa::confirm_password(&st, &u, &r.account_password).await?;
        if p.chars().count() < MIN_PASSWORD || p.chars().count() > 256 {
            return Err(ApiError::bad(format!(
                "mot de passe des sauvegardes : {MIN_PASSWORD} caractères au moins"
            )));
        }
        let p = p.clone();
        let key = tokio::task::spawn_blocking(move || container::Key::new(&p))
            .await
            .map_err(anyhow::Error::from)??;
        let sealed = st.vault.seal(
            &serde_json::to_vec(&key).map_err(anyhow::Error::from)?,
            super::SECRET_KEY,
        )?;
        db::set_setting(&st.db, super::SECRET_KEY, &sealed).await?;
    } else if s.enabled && super::key(&st.db, &st.vault).await?.is_none() {
        return Err(ApiError::bad("choisissez le mot de passe des sauvegardes"));
    }
    if let Some(d) = s.dir.clone().filter(|_| new_folder) {
        let to = d.clone();
        let id = on_disk(move || super::mark(&to)).await?.map_err(bad)?;
        let f = super::Folder {
            dir: d,
            id,
            // L'interface affiche déjà où se trouve le dossier.
            tell_local: false,
        };
        super::save_folder(&st.db, &f).await?;
    }
    let old = super::settings(&st.db).await?;
    db::set_setting(&st.db, super::CONFIG_KEY, &json!(s).to_string()).await?;
    if s.enabled && (!old.enabled || old.time != s.time || old.timezone != s.timezone) {
        // Première sauvegarde au prochain créneau, pas tout de suite.
        let mut state = super::state(&st.db).await?;
        state.slot = Some(db::now());
        super::save_state(&st.db, &state).await?;
    }
    let dir = s.dir.unwrap_or_else(|| super::default_dir(&st.cfg));
    db::audit(
        &st.db,
        &u.username,
        "backup.config",
        "",
        format!(
            "active={} heure={} {} dossier={} garder={}{}",
            s.enabled,
            s.time,
            s.timezone,
            dir.display(),
            s.keep,
            if new.is_some() {
                " nouveau mot de passe"
            } else {
                ""
            }
        ),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn run_now(State(st): State<Shared>, u: CurrentUser) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    // À part : une page fermée ne doit pas interrompre l'écriture.
    let s = st.clone();
    let name = tokio::spawn(async move { super::run(&s).await })
        .await
        .map_err(anyhow::Error::from)?
        .map_err(bad)?;
    db::audit(&st.db, &u.username, "backup.created", &name, "").await;
    Ok(Json(json!({ "name": name })))
}

/// Chemin d'une sauvegarde existante.
async fn existing(st: &AppState, name: &str) -> ApiResult<PathBuf> {
    if !super::valid_name(name) {
        return Err(ApiError::not_found());
    }
    let p = dir(st).await?.join(name);
    let q = p.clone();
    match on_disk(move || q.symlink_metadata().is_ok_and(|m| m.is_file())).await? {
        true => Ok(p),
        false => Err(ApiError::not_found()),
    }
}

pub async fn download(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    u.need_admin()?;
    let path = existing(&st, &name).await?;
    let f = tokio::fs::File::open(path)
        .await
        .map_err(anyhow::Error::from)?;
    let len = f.metadata().await.map_err(anyhow::Error::from)?.len();
    db::audit(&st.db, &u.username, "backup.downloaded", &name, "").await;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(f)),
    ))
}

pub async fn delete(
    State(st): State<Shared>,
    u: CurrentUser,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let path = existing(&st, &name).await?;
    on_disk(move || std::fs::remove_file(path))
        .await?
        .map_err(|e| ApiError::bad(format!("suppression impossible : {e}")))?;
    db::audit(&st.db, &u.username, "backup.deleted", &name, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Reçoit un fichier. Le mot de passe vient ensuite, avec `open`.
pub async fn import(
    State(st): State<Shared>,
    u: CurrentUser,
    body: Body,
) -> ApiResult<Json<Value>> {
    u.need_admin()?;
    let _one = st
        .restore_lock
        .try_lock()
        .map_err(|_| ApiError::conflict("une restauration est déjà en préparation"))?;
    super::clean_staged(&st.cfg).map_err(bad)?;
    let path = restore::upload_path(&st.cfg);
    if let Some(d) = path.parent() {
        super::private_dir(d).map_err(anyhow::Error::from)?;
    }
    let r: ApiResult<container::Header> = async {
        let mut f =
            tokio::fs::File::from_std(super::create_private(&path).map_err(anyhow::Error::from)?);
        let mut body = body.into_data_stream();
        let mut size = 0u64;
        while let Some(part) = body.next().await {
            let part = part.map_err(|e| ApiError::bad(format!("envoi interrompu : {e}")))?;
            size += part.len() as u64;
            if size > MAX_UPLOAD {
                return Err(ApiError::bad("fichier trop gros"));
            }
            f.write_all(&part)
                .await
                .map_err(|e| ApiError::bad(format!("écriture impossible : {e}")))?;
        }
        f.flush().await.map_err(anyhow::Error::from)?;
        let mut f = std::fs::File::open(&path).map_err(anyhow::Error::from)?;
        Ok(container::read_header(&mut f).map_err(bad)?.0)
    }
    .await;
    if r.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    let h = r?;
    Ok(Json(
        json!({ "created_at": h.created_at, "host": h.host, "version": h.version }),
    ))
}

#[derive(Deserialize)]
pub struct OpenReq {
    /// Sauvegarde du dossier. Absent : le fichier envoyé.
    name: Option<String>,
    password: String,
}

/// Déchiffre, vérifie et décrit ce qui serait restauré.
pub async fn open(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<OpenReq>,
) -> ApiResult<Json<restore::Summary>> {
    u.need_admin()?;
    let _one = st
        .restore_lock
        .try_lock()
        .map_err(|_| ApiError::conflict("une restauration est déjà en préparation"))?;
    let path = match &r.name {
        Some(n) => existing(&st, n).await?,
        None => restore::upload_path(&st.cfg),
    };
    if !path.is_file() {
        return Err(ApiError::bad("envoyez d'abord un fichier"));
    }
    let s = super::stage(
        &st.cfg,
        &st.cfg_path,
        path,
        r.password,
        Some(&st.db),
        &u.username,
    )
    .await
    .map_err(bad)?;
    Ok(Json(s))
}

#[derive(Deserialize)]
pub struct RestoreReq {
    id: String,
}

/// Confirme et redémarre le serveur, qui met la sauvegarde en place.
pub async fn restore(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<RestoreReq>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let _one = st
        .restore_lock
        .try_lock()
        .map_err(|_| ApiError::conflict("une restauration est déjà en préparation"))?;
    let s = super::confirm(&st.cfg, &r.id).map_err(bad)?;
    db::audit(
        &st.db,
        &u.username,
        "backup.restore",
        &s.host,
        format!("sauvegarde du {}", s.created_at),
    )
    .await;
    let st = st.clone();
    tokio::spawn(async move {
        // Laisse partir la réponse.
        tokio::time::sleep(Duration::from_secs(1)).await;
        st.restart.notify_one();
    });
    Ok(StatusCode::ACCEPTED)
}

/// Abandonne une restauration préparée : la copie déchiffrée est effacée.
pub async fn cancel(State(st): State<Shared>, u: CurrentUser) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let _one = st
        .restore_lock
        .try_lock()
        .map_err(|_| ApiError::conflict("une restauration est en préparation"))?;
    super::clean_staged(&st.cfg).map_err(bad)?;
    Ok(StatusCode::NO_CONTENT)
}
