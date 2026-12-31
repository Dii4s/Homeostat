//! Scripts d'installation agents + téléchargement des binaires/paquets agents.
//! Servis sur 7171 (épinglage du certificat) et 7272, le temps qu'ils servent.

use crate::db;
use crate::pki;
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::tlsserve::PeerCert;
use crate::web::auth::CurrentUser;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use homeostat_common::{older, sha256_hex, JobKind};
use serde::Serialize;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const INSTALL_SH: &str = include_str!("../../../packaging/scripts/install-agent.sh");
pub const INSTALL_PS1: &str = include_str!("../../../packaging/scripts/install-agent.ps1");

/// Après un enrôlement, les fichiers restent servis ce temps : l'installation peut se finir ou
/// être relancée.
const AFTER_ENROLL_MINUTES: i64 = 30;

/// Un host attend son agent, ou vient de le recevoir.
async fn installing(db: &db::Db) -> sqlx::Result<bool> {
    let now = Utc::now();
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hosts
          WHERE (enroll_token_hash IS NOT NULL AND enroll_expires_at > ?)
             OR (enroll_token_used_hash IS NOT NULL AND enrolled_at > ?))",
    )
    .bind(db::fmt(now))
    .bind(db::fmt(now - Duration::minutes(AFTER_ENROLL_MINUTES)))
    .fetch_one(db)
    .await
}

/// Agent enrôlé, reconnu à son certificat.
async fn enrolled(db: &db::Db, cert: &[u8]) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hosts
          WHERE (cert_fingerprint = ?1 OR cert_fingerprint_prev = ?1) AND status = 'active')",
    )
    .bind(pki::client_fingerprint(cert))
    .fetch_one(db)
    .await
}

/// Hors installation, ces fichiers n'existent que pour les agents enrôlés, qui se mettent à jour
/// avec, et pour un administrateur connecté.
async fn when_needed(State(st): State<Shared>, req: Request, next: Next) -> ApiResult<Response> {
    let (mut parts, body) = req.into_parts();
    let mut open = installing(&st.db).await?;
    if !open && parts.uri.path().starts_with("/downloads/") {
        if let Some(PeerCert(Some(cert))) = parts.extensions.get::<PeerCert>() {
            open = enrolled(&st.db, cert).await?;
        }
    }
    if !open {
        let user = CurrentUser::from_request_parts(&mut parts, &st).await;
        open = user.is_ok_and(|u| u.access.admin);
    }
    let mut r = if open {
        next.run(Request::from_parts(parts, body)).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    };
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

pub fn install_routes(st: &Shared) -> Router<Shared> {
    Router::new()
        .route(
            "/install.sh",
            get(|State(st): State<Shared>| async move {
                (
                    [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
                    st.language.script(INSTALL_SH),
                )
            }),
        )
        .route(
            "/install.ps1",
            get(|State(st): State<Shared>| async move {
                (
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    st.language.script(INSTALL_PS1),
                )
            }),
        )
        .route("/downloads/{file}", get(download))
        .route("/api/v1/downloads", get(list))
        .route_layer(axum::middleware::from_fn_with_state(
            st.clone(),
            when_needed,
        ))
}

#[derive(Serialize)]
pub struct DownloadEntry {
    pub name: String,
    pub size: u64,
}

pub fn list_downloads(st: &AppState) -> Vec<DownloadEntry> {
    let Ok(rd) = std::fs::read_dir(&st.cfg.server.downloads_dir) else {
        return vec![];
    };
    let mut v: Vec<DownloadEntry> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| DownloadEntry {
            name: e.file_name().to_string_lossy().into_owned(),
            size: e.metadata().map(|m| m.len()).unwrap_or(0),
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Architectures dont ce serveur a l'agent, par système.
pub fn agent_archs(st: &AppState) -> serde_json::Value {
    let files = list_downloads(st);
    let archs = |patterns: &[(&str, &str)]| -> Vec<String> {
        let mut v: Vec<String> = files
            .iter()
            .filter_map(|f| {
                patterns
                    .iter()
                    .find_map(|(a, b)| f.name.strip_prefix(a)?.strip_suffix(b))
                    .filter(|a| a.chars().all(|c| c.is_ascii_alphanumeric()))
                    .map(String::from)
            })
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    serde_json::json!({
        "debian": archs(&[("homeostat-agent_", ".deb"), ("homeostat-agent-linux-", "")]),
        "windows": archs(&[("homeostat-agent-windows-", ".exe")]),
    })
}

/// Job de mise à jour de l'agent d'un host vers celui que sert ce serveur.
pub async fn agent_job(st: &AppState, host_id: &str) -> ApiResult<JobKind> {
    let (os, arch, current, able): (String, Option<String>, Option<String>, bool) =
        sqlx::query_as("SELECT os, arch, agent_version, self_update FROM hosts WHERE id = ?")
            .bind(host_id)
            .fetch_one(&st.db)
            .await?;
    let current = current.unwrap_or_default();
    if !older(&current, VERSION) {
        return Err(ApiError::bad(format!(
            "l'agent {current} n'est pas plus ancien que le serveur"
        )));
    }
    if !able {
        return Err(ApiError::bad(format!(
            "l'agent {current} ne sait pas se mettre à jour seul : relancez une fois la commande d'installation (« Réenrôler »)"
        )));
    }
    let arch = match arch.unwrap_or_default().to_lowercase().as_str() {
        "x86_64" | "amd64" | "" => "amd64".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        a => a.chars().filter(char::is_ascii_alphanumeric).collect(),
    };
    let names = if os == "windows" {
        vec![format!("homeostat-agent-windows-{arch}.exe")]
    } else {
        vec![
            format!("homeostat-agent_{arch}.deb"),
            format!("homeostat-agent-linux-{arch}"),
        ]
    };
    for file in names {
        if let Ok(data) = tokio::fs::read(st.cfg.server.downloads_dir.join(&file)).await {
            return Ok(JobKind::Agent {
                version: VERSION.into(),
                file,
                sha256: sha256_hex(&data),
            });
        }
    }
    Err(ApiError::bad(format!(
        "ce serveur n'a pas d'agent pour {os} {arch}"
    )))
}

async fn list(State(st): State<Shared>) -> Json<Vec<DownloadEntry>> {
    Json(list_downloads(&st))
}

async fn download(
    State(st): State<Shared>,
    Path(file): Path<String>,
) -> ApiResult<impl IntoResponse> {
    if file.contains('/') || file.contains('\\') || file.starts_with('.') {
        return Err(ApiError::bad("nom de fichier invalide"));
    }
    let path = st.cfg.server.downloads_dir.join(&file);
    let data = tokio::fs::read(&path)
        .await
        .map_err(|_| ApiError::not_found())?;
    let mime = mime_guess::from_path(&path)
        .first_or_octet_stream()
        .to_string();
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}\""),
            ),
        ],
        data,
    ))
}

#[derive(Serialize)]
pub struct InstallCommands {
    pub debian: String,
    pub windows: String,
    pub server_url: String,
    pub ca_fingerprint: String,
}

/// Commandes « copier-coller » affichées lors de l'ajout d'un hôte, une par adresse du serveur.
pub async fn install_commands(st: &AppState, token: &str) -> sqlx::Result<Vec<InstallCommands>> {
    Ok(crate::addresses::urls(st)
        .await?
        .into_iter()
        .map(|url| commands_for(st, url, token))
        .collect())
}

fn commands_for(st: &AppState, url: String, token: &str) -> InstallCommands {
    let ca = &st.pki.ca_fingerprint;
    let pin = &st.pki.server_spki_pin;
    let thumb = &st.pki.server_cert_sha256;
    // Une Debian minimale ou un conteneur Proxmox n'a pas sudo : on y est déjà root.
    let debian = format!(
        "curl -fsSL -k --pinnedpubkey '{pin}' {url}/install.sh | $([ $(id -u) = 0 ] || echo sudo) bash -s -- --server {url} --token {token} --ca-fingerprint {ca} --pin '{pin}'"
    );
    let windows = format!(
        "$fp='{thumb}'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
[Net.ServicePointManager]::ServerCertificateValidationCallback={{param($s,$c,$h,$e) (-join ([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData())|ForEach-Object {{$_.ToString('X2')}})) -eq $fp}}; \
$wc=New-Object Net.WebClient; $wc.Encoding=[Text.Encoding]::UTF8; iex $wc.DownloadString('{url}/install.ps1'); \
Install-HomeostatAgent -Server '{url}' -Token '{token}' -CaFingerprint '{ca}'"
    );
    InstallCommands {
        debian,
        windows,
        server_url: url,
        ca_fingerprint: ca.clone(),
    }
}
