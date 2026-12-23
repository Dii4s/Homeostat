//! Adresses par lesquelles les agents joignent le serveur : le nom (`server.public_host`)
//! d'abord, puis des adresses de secours, une IP en général.
//!
//! Une IP est aussi sûre que le nom : l'agent vérifie dans les deux cas que le serveur
//! présente un certificat signé par la CA interne, dont il connaît l'empreinte.

use crate::access::{Area, Right};
use crate::db::{self, Db};
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv6Addr, UdpSocket};
use url::Host;

const KEY: &str = "agent_addresses";
const MAX: usize = 5;

fn in_docker() -> bool {
    std::path::Path::new("/.dockerenv").exists()
}

/// IP de cette machine sur son réseau principal. Aucun paquet n'est envoyé : c'est la table de
/// routage qui répond. `None` dans un conteneur, où l'IP n'est pas joignable de l'extérieur.
fn detect() -> Option<IpAddr> {
    if in_docker() {
        return None;
    }
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    s.local_addr()
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

/// `10.0.0.5`, `10.0.0.5:7171`, `patch.lan`, `fd00::1`, `[fd00::1]:7171` → `hôte:port`.
fn normalize(raw: &str, default_port: u16) -> Option<String> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        return Some(format!("[{ip}]:{default_port}"));
    }
    if raw.contains(['/', '@', '?', '#', ' ']) {
        return None;
    }
    let u = url::Url::parse(&format!("https://{raw}")).ok()?;
    let host = match u.host()? {
        // `10.0.0` deviendrait 10.0.0.0 : seule l'écriture complète est acceptée.
        Host::Ipv4(ip) if raw.split(':').next() != Some(ip.to_string().as_str()) => return None,
        h => h.to_string(),
    };
    // Url masque le port 443 : relu dans la saisie.
    let port = match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
            p.parse().ok().filter(|p| *p > 0)?
        }
        _ => default_port,
    };
    Some(format!("{host}:{port}"))
}

/// Choix de l'administrateur. `None` : aucun, l'IP détectée sert de secours.
async fn chosen(db: &Db) -> sqlx::Result<Option<Vec<String>>> {
    Ok(db::setting(db, KEY)
        .await?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

/// L'IP de secours est automatique, mais introuvable pour l'instant.
pub async fn undetected(db: &Db) -> sqlx::Result<bool> {
    Ok(!in_docker() && detect().is_none() && chosen(db).await?.is_none())
}

/// Adresses de secours, `hôte:port`.
pub async fn fallbacks(db: &Db, cfg: &crate::config::Config) -> sqlx::Result<Vec<String>> {
    let port = cfg.server.public_agent_port;
    let main = normalize(&cfg.server.public_host, port);
    let mut out = match chosen(db).await? {
        Some(list) => list,
        None => detect()
            .and_then(|ip| normalize(&ip.to_string(), port))
            .into_iter()
            .collect(),
    };
    out.retain(|a| Some(a) != main.as_ref());
    Ok(out)
}

/// Toutes les URL du canal agents, dans l'ordre d'essai.
pub async fn urls(st: &AppState) -> sqlx::Result<Vec<String>> {
    let mut v = vec![st.cfg.agent_url()];
    v.extend(
        fallbacks(&st.db, &st.cfg)
            .await?
            .into_iter()
            .map(|a| format!("https://{a}")),
    );
    Ok(v)
}

/// Pour l'écran des paramètres.
pub async fn describe(st: &AppState) -> ApiResult<Value> {
    Ok(json!({
        "main": st.cfg.agent_url(),
        "fallbacks": fallbacks(&st.db, &st.cfg).await?,
        "automatic": chosen(&st.db).await?.is_none(),
        "detected": detect().map(|ip| ip.to_string()),
    }))
}

#[derive(Deserialize)]
pub struct AddressesReq {
    /// `null` : revenir à l'IP détectée. Liste vide : seulement le nom.
    fallbacks: Option<Vec<String>>,
}

pub async fn save(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(r): Json<AddressesReq>,
) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    let detail = match r.fallbacks {
        None => {
            sqlx::query("DELETE FROM settings WHERE key = ?")
                .bind(KEY)
                .execute(&st.db)
                .await?;
            "IP détectée".to_string()
        }
        Some(list) => {
            let mut out: Vec<String> = vec![];
            for a in list.iter().filter(|a| !a.trim().is_empty()) {
                let a = normalize(a, st.cfg.server.public_agent_port).ok_or_else(|| {
                    ApiError::bad(format!(
                        "adresse invalide : {} (nom ou IP, port facultatif)",
                        a.trim()
                    ))
                })?;
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            if out.len() > MAX {
                return Err(ApiError::bad(format!("{MAX} adresses de secours au plus")));
            }
            db::set_setting(&st.db, KEY, &json!(out).to_string()).await?;
            if out.is_empty() {
                "nom seulement".into()
            } else {
                out.join(", ")
            }
        }
    };
    db::audit(&st.db, &u.username, "settings.addresses", "", detail).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn addresses_are_normalized() {
        let n = |a| normalize(a, 7171);
        assert_eq!(n(" 10.0.0.5 ").as_deref(), Some("10.0.0.5:7171"));
        assert_eq!(n("10.0.0.5:443").as_deref(), Some("10.0.0.5:443"));
        assert_eq!(n("Patch.LAN").as_deref(), Some("patch.lan:7171"));
        assert_eq!(n("fd00::1").as_deref(), Some("[fd00::1]:7171"));
        assert_eq!(n("[fd00::1]:8000").as_deref(), Some("[fd00::1]:8000"));
        for bad in [
            "",
            "10.0.0",
            "https://x",
            "a b",
            "x/y",
            "x:0",
            "x:port",
            "a@b",
            "'; rm",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
    }
}
