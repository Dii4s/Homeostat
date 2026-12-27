//! Conteneurs Docker, vus par le moteur (agent) ou à travers Portainer (serveur).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

/// Référence d'image utilisable dans une URL : seuls ses caractères valides sont gardés.
pub fn enc(reference: &str) -> String {
    reference
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "/:@._-".contains(*c))
        .collect()
}

pub fn string(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// Projet Compose, d'après les étiquettes que Compose pose sur ses conteneurs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub dir: String,
    pub files: Vec<String>,
    pub env_files: Vec<String>,
}

/// Conteneur présent sur la machine.
#[derive(Debug, Clone)]
pub struct Found {
    pub id: String,
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub project: Option<Project>,
    pub service: Option<String>,
    pub config_hash: Option<String>,
    /// Lancé par `docker compose run` : ponctuel.
    pub oneoff: bool,
    pub running: bool,
    pub restarting: bool,
    pub restarts: i64,
    pub exit_code: i64,
    pub health: Option<String>,
    pub network_mode: String,
    /// Dernière erreur de démarrage donnée par Docker.
    pub error: String,
    pub version: Option<String>,
}

impl Found {
    pub fn parse(d: &Value) -> Option<Found> {
        let labels = &d["Config"]["Labels"];
        let label = |k: &str| string(&labels[k]);
        let list = |k: &str| -> Vec<String> {
            label(k)
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        Some(Found {
            id: string(&d["Id"])?,
            name: string(&d["Name"])?.trim_start_matches('/').to_string(),
            image: string(&d["Config"]["Image"])?,
            image_id: string(&d["Image"]).unwrap_or_default(),
            project: label("com.docker.compose.project").map(|name| Project {
                name,
                dir: label("com.docker.compose.project.working_dir").unwrap_or_default(),
                files: list("com.docker.compose.project.config_files"),
                env_files: list("com.docker.compose.project.environment_file"),
            }),
            service: label("com.docker.compose.service"),
            config_hash: label("com.docker.compose.config-hash"),
            oneoff: label("com.docker.compose.oneoff").is_some_and(|v| v == "True"),
            running: d["State"]["Running"] == json!(true),
            restarting: d["State"]["Restarting"] == json!(true),
            restarts: d["RestartCount"].as_i64().unwrap_or(0),
            exit_code: d["State"]["ExitCode"].as_i64().unwrap_or(0),
            health: string(&d["State"]["Health"]["Status"]).filter(|h| h != "none"),
            network_mode: string(&d["HostConfig"]["NetworkMode"]).unwrap_or_default(),
            error: string(&d["State"]["Error"]).unwrap_or_default(),
            version: label("org.opencontainers.image.version"),
        })
    }
}

/// Dernière ligne utile d'une sortie de docker, sans l'habillage de ses journaux.
pub fn last_line(s: &str) -> String {
    let l = s
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("aucun détail");
    let l = match l.split_once("msg=\"") {
        Some((_, m)) => m.strip_suffix('"').unwrap_or(m).replace("\\\"", "\""),
        None => l.to_string(),
    };
    l.chars().take(400).collect()
}

/// Au plus une interrogation par heure, et 60 images par tranche de 6 h.
pub fn registry_interval(images: usize) -> Duration {
    Duration::from_secs(3600.max(360 * images as u64))
}

#[derive(Debug, PartialEq)]
pub enum Health {
    Good,
    Starting,
    Bad,
    Down(String),
}

pub fn health(containers: &[&Found], was_healthy: bool) -> Health {
    if containers.is_empty() {
        return Health::Down("conteneur absent".into());
    }
    for c in containers {
        if c.restarting || c.restarts > 0 {
            return Health::Down(format!("il redémarre en boucle (code {})", c.exit_code));
        }
        if !c.running {
            return Health::Down(format!("il s'est arrêté (code {})", c.exit_code));
        }
    }
    if !was_healthy {
        return Health::Good;
    }
    let is = |s: &str| containers.iter().any(|c| c.health.as_deref() == Some(s));
    if is("unhealthy") {
        Health::Bad
    } else if is("starting") {
        Health::Starting
    } else {
        Health::Good
    }
}

/// Refus d'un registre, en clair. `None` : le registre n'a pas répondu.
pub fn registry_refusal(status: u16, message: &str) -> Option<Refusal> {
    let m = message.to_lowercase();
    if status == 429 || m.contains("toomanyrequests") || m.contains("rate limit") {
        Some(Refusal::Limit)
    } else if matches!(status, 401 | 403 | 404)
        || ["denied", "unauthorized", "not found", "manifest unknown"]
            .iter()
            .any(|w| m.contains(w))
    {
        Some(Refusal::Unknown)
    } else {
        None
    }
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// Limite de téléchargement atteinte.
    Limit,
    /// Image introuvable, ou accès refusé.
    Unknown,
}
