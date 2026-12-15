//! Configuration et chemins de l'agent.

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// `https://serveur:7171`
    pub server_url: String,
    /// Empreinte SHA-256 de la CA du serveur (`sha256:…`), épinglée à l'enrôlement.
    pub ca_fingerprint: String,
    /// Jeton d'enrôlement à usage unique (supprimé après enrôlement).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enroll_token: Option<String>,
    /// Intervalle de scan par défaut tant que le serveur n'en a pas fourni.
    pub scan_interval_minutes: u32,
    pub log_level: String,
    /// Ignore la vérification du nom dans le certificat serveur (la chaîne vers la CA
    /// épinglée reste vérifiée). Utile si le serveur est joint par une IP non prévue.
    pub relaxed_hostname_check: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            ca_fingerprint: String::new(),
            enroll_token: None,
            scan_interval_minutes: 60,
            log_level: "info".into(),
            relaxed_hostname_check: true,
        }
    }
}

pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
    pub logs: PathBuf,
}

impl Paths {
    pub fn default_for_os() -> Self {
        #[cfg(windows)]
        {
            let base = PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("Patchwarden");
            Paths { config: base.join("agent.toml"), data: base.clone(), logs: base.join("logs") }
        }
        #[cfg(not(windows))]
        {
            Paths {
                config: "/etc/patchwarden/agent.toml".into(),
                data: "/var/lib/patchwarden-agent".into(),
                logs: "/var/log/patchwarden-agent".into(),
            }
        }
    }
    pub fn cert(&self) -> PathBuf {
        self.data.join("agent.crt")
    }
    pub fn key(&self) -> PathBuf {
        self.data.join("agent.key")
    }
    pub fn ca(&self) -> PathBuf {
        self.data.join("ca.crt")
    }
    pub fn host_id(&self) -> PathBuf {
        self.data.join("host_id")
    }
    pub fn tmp(&self) -> PathBuf {
        self.data.join("tmp")
    }
    pub fn is_enrolled(&self) -> bool {
        self.cert().exists() && self.key().exists() && self.ca().exists()
    }
}

impl AgentConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let s = std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
        toml::from_str(&s).with_context(|| format!("syntaxe de {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let body = format!("# Patchwarden agent — généré automatiquement\n{}", toml::to_string_pretty(self)?);
        std::fs::write(path, body)?;
        restrict(path);
        Ok(())
    }
}

/// Restreint les droits d'un fichier sensible (0600 sous Unix ; héritage
/// de C:\ProgramData\Patchwarden, verrouillé par l'installeur, sous Windows).
pub fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
