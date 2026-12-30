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
    /// Accepter les scripts que le serveur demande de lancer avant et après un patch.
    /// `false` : un patch qui en comporte est refusé.
    pub scripts: bool,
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
            scripts: true,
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
            let base = PathBuf::from(
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()),
            )
            .join("Homeostat");
            Paths {
                config: base.join("agent.toml"),
                data: base.clone(),
                logs: base.join("logs"),
            }
        }
        #[cfg(not(windows))]
        {
            Paths {
                config: "/etc/homeostat/agent.toml".into(),
                data: "/var/lib/homeostat-agent".into(),
                logs: "/var/log/homeostat-agent".into(),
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
    /// Derniers réglages reçus du serveur.
    pub fn settings(&self) -> PathBuf {
        self.data.join("settings.json")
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
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("lecture de {}", path.display()))?;
        toml::from_str(&s).with_context(|| format!("syntaxe de {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let body = format!(
            "# Homeostat agent — généré automatiquement\n{}",
            toml::to_string_pretty(self)?
        );
        write_private(path, body.as_bytes())
    }
}

/// Écrit un fichier de façon atomique et durable (fichier temporaire, synchronisation,
/// renommage) : après une coupure, c'est l'ancien contenu ou le nouveau, jamais un fichier vide.
/// Créé d'emblée en 0600 sous Unix : jamais lisible par un autre compte, même brièvement.
pub fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("f")
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("création de {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("remplacement de {}", path.display()))?;
    // Le renommage lui-même n'est sur le disque qu'une fois le dossier synchronisé.
    #[cfg(unix)]
    if let Some(d) = path.parent() {
        std::fs::File::open(d)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("synchronisation de {}", d.display()))?;
    }
    Ok(())
}

/// Verrouille les droits des répertoires et fichiers de l'agent (à chaque démarrage :
/// corrige une installation manuelle ou des droits modifiés depuis).
pub fn lock_down(paths: &Paths) {
    let _ = std::fs::create_dir_all(&paths.data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, mode: u32| {
            if p.exists() {
                if let Err(e) = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)) {
                    tracing::warn!("droits de {} : {e}", p.display());
                }
            }
        };
        set(&paths.data, 0o700);
        set(&paths.logs, 0o750);
        set(&paths.config, 0o600);
        set(&paths.key(), 0o600);
        set(&paths.tmp(), 0o700);
    }
    #[cfg(windows)]
    {
        // C:\ProgramData\Homeostat : SYSTEM et Administrateurs uniquement, sans héritage
        // (le dossier contient la clé privée, la config et les scripts exécutés en SYSTEM).
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let out = std::process::Command::new(format!(r"{root}\System32\icacls.exe"))
            .arg(&paths.data)
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "/Q",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(
                "icacls {} : code {:?}",
                paths.data.display(),
                o.status.code()
            ),
            Err(e) => tracing::warn!("icacls {} : {e}", paths.data.display()),
        }
    }
}
