//! Configuration du serveur : valeurs par défaut < fichier TOML < variables d'environnement
//! (`HOMEOSTAT_<SECTION>__<CLE>`, ex : `HOMEOSTAT_SERVER__WEB_LISTEN=0.0.0.0:7272`).

use figment::providers::{Env, Format, Serialized, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/homeostat/server.toml";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub server: ServerSection,
    pub web: WebSection,
    pub log: LogSection,
    pub agents: AgentsSection,
    pub auth: AuthSection,
    pub notify: NotifySection,
    pub integrations: IntegrationsSection,
}

/// Adresses des services interrogés. Le reste se règle dans la console.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrationsSection {
    /// À changer seulement pour passer par un relais ou pour des essais.
    pub github_api: String,
    /// Listes publiques des failles : Debian (OSV), failles exploitées (CISA), Windows (MSRC).
    pub osv_url: String,
    pub kev_url: String,
    pub msrc_url: String,
}

impl Default for IntegrationsSection {
    fn default() -> Self {
        Self {
            github_api: "https://api.github.com".into(),
            osv_url: "https://osv-vulnerabilities.storage.googleapis.com".into(),
            kev_url: "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json".into(),
            msrc_url: "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifySection {
    /// URL de webhook (POST JSON `{text, content, event, host, ...}`). Vide = désactivé.
    pub webhook_url: String,
    pub on_failure: bool,
    pub on_success: bool,
    /// Événements des hosts : `host.offline`, `host.online`, `host.disk_low`,
    /// `host.reboot_timeout`, `host.reboot_failed_units`, `host.rebooted`.
    pub on_host_events: bool,
    /// API Telegram (à changer seulement pour un serveur Bot API hébergé chez soi).
    pub telegram_api: String,
}

impl Default for NotifySection {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            on_failure: true,
            on_success: false,
            on_host_events: true,
            telegram_api: "https://api.telegram.org".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    /// Écoute de l'interface web + API REST.
    pub web_listen: String,
    /// Écoute du canal agents (mTLS).
    pub agent_listen: String,
    /// Nom DNS / IP par lequel les agents joignent le serveur (utilisé dans les
    /// commandes d'installation et dans les SAN du certificat 7171).
    pub public_host: String,
    /// Noms/IP supplémentaires à ajouter au certificat du port 7171.
    pub extra_sans: Vec<String>,
    /// Port public du canal agents (si NAT/redirection, sinon 7171).
    pub public_agent_port: u16,
    /// URL publique de l'interface (OIDC, liens). Vide = déduite de la requête.
    pub public_url: String,
    pub data_dir: PathBuf,
    /// Répertoire contenant les binaires/paquets agents servis en téléchargement.
    pub downloads_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WebTls {
    /// HTTPS avec certificat auto-signé généré au premier démarrage.
    SelfSigned,
    /// HTTPS avec certificat fourni (`cert_file` / `key_file`).
    Files,
    /// HTTP clair (derrière un reverse proxy TLS).
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSection {
    pub tls: WebTls,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Durée de vie d'une session (heures).
    pub session_hours: i64,
    /// Ajoute l'attribut Secure aux cookies (auto si TLS actif).
    pub secure_cookies: Option<bool>,
    /// Déconnexion après N minutes sans action de l'utilisateur (0 = désactivé).
    pub session_idle_minutes: i64,
    /// Reverse proxies de confiance (IP ou CIDR) : seuls eux peuvent fournir
    /// X-Forwarded-For / -Proto / -Host. Vide = en-têtes ignorés.
    pub trusted_proxies: Vec<String>,
    /// Échecs de connexion tolérés (par compte + IP) avant blocage temporaire.
    pub login_max_failures: u32,
    /// Durée du blocage après trop d'échecs (minutes).
    pub lockout_minutes: i64,
    /// Connexions simultanées maximales sur le port web.
    pub max_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogSection {
    pub dir: PathBuf,
    /// Filtre tracing (`info`, `debug`, `homeostat_server=debug,info`…).
    pub level: String,
    /// Rétention des fichiers journaux (jours).
    pub retention_days: u32,
    /// Rétention de l'historique des jobs et de l'audit en base (jours).
    pub history_days: u32,
    /// Format JSON (pratique pour Loki/ELK) au lieu du texte.
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentsSection {
    /// Durée de validité d'un jeton d'enrôlement (heures).
    pub enroll_token_hours: i64,
    /// Un agent est considéré hors ligne après N secondes sans contact.
    pub offline_after_secs: i64,
    /// Durée maximale d'un job avant passage en échec (minutes).
    pub job_timeout_minutes: i64,
    /// Validité des certificats agents (jours).
    pub cert_days: i64,
    /// Délai minimal avant de relancer un patch automatique après un échec (minutes).
    pub retry_after_failure_minutes: i64,
    /// Connexions simultanées maximales sur le port agents (≈ 1 par agent en long-poll).
    pub max_connections: usize,
    /// Espace libre minimal sous Linux (`/`, `/var`), en Mio, avant alerte.
    pub disk_min_free_mb: u64,
    /// Espace libre minimal de `/boot` (un noyau + initrd ≈ 100 Mio), en Mio.
    pub boot_min_free_mb: u64,
    /// Espace libre minimal des disques Windows (mises à jour cumulatives), en Mio.
    pub windows_min_free_mb: u64,
    /// Délai laissé à une machine pour revenir après un redémarrage lancé par Homeostat.
    pub reboot_timeout_minutes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSection {
    pub local: LocalAuth,
    pub ldap: LdapAuth,
    pub oidc: OidcAuth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalAuth {
    pub enabled: bool,
    /// Mot de passe initial de `admin` (sinon généré aléatoirement).
    pub initial_admin_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LdapAuth {
    pub enabled: bool,
    /// `ldap://dc01.corp.lan:389` ou `ldaps://dc01.corp.lan:636`.
    pub url: String,
    pub starttls: bool,
    /// Ne pas vérifier le certificat LDAPS (labo uniquement).
    pub insecure_skip_verify: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_base_dn: String,
    /// `{username}` est remplacé (échappé) par l'identifiant saisi.
    pub user_filter: String,
    pub display_name_attr: String,
    pub group_attr: String,
    /// DN (ou CN) des groupes mappés aux rôles.
    pub admin_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    /// Rôle attribué si l'utilisateur n'est dans aucun groupe mappé
    /// (`none` = accès refusé).
    pub default_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OidcAuth {
    pub enabled: bool,
    /// Libellé du bouton sur la page de connexion.
    pub label: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// URL de retour, ex : `https://patch.lan:7272/auth/oidc/callback`.
    /// Vide = `<public_url>/auth/oidc/callback`.
    pub redirect_url: String,
    pub scopes: Vec<String>,
    pub username_claim: String,
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    pub default_role: String,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            web_listen: "0.0.0.0:7272".into(),
            agent_listen: "0.0.0.0:7171".into(),
            public_host: String::new(),
            extra_sans: vec![],
            public_agent_port: homeostat_common::DEFAULT_AGENT_PORT,
            public_url: String::new(),
            data_dir: "/var/lib/homeostat".into(),
            downloads_dir: "/usr/share/homeostat/agents".into(),
        }
    }
}

impl Default for WebSection {
    fn default() -> Self {
        Self {
            tls: WebTls::SelfSigned,
            cert_file: None,
            key_file: None,
            session_hours: 12,
            secure_cookies: None,
            session_idle_minutes: 60,
            trusted_proxies: vec![],
            login_max_failures: 5,
            lockout_minutes: 15,
            max_connections: 1024,
        }
    }
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            dir: "/var/log/homeostat".into(),
            level: "info".into(),
            retention_days: 30,
            history_days: 180,
            json: false,
        }
    }
}

impl Default for AgentsSection {
    fn default() -> Self {
        Self {
            enroll_token_hours: 24,
            offline_after_secs: 180,
            job_timeout_minutes: 240,
            cert_days: 365,
            retry_after_failure_minutes: 60,
            max_connections: 20000,
            disk_min_free_mb: 1024,
            boot_min_free_mb: 200,
            windows_min_free_mb: 10240,
            reboot_timeout_minutes: 15,
        }
    }
}

impl Default for LocalAuth {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_admin_password: None,
        }
    }
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            local: LocalAuth::default(),
            ldap: LdapAuth {
                user_filter: "(&(objectClass=user)(sAMAccountName={username}))".into(),
                display_name_attr: "displayName".into(),
                group_attr: "memberOf".into(),
                default_role: "none".into(),
                ..Default::default()
            },
            oidc: OidcAuth {
                label: "Connexion SSO".into(),
                scopes: vec![
                    "openid".into(),
                    "profile".into(),
                    "email".into(),
                    "groups".into(),
                ],
                username_claim: "preferred_username".into(),
                groups_claim: "groups".into(),
                default_role: "none".into(),
                ..Default::default()
            },
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut fig = Figment::from(Serialized::defaults(Config::default()));
        if path.exists() {
            fig = fig.merge(Toml::file(path));
        }
        fig = fig.merge(Env::prefixed("HOMEOSTAT_").split("__"));
        let mut cfg: Config = fig.extract()?;
        if cfg.server.public_host.is_empty() {
            cfg.server.public_host = hostname();
        }
        Ok(cfg)
    }

    pub fn secure_cookies(&self) -> bool {
        self.web
            .secure_cookies
            .unwrap_or(self.web.tls != WebTls::Off)
    }

    pub fn pki_dir(&self) -> PathBuf {
        self.server.data_dir.join("pki")
    }

    pub fn db_path(&self) -> PathBuf {
        self.server.data_dir.join("homeostat.db")
    }

    /// URL de l'interface, pour les liens des notifications.
    pub fn web_url(&self) -> String {
        if !self.server.public_url.is_empty() {
            return self.server.public_url.trim_end_matches('/').to_string();
        }
        let scheme = if self.web.tls == WebTls::Off {
            "http"
        } else {
            "https"
        };
        let port = self.server.web_listen.rsplit(':').next().unwrap_or("7272");
        format!("{scheme}://{}:{port}", self.server.public_host)
    }

    /// URL du canal agents telle qu'elle apparaît dans les commandes d'installation.
    pub fn agent_url(&self) -> String {
        format!(
            "https://{}:{}",
            self.server.public_host, self.server.public_agent_port
        )
    }
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".into())
}

/// Configuration d'exemple écrite par `homeostat-server init-config`.
pub const SAMPLE_CONFIG: &str = include_str!("../../../packaging/server.toml.example");
