//! Types partagés entre le serveur et les agents (protocole du port 7171).
//!
//! Toute évolution incompatible du protocole doit incrémenter [`PROTOCOL_VERSION`].

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_AGENT_PORT: u16 = 7171;
pub const DEFAULT_WEB_PORT: u16 = 7272;

/// En-tête HTTP portant la version du protocole.
pub const HEADER_PROTOCOL: &str = "x-homeostat-protocol";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Debian,
    Windows,
}

impl OsKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            OsKind::Debian => "debian",
            OsKind::Windows => "windows",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "debian" | "linux" => Some(OsKind::Debian),
            "windows" => Some(OsKind::Windows),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Enrôlement
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub os: OsKind,
    /// CSR PEM générée par l'agent (la clé privée ne quitte jamais l'hôte).
    pub csr_pem: String,
    pub agent_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub host_id: String,
    pub cert_pem: String,
    pub ca_pem: String,
}

/// Renouvellement du certificat client (authentifié par le certificat actuel).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewResponse {
    pub cert_pem: String,
}

// ---------------------------------------------------------------------------
// Inventaire
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OsInfo {
    pub name: String,
    pub version: String,
    pub kernel: String,
    pub arch: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PackageSource {
    /// Paquet dpkg/apt (Debian).
    Apt,
    /// Application lue dans le registre « Uninstall » (Windows).
    Registry,
    /// Paquet géré par winget (Windows).
    Winget,
    /// Mise à jour Windows Update (KB).
    WindowsUpdate,
}

impl PackageSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            PackageSource::Apt => "apt",
            PackageSource::Registry => "registry",
            PackageSource::Winget => "winget",
            PackageSource::WindowsUpdate => "windows_update",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    pub source: PackageSource,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvailableUpdate {
    /// Identifiant stable : nom du paquet apt, UpdateID WU, Id winget.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub current_version: Option<String>,
    #[serde(default)]
    pub new_version: Option<String>,
    pub source: PackageSource,
    #[serde(default)]
    pub security: bool,
    #[serde(default)]
    pub kb: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub hostname: String,
    pub os: OsKind,
    pub os_info: OsInfo,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    pub packages: Vec<InstalledPackage>,
    pub updates: Vec<AvailableUpdate>,
    pub reboot_required: bool,
    pub agent_version: String,
    pub collected_at: DateTime<Utc>,
    /// Erreurs non bloquantes rencontrées pendant la collecte (ex : winget absent).
    #[serde(default)]
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateScope {
    /// Toutes les mises à jour disponibles.
    #[default]
    All,
    /// Uniquement les mises à jour de sécurité.
    Security,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RebootPolicy {
    /// Ne jamais redémarrer automatiquement.
    #[default]
    Never,
    /// Redémarrer si le système l'exige après patch.
    IfRequired,
    /// Toujours redémarrer après patch.
    Always,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobKind {
    /// Rafraîchit l'inventaire et la liste des MAJ.
    Scan,
    /// Applique les mises à jour.
    Upgrade {
        scope: UpdateScope,
        reboot: RebootPolicy,
        /// Motifs exclus (nom de paquet, Id winget, KB…). `*` en suffixe accepté.
        #[serde(default)]
        exclusions: Vec<String>,
        /// Sources concernées (vide = toutes celles de l'OS).
        #[serde(default)]
        sources: Vec<PackageSource>,
        /// Restreint aux identifiants listés (vide = toutes les MAJ éligibles).
        #[serde(default)]
        only: Vec<String>,
    },
    /// Redémarre l'hôte.
    Reboot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: i64,
    pub kind: JobKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentSettings {
    /// Intervalle entre deux scans automatiques (minutes).
    pub scan_interval_minutes: u32,
    /// Le serveur demande le renouvellement du certificat client (fin de validité proche).
    #[serde(default)]
    pub renew_cert: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PollResponse {
    pub jobs: Vec<Job>,
    pub settings: AgentSettings,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobOutcome {
    Success,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobResult {
    pub outcome: JobOutcome,
    /// Journal d'exécution (tronqué côté agent si trop long).
    pub output: String,
    /// Identifiants des mises à jour effectivement appliquées.
    #[serde(default)]
    pub applied: Vec<String>,
    #[serde(default)]
    pub failed: Vec<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub rebooting: bool,
}

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

/// Empreinte SHA-256 d'un certificat DER au format `sha256:<hex>`.
pub fn fingerprint_der(der: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

/// Normalise une empreinte saisie par l'utilisateur (casse, `:` entre octets, préfixe).
pub fn normalize_fingerprint(fp: &str) -> String {
    let s = fp.trim().to_ascii_lowercase();
    let s = s.strip_prefix("sha256:").unwrap_or(&s);
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    format!("sha256:{hex}")
}

/// Vérifie si `name` correspond à un des motifs d'exclusion (`*` = joker de fin).
pub fn is_excluded(name: &str, exclusions: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    exclusions.iter().any(|raw| {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        match p.strip_suffix('*') {
            Some(prefix) => n.starts_with(prefix),
            None => n == p,
        }
    })
}

/// Tronque un texte en conservant la fin (la plus utile pour un journal).
pub fn truncate_log(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("[… {} octets tronqués …]\n{}", start, &s[start..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions() {
        let ex = vec!["linux-image*".to_string(), "Mozilla.Firefox".into()];
        assert!(is_excluded("linux-image-amd64", &ex));
        assert!(is_excluded("mozilla.firefox", &ex));
        assert!(!is_excluded("openssl", &ex));
    }

    #[test]
    fn fingerprints() {
        assert_eq!(normalize_fingerprint("SHA256:AB:cd"), "sha256:abcd");
    }

    #[test]
    fn job_serde() {
        let j = JobKind::Upgrade {
            scope: UpdateScope::Security,
            reboot: RebootPolicy::IfRequired,
            exclusions: vec![],
            sources: vec![],
            only: vec![],
        };
        let s = serde_json::to_string(&j).unwrap();
        assert!(s.contains("\"type\":\"upgrade\""));
        let _: JobKind = serde_json::from_str(&s).unwrap();
    }
}
