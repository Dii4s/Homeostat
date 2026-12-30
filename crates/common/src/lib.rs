//! Types partagés entre le serveur et les agents (protocole du port 7171).
//!
//! Toute évolution incompatible du protocole doit incrémenter [`PROTOCOL_VERSION`].

pub mod docker;
pub mod smart;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_AGENT_PORT: u16 = 7171;
pub const DEFAULT_WEB_PORT: u16 = 7272;

/// En-tête HTTP portant la version du protocole.
pub const HEADER_PROTOCOL: &str = "x-homeostat-protocol";

/// Empreinte SHA-256 en hexadécimal.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Version `a` antérieure à `b` (`x.y.z`). Une version illisible n'est jamais dite antérieure.
pub fn older(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Option<Vec<u32>> {
        let n: Vec<u32> = v
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        (n.len() == 3).then_some(n)
    };
    matches!((parse(a), parse(b)), (Some(a), Some(b)) if a < b)
}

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

/// Champ `code` de la réponse 409 à `/api/v1/enroll` : jeton déjà utilisé.
/// La réponse porte aussi `host_id`, l'hôte enrôlé avec ce jeton.
pub const ALREADY_ENROLLED: &str = "already_enrolled";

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

/// Processeur et mémoire. Une valeur inconnue reste à zéro, ou vide.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Hardware {
    pub cpu: String,
    pub sockets: u32,
    /// Cœurs physiques, tous processeurs confondus.
    pub cores: u32,
    pub threads: u32,
    pub memory_bytes: u64,
    /// Mémoire disponible au moment de l'inventaire.
    pub memory_available_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PackageSource {
    /// Paquet dpkg/apt (Debian).
    #[default]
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
    /// Windows : application installée pour un seul utilisateur (ruche `HKEY_USERS\<SID>`),
    /// hors de portée du winget de SYSTEM. Valeur = nom du compte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Page du projet, seulement si elle est sur GitHub (agents ≥ 0.3.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Dépôt apt du paquet (`Debian`, `Docker`…), envoyé avec `homepage`. Vide : aucun
    /// dépôt configuré ne le propose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// Paquet source d'une MAJ Debian : c'est lui, et ses versions, que désignent les avis de
/// sécurité.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourcePackage {
    pub name: String,
    pub current: String,
    pub new: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    /// Provenance apt (`Debian:13.2/stable`, `Debian Backports:trixie-backports`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Nature Windows Update : `driver`, `preview` (facultative/préversion), `upgrade` (fonctionnalité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Paquet retenu sur la machine (`apt-mark hold`) : affiché, jamais installé.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
    /// Dépôt apt d'où vient la MAJ : `http://deb.debian.org/debian trixie` (agents ≥ 0.3.14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_package: Option<SourcePackage>,
}

/// Dépôt apt configuré sur la machine. Rien n'y est modifié, il est seulement montré.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoSource {
    /// Sans compte ni mot de passe.
    pub url: String,
    pub suite: String,
    pub components: Vec<String>,
    /// Nom que se donne le dépôt (`Debian`, `Docker`…).
    pub origin: Option<String>,
    /// Fichier où il est déclaré.
    pub file: Option<String>,
    /// Pourquoi il n'a pas répondu au dernier rafraîchissement.
    pub error: Option<String>,
}

/// Espace d'un système de fichiers surveillé (`/`, `/boot`, `/var` ; disques locaux Windows).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    /// Point de montage (`/var`) ou lecteur (`C:`).
    pub mount: String,
    pub total_bytes: u64,
    /// Espace disponible (pour root sous Linux : hors réserve du système de fichiers).
    pub free_bytes: u64,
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
    /// L'agent sait se remplacer lui-même (`JobKind::Agent`).
    #[serde(default)]
    pub self_update: bool,
    pub collected_at: DateTime<Utc>,
    /// Erreurs non bloquantes rencontrées pendant la collecte (ex : winget absent).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// La liste des MAJ n'a pas pu être rafraîchie ou calculée (dépôts injoignables,
    /// apt cassé, Windows Update en erreur…). `updates` est alors incomplète : le
    /// serveur conserve la dernière liste connue au lieu d'afficher « à jour ».
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_error: Option<String>,
    /// `false` : liste calculée sans rafraîchir les dépôts (inventaire envoyé juste
    /// après un patch). Elle ne prouve pas que les dépôts sont de nouveau joignables :
    /// le serveur garde alors l'erreur en cours et la dernière liste.
    /// Absent (agents antérieurs) : `true`.
    #[serde(default = "default_true")]
    pub refreshed: bool,
    /// Espace disque, pour alerter avant qu'un patch échoue faute de place.
    #[serde(default)]
    pub disks: Vec<DiskUsage>,
    /// Absent d'un agent antérieur à 0.3.13.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<Hardware>,
    /// Heure de démarrage de la machine (vérification après redémarrage). Absente
    /// d'un agent antérieur à 0.1.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_time: Option<DateTime<Utc>>,
    /// Services en échec : unités systemd `failed` (Debian) ; services automatiques
    /// arrêtés sur une erreur (Windows).
    #[serde(default)]
    pub failed_units: Vec<String>,
    /// Conteneurs Docker, si leur gestion est activée pour ce host. Absent : gestion
    /// désactivée, ou agent antérieur à 0.3.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker: Option<DockerReport>,
    /// Dépôts apt de la machine. Absent sous Windows, et d'un agent antérieur à 0.3.14.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repos: Option<Vec<RepoSource>>,
    /// L'agent sait vérifier un service et lancer les scripts d'un patch. `false` : scripts
    /// refusés par la configuration de la machine. Absent : agent antérieur à 0.3.14.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<bool>,
    /// Santé des disques physiques. Absent d'une machine virtuelle ou d'un conteneur.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart: Option<smart::SmartReport>,
}

// ---------------------------------------------------------------------------
// Conteneurs Docker
// ---------------------------------------------------------------------------

/// Pourquoi les conteneurs d'une machine ne peuvent pas être gérés.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerIssue {
    /// Ni commande `docker`, ni socket.
    NotInstalled,
    /// Installé, mais le service ne répond pas.
    Stopped,
    /// Docker tourne sans root, sous le compte d'un utilisateur.
    Rootless,
    /// Docker répond, mais `docker compose` (version 2) manque.
    ComposeMissing,
    /// Cause ajoutée par un agent plus récent que le serveur.
    #[serde(other)]
    Unknown,
}

/// Ce que l'agent a cherché, et s'il l'a trouvé.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerCheck {
    pub what: String,
    pub found: bool,
    #[serde(default)]
    pub detail: String,
}

/// État d'un conteneur vis-à-vis de son registre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerState {
    /// L'image en service est celle du registre.
    UpToDate,
    /// Le registre propose une image plus récente sous la même étiquette.
    Available,
    /// Registre pas encore interrogé, ou injoignable (voir `note`).
    #[default]
    Unknown,
    /// Hors du champ des mises à jour : la raison est dans `note`.
    #[serde(other)]
    Unmanaged,
}

impl ContainerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ContainerState::UpToDate => "up_to_date",
            ContainerState::Available => "available",
            ContainerState::Unknown => "unknown",
            ContainerState::Unmanaged => "unmanaged",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Container {
    pub name: String,
    /// Référence telle qu'écrite dans le fichier Compose (`nginx:1.29`).
    pub image: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub running: bool,
    /// Version annoncée par l'image (`org.opencontainers.image.version`).
    #[serde(default)]
    pub version: Option<String>,
    pub state: ContainerState,
    /// Empreinte de l'image en service, puis de celle du registre.
    #[serde(default)]
    pub current: Option<String>,
    #[serde(default)]
    pub latest: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// Conteneur hors service qu'il faut recréer : la raison et la solution.
    #[serde(default)]
    pub fault: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DockerReport {
    #[serde(default)]
    pub issue: Option<DockerIssue>,
    #[serde(default)]
    pub checks: Vec<DockerCheck>,
    /// Versions de Docker et de Compose.
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub compose: Option<String>,
    #[serde(default)]
    pub containers: Vec<Container>,
    /// Dernière interrogation des registres.
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
}

/// Préfixe des motifs de bannissement qui visent un conteneur et non un paquet.
pub const DOCKER_BAN: &str = "docker:";

/// Motif `docker:…` qui interdit de mettre à jour ce conteneur (nom, service ou image).
pub fn container_excluded(c: &Container, patterns: &[String]) -> Option<String> {
    let bare = image_name(&c.image);
    patterns
        .iter()
        .find(|p| {
            let p = p.trim();
            p.get(..DOCKER_BAN.len())
                .filter(|head| head.eq_ignore_ascii_case(DOCKER_BAN))
                .is_some_and(|_| {
                    let pat = [p[DOCKER_BAN.len()..].trim().to_string()];
                    [c.name.as_str(), c.image.as_str(), bare]
                        .into_iter()
                        .chain(c.service.as_deref())
                        .any(|n| is_excluded(n, &pat))
                })
        })
        .cloned()
}

/// Image sans étiquette ni empreinte : `reg:5000/a/b:1.2` → `reg:5000/a/b`.
pub fn image_name(image: &str) -> &str {
    let s = image.split('@').next().unwrap_or(image);
    match s.rfind(':') {
        Some(i) if !s[i..].contains('/') => &s[..i],
        _ => s,
    }
}

fn default_true() -> bool {
    true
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
        /// Catégories bannies : jamais installées, même si sélectionnées.
        #[serde(default)]
        blocked: Vec<BlockCategory>,
        /// Après un patch réussi : supprimer les paquets devenus inutiles
        /// (`apt-get autoremove`, dont les anciens noyaux).
        #[serde(default)]
        autoremove: bool,
        /// Scripts lancés avant et après le patch (agents qui annoncent `hooks`). Le serveur
        /// les ajoute au moment de remettre le job.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        before: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        after: String,
    },
    /// Redémarre l'hôte.
    Reboot,
    /// Répare un système de paquets cassé (Debian : `dpkg --configure -a` puis
    /// `apt-get -f install`). `apply = false` : simulation seule (aperçu).
    Repair {
        #[serde(default)]
        apply: bool,
        /// Paquets dont la suppression a été validée sur l'aperçu. Si la réparation
        /// réelle doit en supprimer d'autres, l'agent refuse.
        #[serde(default)]
        allow_remove: Vec<String>,
    },
    /// Met à jour des conteneurs Docker Compose (agents ≥ 0.3.0).
    Containers {
        /// Noms des conteneurs à mettre à jour.
        only: Vec<String>,
        /// Motifs `docker:…` bannis (politique et host).
        #[serde(default)]
        exclusions: Vec<String>,
        /// Supprimer les anciennes images une fois les nouvelles en service.
        #[serde(default)]
        cleanup: bool,
    },
    /// Remplace l'agent par celui que sert le serveur (agents qui annoncent `self_update`).
    /// Le serveur complète ces champs au moment de remettre le job.
    Agent {
        #[serde(default)]
        version: String,
        /// Nom sous `/downloads/`.
        #[serde(default)]
        file: String,
        #[serde(default)]
        sha256: String,
    },
    /// Vérifie que les services attendus tournent (agents qui annoncent `hooks`).
    Check { checks: Vec<ServiceCheck> },
    /// Installe `smartmontools`, qui lit la santé des disques (Debian, agents ≥ 0.3.14).
    DiskTools,
}

/// Ce qui doit répondre après un patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceCheck {
    /// Service systemd ou Windows démarré.
    Service { name: String },
    /// Port TCP ouvert sur la machine.
    Port { port: u16 },
    /// Page web qui répond sans erreur, demandée depuis la machine.
    Web { url: String },
}

impl std::fmt::Display for ServiceCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceCheck::Service { name } => write!(f, "service {name}"),
            ServiceCheck::Port { port } => write!(f, "port {port}"),
            ServiceCheck::Web { url } => write!(f, "page {url}"),
        }
    }
}

impl JobKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobKind::Scan => "scan",
            JobKind::Upgrade { .. } => "upgrade",
            JobKind::Reboot => "reboot",
            JobKind::Repair { .. } => "repair",
            JobKind::Containers { .. } => "containers",
            JobKind::Agent { .. } => "agent",
            JobKind::Check { .. } => "check",
            JobKind::DiskTools => "disk_tools",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: i64,
    pub kind: JobKind,
    /// Fin de la fenêtre de maintenance (patch planifié) : au-delà, l'agent ne
    /// redémarre pas la machine après la reprise d'un patch interrompu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentSettings {
    /// Intervalle entre deux scans automatiques (minutes).
    pub scan_interval_minutes: u32,
    /// Le serveur demande le renouvellement du certificat client (fin de validité proche).
    #[serde(default)]
    pub renew_cert: bool,
    /// Rechercher Docker et suivre ses conteneurs sur ce host.
    #[serde(default)]
    pub docker: bool,
    /// URL du serveur, dans l'ordre d'essai (nom, puis adresses de secours). Vide : inchangé.
    #[serde(default)]
    pub servers: Vec<String>,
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
    /// Cause de l'échec, à afficher telle quelle (le journal complet est dans `output`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Paquets supprimés (réparation appliquée) ou qui le seraient (aperçu).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// Conteneurs dont la nouvelle image n'a pas démarré : cette version ne sera pas
    /// retentée automatiquement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
}

/// Étape d'un patch en cours.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum JobStep {
    /// Rafraîchissement de la liste des mises à jour.
    Refresh,
    Download,
    Install,
    Cleanup,
}

/// Avancement d'un job en cours : `POST /api/v1/jobs/{id}/progress` (agents ≥ 0.2.0).
///
/// `text` remplace la fin du journal à partir de l'octet `at` : l'agent n'envoie que ce
/// qui a changé. Le résultat final ([`JobResult::output`]) fait toujours foi.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct JobProgress {
    pub at: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<JobStep>,
    /// Mises à jour installées, sur `total`.
    #[serde(default)]
    pub done: usize,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProgressAck {
    /// Le serveur n'a pas le début du journal (redémarré) : tout renvoyer depuis 0.
    #[serde(default)]
    pub resync: bool,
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
// ---------------------------------------------------------------------------
// Catégories de mises à jour bannissables
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockCategory {
    /// Versions alpha / bêta / RC / preview / nightly (version ou identifiant).
    Prerelease,
    /// Windows Update : mises à jour facultatives / préversions (« Preview »).
    WindowsPreview,
    /// Windows Update : pilotes.
    Drivers,
    /// Montée de version majeure (1er numéro de version) ou mise à niveau de fonctionnalité Windows.
    Major,
    /// Noyau Linux (linux-image, linux-headers, linux-modules…).
    Kernel,
    /// Paquets Debian provenant de *-backports, testing, unstable ou experimental.
    Backports,
}

impl BlockCategory {
    pub const ALL: [BlockCategory; 6] = [
        BlockCategory::Prerelease,
        BlockCategory::WindowsPreview,
        BlockCategory::Drivers,
        BlockCategory::Major,
        BlockCategory::Kernel,
        BlockCategory::Backports,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            BlockCategory::Prerelease => "prerelease",
            BlockCategory::WindowsPreview => "windows_preview",
            BlockCategory::Drivers => "drivers",
            BlockCategory::Major => "major",
            BlockCategory::Kernel => "kernel",
            BlockCategory::Backports => "backports",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s.trim())
    }

    pub fn label(&self) -> &'static str {
        match self {
            BlockCategory::Prerelease => "bêta / pré-version",
            BlockCategory::WindowsPreview => "préversion Windows",
            BlockCategory::Drivers => "pilote",
            BlockCategory::Major => "version majeure",
            BlockCategory::Kernel => "noyau",
            BlockCategory::Backports => "backports / testing",
        }
    }

    /// Liste séparée par des virgules → catégories (valeurs inconnues ignorées).
    pub fn parse_list(s: &str) -> Vec<Self> {
        let mut v: Vec<Self> = s.split(',').filter_map(Self::parse).collect();
        v.dedup();
        v
    }
}

const PRERELEASE_WORDS: &[&str] = &[
    "alpha", "beta", "rc", "pre", "preview", "nightly", "dev", "canary", "insider", "insiders",
    "snapshot", "unstable",
];

/// Mots alphabétiques d'une chaîne, en minuscules.
fn words(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
}

/// Premier numéro de version (époque Debian retirée). `None` pour les versions-dates (≥ 1990).
fn major_of(v: &str) -> Option<u64> {
    let v = v
        .split_once(':')
        .map(|(e, rest)| {
            if e.chars().all(|c| c.is_ascii_digit()) {
                rest
            } else {
                v
            }
        })
        .unwrap_or(v);
    let digits: String = v
        .trim_start_matches(['v', 'V'])
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok().filter(|m| *m < 1990)
}

/// Catégories auxquelles appartient une mise à jour.
pub fn update_categories(u: &AvailableUpdate) -> Vec<BlockCategory> {
    let mut c = Vec::new();
    let new_v = u.new_version.as_deref().unwrap_or("");
    let id_words: Vec<String> = if u.source == PackageSource::Winget {
        words(&u.id).collect()
    } else {
        vec![]
    };
    // « 134.0b3 », « 135.0a1 » : lettre a/b encadrée de chiffres (tzdata « 2025b » n'est pas concerné).
    let short_tag = new_v
        .as_bytes()
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && matches!(w[1], b'a' | b'b') && w[2].is_ascii_digit());
    if short_tag
        || words(new_v)
            .chain(id_words)
            .any(|w| PRERELEASE_WORDS.contains(&w.as_str()))
    {
        c.push(BlockCategory::Prerelease);
    }
    match u.category.as_deref() {
        Some("preview") => c.push(BlockCategory::WindowsPreview),
        Some("driver") => c.push(BlockCategory::Drivers),
        Some("upgrade") => c.push(BlockCategory::Major),
        _ => {}
    }
    if let (Some(cur), Some(new)) = (
        u.current_version.as_deref().and_then(major_of),
        major_of(new_v),
    ) {
        if new > cur && !c.contains(&BlockCategory::Major) {
            c.push(BlockCategory::Major);
        }
    }
    if u.source == PackageSource::Apt {
        let n = u.id.to_ascii_lowercase();
        if [
            "linux-image-",
            "linux-headers-",
            "linux-modules-",
            "linux-kbuild-",
            "linux-signed-",
            // Raspberry Pi OS : noyau, et micrologiciel de démarrage livré avec lui.
            "raspberrypi-kernel",
            "raspberrypi-bootloader",
            "raspi-firmware",
        ]
        .iter()
        .any(|p| n.starts_with(p))
        {
            c.push(BlockCategory::Kernel);
        }
        let origin = u.origin.as_deref().unwrap_or("").to_ascii_lowercase();
        let suites = [
            "backports",
            "testing",
            "unstable",
            "experimental",
            "sid",
            "forky",
        ];
        if new_v.contains("~bpo") || words(&origin).any(|w| suites.contains(&w.as_str())) {
            c.push(BlockCategory::Backports);
        }
    }
    c
}

/// Première catégorie bannie à laquelle appartient la mise à jour.
pub fn blocked_category(u: &AvailableUpdate, blocked: &[BlockCategory]) -> Option<BlockCategory> {
    if blocked.is_empty() {
        return None;
    }
    update_categories(u)
        .into_iter()
        .find(|c| blocked.contains(c))
}

/// La mise à jour correspond-elle à un motif d'exclusion (identifiant, nom ou KB) ?
pub fn update_excluded(u: &AvailableUpdate, exclusions: &[String]) -> Option<String> {
    let hit = |s: &str| {
        exclusions
            .iter()
            .find(|p| is_excluded(s, std::slice::from_ref(*p)))
            .cloned()
    };
    hit(&u.id).or_else(|| hit(&u.name)).or_else(|| {
        u.kb.as_deref()
            .and_then(|k| k.split(',').find_map(|kb| hit(kb.trim())))
    })
}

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
    fn versions_in_order() {
        assert!(older("0.3.9", "0.3.10") && older("0.3.10", "0.4.0"));
        assert!(!older("0.3.10", "0.3.9") && !older("0.3.9", "0.3.9"));
        assert!(!older("", "0.3.9") && !older("0.3", "0.3.9") && !older("0.3.9-rc1", "0.4.0"));
    }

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

    fn upd(id: &str, cur: &str, new: &str, source: PackageSource) -> AvailableUpdate {
        AvailableUpdate {
            id: id.into(),
            name: id.into(),
            current_version: Some(cur.into()),
            new_version: Some(new.into()),
            source,
            security: false,
            kb: None,
            severity: None,
            origin: None,
            category: None,
            held: false,
            ..Default::default()
        }
    }

    #[test]
    fn container_bans() {
        let c = Container {
            name: "nextcloud-db-1".into(),
            image: "reg.lan:5000/lib/postgres:16".into(),
            service: Some("db".into()),
            ..Default::default()
        };
        let ban = |p: &str| container_excluded(&c, &[p.to_string()]).is_some();
        assert!(ban("docker:db") && ban("Docker:nextcloud-*") && ban("docker:reg.lan:5000/lib/*"));
        assert!(ban("docker:reg.lan:5000/lib/postgres"));
        // Un motif de paquet ne touche jamais un conteneur, et inversement.
        assert!(!ban("db") && !ban("nextcloud-*") && !ban("docker:") && !ban("doc"));
        assert_eq!(image_name("nginx"), "nginx");
        assert_eq!(image_name("reg.lan:5000/a"), "reg.lan:5000/a");
        assert_eq!(image_name("a/b:1@sha256:00"), "a/b");
    }

    /// Une valeur ajoutée par un agent plus récent ne doit pas faire refuser l'inventaire.
    #[test]
    fn unknown_docker_values_are_accepted() {
        let r: DockerReport = serde_json::from_str(
            r#"{"issue":"martien","containers":[{"name":"a","image":"b","state":"futur"}]}"#,
        )
        .unwrap();
        assert_eq!(r.issue, Some(DockerIssue::Unknown));
        assert_eq!(r.containers[0].state, ContainerState::Unmanaged);
    }

    #[test]
    fn categories() {
        use BlockCategory::*;
        let cats = |u: &AvailableUpdate| update_categories(u);
        assert_eq!(
            cats(&upd(
                "Mozilla.Firefox",
                "133.0",
                "134.0b3",
                PackageSource::Winget
            )),
            vec![Prerelease, Major]
        );
        assert_eq!(
            cats(&upd(
                "Mozilla.Firefox.Nightly",
                "135.0a1",
                "135.0a1",
                PackageSource::Winget
            )),
            vec![Prerelease]
        );
        assert!(cats(&upd("7zip.7zip", "24.08", "24.09", PackageSource::Winget)).is_empty());
        assert_eq!(
            cats(&upd("7zip.7zip", "23.01", "24.09", PackageSource::Winget)),
            vec![Major]
        );
        // Correctif de sécurité Debian : ni bêta ni majeure
        assert!(cats(&upd(
            "openssl",
            "3.5.1-1",
            "3.5.1-1+deb13u1",
            PackageSource::Apt
        ))
        .is_empty());
        // Versions-dates (tzdata, ca-certificates) : jamais « majeures »
        assert!(cats(&upd(
            "tzdata",
            "2024a-4",
            "2025b-0+deb13u1",
            PackageSource::Apt
        ))
        .is_empty());
        assert!(cats(&upd(
            "ca-certificates",
            "20240203",
            "20250419",
            PackageSource::Apt
        ))
        .is_empty());
        // Époque Debian
        assert!(cats(&upd("foo", "1:2.3-1", "1:2.4-1", PackageSource::Apt)).is_empty());
        assert_eq!(
            cats(&upd("bar", "2.9-1", "3.0~rc2-1", PackageSource::Apt)),
            vec![Prerelease, Major]
        );
        assert_eq!(
            cats(&upd(
                "linux-image-amd64",
                "6.12.41-1",
                "6.12.48-1",
                PackageSource::Apt
            )),
            vec![Kernel]
        );
        for n in [
            "linux-image-rpi-v8",
            "linux-image-6.12.47+rpt-rpi-2712",
            "raspberrypi-kernel-headers",
            "raspi-firmware",
        ] {
            assert_eq!(
                cats(&upd(n, "1:6.12.34-1", "1:6.12.47-1", PackageSource::Apt)),
                vec![Kernel],
                "{n}"
            );
        }
        let mut b = upd("nginx", "1.26.3-3", "1.28.0-1~bpo13+1", PackageSource::Apt);
        assert_eq!(cats(&b), vec![Backports]);
        b.new_version = Some("1.26.4-1".into());
        b.origin = Some("Debian Backports:trixie-backports".into());
        assert_eq!(cats(&b), vec![Backports]);
        b.origin = Some("Debian:13.2/stable".into());
        assert!(cats(&b).is_empty());
        let mut w = upd("guid", "", "", PackageSource::WindowsUpdate);
        w.current_version = None;
        w.new_version = None;
        w.category = Some("driver".into());
        assert_eq!(cats(&w), vec![Drivers]);
        assert_eq!(blocked_category(&w, &[Kernel, Drivers]), Some(Drivers));
        assert_eq!(blocked_category(&w, &[Kernel]), None);
        assert_eq!(
            BlockCategory::parse_list("drivers, major,nope"),
            vec![Drivers, Major]
        );
    }

    #[test]
    fn job_serde() {
        let j = JobKind::Upgrade {
            scope: UpdateScope::Security,
            reboot: RebootPolicy::IfRequired,
            exclusions: vec![],
            sources: vec![],
            only: vec![],
            blocked: vec![BlockCategory::Prerelease],
            autoremove: false,
            before: String::new(),
            after: String::new(),
        };
        let s = serde_json::to_string(&j).unwrap();
        assert!(s.contains("\"type\":\"upgrade\""));
        let _: JobKind = serde_json::from_str(&s).unwrap();
        let r: JobKind = serde_json::from_str(r#"{"type":"repair"}"#).unwrap();
        assert!(matches!(r, JobKind::Repair { apply: false, .. }));
        assert_eq!(r.as_str(), "repair");
        // Résultat d'un ancien agent : pas de champ `error`.
        let res: JobResult = serde_json::from_str(r#"{"outcome":"failed","output":"x"}"#).unwrap();
        assert!(res.error.is_none() && res.removed.is_empty());
        let inv: Inventory = serde_json::from_str(
            r#"{"hostname":"h","os":"debian","os_info":{"name":"","version":"","kernel":"","arch":""},
                "packages":[],"updates":[],"reboot_required":false,"agent_version":"0","collected_at":"2026-12-16T10:00:00Z"}"#,
        )
        .unwrap();
        assert!(inv.update_error.is_none());
        assert!(
            inv.refreshed,
            "ancien agent : inventaire considéré comme rafraîchi"
        );
        assert!(inv.disks.is_empty());
        // Job d'un ancien serveur : pas de nettoyage.
        let old: JobKind =
            serde_json::from_str(r#"{"type":"upgrade","scope":"all","reboot":"never"}"#).unwrap();
        assert!(matches!(
            old,
            JobKind::Upgrade {
                autoremove: false,
                ..
            }
        ));
    }
}
