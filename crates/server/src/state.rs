use crate::config::Config;
use crate::db::Db;
use crate::pki::Pki;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Notify;

pub type Shared = Arc<AppState>;

pub struct AppState {
    /// Référence à soi-même, pour les tâches lancées en arrière-plan.
    pub this: Weak<AppState>,
    pub cfg: Config,
    pub cfg_path: std::path::PathBuf,
    pub db: Db,
    pub pki: Pki,
    /// Chiffre les secrets gardés en base.
    pub vault: crate::vault::Vault,
    pub wakeups: Wakeups,
    /// Journal des jobs en cours, envoyé par les agents au fil de l'eau.
    pub live: crate::live::LiveJobs,
    pub http: reqwest::Client,
    /// Événements en attente d'envoi aux contacts.
    pub notices: crate::contacts::Queue,
    /// Dernière lecture de l'état du parc par l'outil de supervision.
    pub monitoring_read: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    pub homepage_read: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    /// Une interrogation de GitHub à la fois, et réveil de la tâche qui s'en charge.
    pub github_lock: tokio::sync::Mutex<()>,
    /// Lire l'état d'un host puis aligner ses alertes : un seul à la fois, pour qu'un état
    /// lu plus tôt n'écrase pas un plus récent.
    pub alerts_lock: tokio::sync::Mutex<()>,
    pub github_wake: Notify,
    pub release: crate::integrations::release::Checker,
    pub language: crate::i18n::Language,
    /// Un relevé de Portainer à la fois, et réveil de la tâche qui lance ses jobs.
    pub portainer_lock: tokio::sync::Mutex<()>,
    pub portainer_wake: Notify,
    /// Un téléchargement des listes de failles à la fois.
    pub cve_lock: Arc<tokio::sync::Mutex<()>>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Anti-bruteforce (connexion, enrôlement).
    pub guards: crate::security::Guards,
    /// Reverse proxies autorisés à fournir X-Forwarded-*.
    pub proxies: crate::security::TrustedProxies,
    /// Connexions en attente du code de double authentification.
    pub tickets: crate::web::mfa::Tickets,
    /// Une sauvegarde à la fois.
    pub backup_lock: tokio::sync::Mutex<()>,
    /// Une préparation de restauration à la fois.
    pub restore_lock: tokio::sync::Mutex<()>,
    /// Redémarrage demandé par l'interface (restauration).
    pub restart: Notify,
    /// Tâches de fond, arrêtées avant la fermeture de la base. `None` : arrêt en cours.
    background: Mutex<Option<tokio::task::JoinSet<()>>>,
}

impl AppState {
    pub fn new(
        cfg: Config,
        cfg_path: std::path::PathBuf,
        db: Db,
        pki: Pki,
    ) -> anyhow::Result<Shared> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(20))
            .user_agent(concat!("homeostat/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let guards =
            crate::security::Guards::new(cfg.web.login_max_failures, cfg.web.lockout_minutes);
        let proxies = crate::security::TrustedProxies::parse(&cfg.web.trusted_proxies)?;
        let vault = crate::vault::Vault::load_or_create(&cfg.pki_dir())?;
        Ok(Arc::new_cyclic(|this| AppState {
            this: this.clone(),
            cfg,
            cfg_path,
            db,
            pki,
            vault,
            wakeups: Default::default(),
            live: Default::default(),
            http,
            monitoring_read: Default::default(),
            homepage_read: Default::default(),
            github_lock: Default::default(),
            alerts_lock: Default::default(),
            github_wake: Notify::new(),
            release: Default::default(),
            language: Default::default(),
            portainer_lock: Default::default(),
            portainer_wake: Notify::new(),
            cve_lock: Default::default(),
            started_at: chrono::Utc::now(),
            guards,
            proxies,
            notices: Default::default(),
            tickets: Default::default(),
            backup_lock: Default::default(),
            restore_lock: Default::default(),
            restart: Notify::new(),
            background: Mutex::new(Some(Default::default())),
        }))
    }

    /// Lance une tâche de fond, arrêtée avec le serveur.
    pub fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        if let Some(set) = self.background.lock().unwrap().as_mut() {
            while set.try_join_next().is_some() {}
            set.spawn(task);
        }
    }

    /// Arrête les tâches de fond et attend qu'elles aient rendu la base.
    pub async fn stop_background(&self) {
        let set = self.background.lock().unwrap().take();
        if let Some(mut set) = set {
            set.shutdown().await;
        }
    }
}

/// Long-poll d'un host : réveil à la création d'un job, et numéro de l'attente en cours.
#[derive(Default)]
pub struct PollSlot {
    pub notify: Notify,
    pub generation: std::sync::atomic::AtomicU64,
}

impl PollSlot {
    /// `true` si une attente plus récente du même host a pris le relais.
    pub fn superseded(&self, generation: u64) -> bool {
        self.generation.load(std::sync::atomic::Ordering::SeqCst) != generation
    }
}

/// Réveil des long-polls agents quand un job est créé.
///
/// UNE seule attente active par host : après une coupure, l'attente ouverte avant
/// reste vivante côté serveur jusqu'à 50 s sur une connexion morte. Si elle prenait
/// le job, il partirait dans le vide et ne serait remis en file qu'au bout de 10 min.
/// Une nouvelle attente réveille donc l'ancienne, qui répond sans prendre de job.
#[derive(Default)]
pub struct Wakeups(Mutex<HashMap<String, Arc<PollSlot>>>);

impl Wakeups {
    pub fn get(&self, host_id: &str) -> Arc<PollSlot> {
        self.0
            .lock()
            .unwrap()
            .entry(host_id.to_string())
            .or_default()
            .clone()
    }
    pub fn wake(&self, host_id: &str) {
        self.get(host_id).notify.notify_waiters();
    }
    /// Enregistre une nouvelle attente et congédie la précédente.
    pub fn register(&self, host_id: &str) -> (Arc<PollSlot>, u64) {
        let slot = self.get(host_id);
        let generation = slot
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        slot.notify.notify_waiters();
        (slot, generation)
    }
}

/// Erreur API rendue en JSON `{ "error": "..." }`.
#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
    pub fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "introuvable".into())
    }
    pub fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "authentification requise".into())
    }
    pub fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "droits insuffisants".into())
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, msg.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(d) = &e {
            if d.is_unique_violation() {
                return ApiError::conflict("cet élément existe déjà");
            }
        }
        tracing::error!("base de données: {e}");
        if crate::db::is_busy(&e) {
            return ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "base de données occupée, réessayez".into(),
            );
        }
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "erreur interne (base de données)".into(),
        )
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("erreur interne: {e:#}");
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("erreur interne: {e}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retour 3, point G : une nouvelle attente du même host congédie l'ancienne.
    #[tokio::test]
    async fn new_poll_supersedes_old() {
        let w = Wakeups::default();
        let (old, g1) = w.register("h1");
        let woken = old.notify.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let (new, g2) = w.register("h1");
        // L'ancienne attente est réveillée et se sait remplacée ; la nouvelle non.
        tokio::time::timeout(std::time::Duration::from_secs(1), woken)
            .await
            .expect("ancienne attente réveillée");
        assert!(old.superseded(g1));
        assert!(!new.superseded(g2));
        // Un autre host n'est pas concerné.
        let (other, g3) = w.register("h2");
        assert!(!other.superseded(g3));
        // Création d'un job : la nouvelle attente est réveillée.
        let job = new.notify.notified();
        tokio::pin!(job);
        job.as_mut().enable();
        w.wake("h1");
        tokio::time::timeout(std::time::Duration::from_secs(1), job)
            .await
            .expect("réveil sur job");
    }
}
