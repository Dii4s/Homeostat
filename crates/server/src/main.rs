//! Homeostat — serveur central.
//!
//! * 7272 : interface web + API REST (HTTPS auto-signé par défaut)
//! * 7171 : canal agents (mTLS, CA interne)

// Lignes SQL lues en tuples (sqlx::query_as) : volontaire.
#![allow(clippy::type_complexity)]

mod access;
mod addresses;
mod agent_api;
mod alerts;
mod backup;
mod config;
mod contacts;
mod containers;
mod cve;
mod db;
mod health;
mod hooks;
mod i18n;
mod integrations;
mod live;
mod logging;
mod maintenance;
mod monitoring;
mod notify;
mod pki;
mod policy;
mod scheduler;
mod scripts;
mod security;
mod smart;
mod state;
mod support;
mod tlsserve;
mod vault;
mod web;
mod weekly;

use anyhow::Context;
use clap::{Parser, Subcommand};
use config::{Config, WebTls};
use state::AppState;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "homeostat-server",
    version,
    about = "Serveur Homeostat (gestion centralisée des mises à jour)"
)]
struct Cli {
    /// Fichier de configuration TOML.
    #[arg(short, long, env = "HOMEOSTAT_CONFIG", default_value = config::DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Démarre le serveur (par défaut).
    Run,
    /// Affiche une configuration d'exemple commentée.
    SampleConfig,
    /// Réinitialise le mot de passe d'un compte local (crée `admin` si absent).
    ResetPassword {
        #[arg(default_value = "admin")]
        username: String,
        /// Nouveau mot de passe (aléatoire si omis).
        #[arg(long)]
        password: Option<String>,
    },
    /// Retire la double authentification d'un compte (téléphone perdu).
    ResetMfa {
        #[arg(default_value = "admin")]
        username: String,
    },
    /// Écrit une sauvegarde chiffrée. Le mot de passe est celui réglé dans l'interface, sinon
    /// HOMEOSTAT_BACKUP_PASSWORD ou l'entrée standard.
    Backup {
        /// Dossier (par défaut, celui réglé dans l'interface).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Prépare la restauration d'une sauvegarde : elle remplace la configuration au prochain
    /// démarrage du serveur. Mot de passe : HOMEOSTAT_BACKUP_PASSWORD ou l'entrée standard.
    Restore { file: PathBuf },
    /// Affiche l'empreinte de la CA et les informations d'enrôlement.
    Info,
    /// Vérifie que l'interface répond (HEALTHCHECK Docker).
    Healthcheck,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = pki::ring_provider().install_default();
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::SampleConfig => {
            print!("{}", config::SAMPLE_CONFIG);
            Ok(())
        }
        Cmd::ResetPassword { username, password } => {
            let cfg = Config::load(&cli.config)?;
            std::fs::create_dir_all(&cfg.server.data_dir)?;
            let db = db::connect(&cfg.db_path()).await?;
            let pw = password.unwrap_or_else(|| web::auth::random_token(12));
            let hash = web::auth::hash_password(&pw)?;
            sqlx::query(
                "INSERT INTO users (username, display_name, password_hash, source, role, must_change_password) VALUES (?, ?, ?, 'local', 'admin', 1)
                 ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, disabled = 0, must_change_password = 1",
            )
            .bind(&username)
            .bind(&username)
            .bind(hash)
            .execute(&db)
            .await?;
            db::audit(&db, "cli", "user.password_reset", &username, "").await;
            println!("Mot de passe de « {username} » : {pw}\n(à changer obligatoirement à la prochaine connexion)");
            Ok(())
        }
        Cmd::ResetMfa { username } => {
            let cfg = Config::load(&cli.config)?;
            let db = db::connect(&cfg.db_path()).await?;
            let id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
                .bind(&username)
                .fetch_optional(&db)
                .await?
                .with_context(|| format!("compte « {username} » introuvable"))?;
            web::mfa::remove(&db, id).await?;
            db::audit(&db, "cli", "mfa.reset", &username, "").await;
            println!("Double authentification retirée pour « {username} ».");
            Ok(())
        }
        Cmd::Backup { output } => {
            let cfg = Config::load(&cli.config)?;
            let db = db::connect(&cfg.db_path()).await?;
            let s = backup::settings(&db).await?;
            let vault = vault::Vault::load_or_create(&cfg.pki_dir())?;
            let key = match backup::key(&db, &vault).await? {
                Some(k) => k,
                None => {
                    let pw = backup_password()?;
                    anyhow::ensure!(
                        pw.chars().count() >= backup::MIN_PASSWORD,
                        "mot de passe trop court ({} caractères au moins)",
                        backup::MIN_PASSWORD
                    );
                    backup::container::Key::new(&pw)?
                }
            };
            let pki = pki::Pki::load_or_create(&cfg.pki_dir(), &issued_sans(&cfg))?;
            let ca = backup::ca_id(&pki.ca_fingerprint);
            let (dir, folder_id) = match output {
                Some(d) => (std::path::absolute(d)?, None),
                None => backup::target(&db, &cfg, &s, &ca).await?,
            };
            // Dossiers que cette commande va créer : à rendre au service, eux aussi.
            let created = dir.ancestors().take_while(|d| !d.exists()).last();
            let created = created.map(Path::to_path_buf);
            let job = backup::Job {
                ca,
                cfg_path: cli.config,
                dir: dir.clone(),
                folder_id,
                keep: s.keep,
                key,
                cfg: cfg.clone(),
            };
            let name = backup::write(&db, job).await?;
            db.close().await;
            give_to_service(&cfg, &created.unwrap_or_else(|| dir.join(&name)))?;
            println!("{}", dir.join(name).display());
            Ok(())
        }
        Cmd::Restore { file } => {
            let cfg = Config::load(&cli.config)?;
            let pw = backup_password()?;
            let s = prepare_restore(&cfg, &cli.config, file, pw).await?;
            println!(
                "Sauvegarde de {} du {} (version {}) : {} host(s), comptes : {}.",
                s.host,
                s.created_at,
                s.version,
                s.hosts,
                s.users.join(", ")
            );
            if !s.lost_hosts.is_empty() {
                println!("À réenrôler ensuite : {}", s.lost_hosts.join(", "));
            }
            println!("Elle remplacera la configuration actuelle au redémarrage du serveur :\n  sudo systemctl restart homeostat-server");
            Ok(())
        }
        Cmd::Info => {
            let cfg = Config::load(&cli.config)?;
            let pki = pki::Pki::load_or_create(&cfg.pki_dir(), &issued_sans(&cfg))?;
            println!("URL agents            : {}", cfg.agent_url());
            println!("Empreinte CA          : {}", pki.ca_fingerprint);
            println!("Épinglage curl (7171) : {}", pki.server_spki_pin);
            println!("SHA-256 cert 7171     : {}", pki.server_cert_sha256);
            Ok(())
        }
        Cmd::Healthcheck => {
            let cfg = Config::load(&cli.config)?;
            let port = cfg.server.web_listen.rsplit(':').next().unwrap_or("7272");
            let scheme = if cfg.web.tls == WebTls::Off {
                "http"
            } else {
                "https"
            };
            let r = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(5))
                .build()?
                .get(format!("{scheme}://127.0.0.1:{port}/healthz"))
                .send()
                .await?;
            anyhow::ensure!(r.status().is_success(), "HTTP {}", r.status());
            println!("ok");
            Ok(())
        }
        Cmd::Run => {
            let cfg = Config::load(&cli.config)
                .with_context(|| format!("lecture de {}", cli.config.display()))?;
            if run(cfg, cli.config).await? {
                restart()?;
            }
            Ok(())
        }
    }
}

/// Relance le programme à la place de celui-ci (même PID, pour systemd comme pour Docker).
fn restart() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(std::env::current_exe()?)
            .args(std::env::args_os().skip(1))
            .exec();
        // Le gestionnaire de services relance un programme sorti en erreur.
        Err(e).context("redémarrage")
    }
    #[cfg(not(unix))]
    anyhow::bail!("redémarrage demandé")
}

fn backup_password() -> anyhow::Result<String> {
    if let Ok(p) = std::env::var("HOMEOSTAT_BACKUP_PASSWORD") {
        return Ok(p);
    }
    eprintln!("Mot de passe des sauvegardes :");
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// `homeostat-server restore`. En échec, rien ne reste : un dossier laissé à root bloquerait
/// les restaurations suivantes.
async fn prepare_restore(
    cfg: &Config,
    cfg_path: &Path,
    file: PathBuf,
    password: String,
) -> anyhow::Result<backup::Summary> {
    std::fs::create_dir_all(&cfg.server.data_dir)?;
    let current = match cfg.db_path().exists() {
        true => Some(db::connect(&cfg.db_path()).await?),
        false => None,
    };
    let r = async {
        let s = backup::stage(cfg, cfg_path, file, password, current.as_ref(), "cli").await?;
        // Avant la confirmation : une fois confirmée, le service doit pouvoir tout lire.
        give_to_service(cfg, &cfg.server.data_dir.join("restore"))?;
        backup::confirm(cfg, &s.id)?;
        give_to_service(cfg, &backup::marker(cfg))?;
        Ok(s)
    }
    .await;
    if r.is_err() {
        if let Err(e) = backup::clean_staged(cfg) {
            eprintln!("{e:#}");
        }
    }
    r
}

/// Commande lancée par root : les fichiers écrits doivent rester accessibles au service.
fn give_to_service(cfg: &Config, path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{lchown, MetadataExt};
        let own = std::fs::metadata(&cfg.server.data_dir)?;
        if std::fs::symlink_metadata(path)?.uid() == own.uid() {
            return Ok(());
        }
        fn walk(p: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
            lchown(p, Some(uid), Some(gid))?;
            if std::fs::symlink_metadata(p)?.is_dir() {
                for e in std::fs::read_dir(p)? {
                    walk(&e?.path(), uid, gid)?;
                }
            }
            Ok(())
        }
        walk(path, own.uid(), own.gid()).context("changement de propriétaire")?;
        // Une sauvegarde rangée dans le dossier par défaut, créé ici par root.
        if let Some(d) = path.parent().filter(|d| *d == backup::default_dir(cfg)) {
            lchown(d, Some(own.uid()), Some(own.gid()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (cfg, path);
    Ok(())
}

/// Noms et IP du certificat 7171, adresses de secours comprises : l'agent n'en a pas besoin,
/// mais un client qui vérifie le nom (navigateur, curl) si.
async fn agent_sans(cfg: &Config, db: &db::Db) -> anyhow::Result<Vec<String>> {
    let mut v = sans(cfg);
    for a in addresses::fallbacks(db, cfg).await? {
        let host = a.rsplit_once(':').map_or(a.as_str(), |(h, _)| h);
        v.push(host.trim_matches(['[', ']']).to_string());
    }
    if addresses::undetected(db).await? {
        // Au démarrage de la machine, le réseau peut ne pas être prêt : l'IP déjà connue reste.
        keep_ips(&mut v, &pki::issued_sans(&cfg.pki_dir()));
    }
    Ok(v)
}

fn keep_ips(sans: &mut Vec<String>, issued: &[String]) {
    let ips = issued
        .iter()
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok());
    sans.extend(ips.cloned());
}

/// Pour les commandes, qui ne doivent pas réémettre le certificat du serveur en marche.
fn issued_sans(cfg: &Config) -> Vec<String> {
    match pki::issued_sans(&cfg.pki_dir()) {
        v if v.is_empty() => sans(cfg),
        v => v,
    }
}

fn sans(cfg: &Config) -> Vec<String> {
    let mut v = vec![
        cfg.server.public_host.clone(),
        config::hostname(),
        "localhost".into(),
        "127.0.0.1".into(),
    ];
    v.extend(cfg.server.extra_sans.iter().cloned());
    v
}

async fn bootstrap_admin(st: &AppState) -> anyhow::Result<()> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&st.db)
        .await?;
    if n > 0 {
        // Installation existante dont le mot de passe initial n'a jamais été changé.
        if st
            .cfg
            .server
            .data_dir
            .join("initial-admin-password")
            .exists()
        {
            sqlx::query("UPDATE users SET must_change_password = 1 WHERE username = 'admin' AND source = 'local'").execute(&st.db).await?;
        }
        return Ok(());
    }
    let (pw, generated) = match &st.cfg.auth.local.initial_admin_password {
        Some(p) if !p.is_empty() => (p.clone(), false),
        _ => (web::auth::random_token(12), true),
    };
    // Changement obligatoire à la première connexion, que le mot de passe soit généré ou fourni.
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash, source, role, must_change_password)
         VALUES ('admin', 'Administrateur', ?, 'local', 'admin', 1)",
    )
        .bind(web::auth::hash_password(&pw)?)
        .execute(&st.db)
        .await?;
    if generated {
        let f = st.cfg.server.data_dir.join("initial-admin-password");
        std::fs::write(&f, format!("{pw}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600))?;
        }
        // Le mot de passe n'est JAMAIS journalisé (journal systemd, fichiers de log) : seulement ce fichier.
        tracing::warn!(
            "compte « admin » créé — mot de passe initial dans {} (lisible par root uniquement)",
            f.display()
        );
    } else {
        tracing::warn!("compte « admin » créé avec le mot de passe fourni par la configuration");
    }
    db::audit(&st.db, "system", "user.created", "admin", "compte initial").await;
    Ok(())
}

/// `true` : redémarrage demandé.
async fn run(cfg: Config, cfg_path: PathBuf) -> anyhow::Result<bool> {
    let _guard = logging::init(&cfg.log)?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "démarrage de Homeostat"
    );
    std::fs::create_dir_all(&cfg.server.data_dir)
        .with_context(|| format!("création de {}", cfg.server.data_dir.display()))?;

    if let Some(old) = backup::apply_pending(&cfg).context("restauration de la sauvegarde")? {
        tracing::warn!(
            "sauvegarde restaurée ; configuration précédente gardée dans {}",
            old.display()
        );
    }
    let db = db::connect(&cfg.db_path()).await?;
    let sans = agent_sans(&cfg, &db).await?;
    let pki = pki::Pki::load_or_create(&cfg.pki_dir(), &sans)?;
    tracing::info!(fingerprint = %pki.ca_fingerprint, "CA chargée");

    let web_tls = match cfg.web.tls {
        WebTls::Off => None,
        WebTls::SelfSigned => {
            let (c, k) = pki::ensure_web_self_signed(&cfg.pki_dir(), &sans)?;
            Some(pki::web_tls_config(&c, &k)?)
        }
        WebTls::Files => {
            let c = cfg
                .web
                .cert_file
                .as_ref()
                .context("web.cert_file requis avec tls = \"files\"")?;
            let k = cfg
                .web
                .key_file
                .as_ref()
                .context("web.key_file requis avec tls = \"files\"")?;
            Some(pki::web_tls_config(
                &std::fs::read_to_string(c)?,
                &std::fs::read_to_string(k)?,
            )?)
        }
    };
    let agent_tls = pki.agent_tls_config()?;

    let st = AppState::new(cfg.clone(), cfg_path, db, pki)?;
    st.language.load(&st.db).await?;
    security_warnings(&st);
    bootstrap_admin(&st).await?;
    scheduler::spawn(st.clone());
    integrations::github::spawn(st.clone());
    integrations::portainer::spawn(st.clone());

    let agent_listener = TcpListener::bind(&cfg.server.agent_listen)
        .await
        .with_context(|| format!("écoute agents {}", cfg.server.agent_listen))?;
    let web_listener = TcpListener::bind(&cfg.server.web_listen)
        .await
        .with_context(|| format!("écoute web {}", cfg.server.web_listen))?;
    tracing::info!(
        "interface web : {}://{}  |  canal agents (mTLS) : {}",
        if web_tls.is_some() { "https" } else { "http" },
        cfg.server.web_listen,
        cfg.server.agent_listen
    );

    let agents = tlsserve::serve(
        agent_listener,
        Some(agent_tls),
        agent_api::router(st.clone()),
        cfg.agents.max_connections,
        "agents",
    );
    let webui = tlsserve::serve(
        web_listener,
        web_tls,
        web::router(st.clone()),
        cfg.web.max_connections,
        "web",
    );

    let mut again = false;
    tokio::select! {
        r = agents => r?,
        r = webui => r?,
        _ = shutdown_signal() => tracing::info!("arrêt demandé"),
        _ = st.restart.notified() => {
            tracing::info!("redémarrage demandé par l'interface");
            again = true;
        }
    }
    st.stop_background().await;
    st.db.close().await;
    Ok(again)
}

/// Avertissements de configuration à risque, répétés à chaque démarrage.
fn security_warnings(st: &AppState) {
    let c = &st.cfg;
    let ldap = &c.auth.ldap;
    if ldap.enabled && ldap.insecure_skip_verify {
        tracing::warn!("SÉCURITÉ : auth.ldap.insecure_skip_verify = true, le certificat de l'annuaire n'est pas vérifié");
    }
    if ldap.enabled && ldap.url.starts_with("ldap://") && !ldap.starttls {
        tracing::warn!("SÉCURITÉ : LDAP sans TLS (ldap:// sans starttls), les mots de passe circulent en clair");
    }
    if c.web.tls == WebTls::Off && st.proxies.is_empty() {
        tracing::warn!("SÉCURITÉ : interface en HTTP clair (web.tls = \"off\") sans web.trusted_proxies : à réserver à un reverse proxy TLS local");
    }
    if c.web.tls == WebTls::Off && c.web.secure_cookies != Some(true) {
        tracing::warn!("SÉCURITÉ : cookies de session sans attribut Secure ; derrière un proxy HTTPS, mettez web.secure_cookies = true");
    }
    if c.server.data_dir.join("initial-admin-password").exists() {
        tracing::warn!(
            "SÉCURITÉ : {} existe encore ; changez le mot de passe admin puis supprimez ce fichier",
            c.server.data_dir.join("initial-admin-password").display()
        );
    }
    if c.agents.cert_days > 825 {
        tracing::warn!(
            days = c.agents.cert_days,
            "SÉCURITÉ : certificats agents de très longue durée (recommandé : 365)"
        );
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! {
            _ = ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Machine redémarrée, réseau pas encore prêt : le certificat garde l'IP et n'est pas réémis.
    #[test]
    fn known_ip_survives_a_start_without_network() {
        let dir = std::env::temp_dir().join(format!("homeostat-sans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.clone();
        cfg.server.public_host = "patch.lan".into();
        let mut first = sans(&cfg);
        first.push("10.0.0.5".into());
        let before = pki::Pki::load_or_create(&cfg.pki_dir(), &first).unwrap();

        let mut again = sans(&cfg);
        keep_ips(&mut again, &pki::issued_sans(&cfg.pki_dir()));
        assert!(again.contains(&"10.0.0.5".to_string()));
        let after = pki::Pki::load_or_create(&cfg.pki_dir(), &again).unwrap();
        assert_eq!(after.server_cert_sha256, before.server_cert_sha256);

        // `info` et `backup` n'y touchent pas non plus.
        let cli = pki::Pki::load_or_create(&cfg.pki_dir(), &issued_sans(&cfg)).unwrap();
        assert_eq!(cli.server_cert_sha256, before.server_cert_sha256);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
