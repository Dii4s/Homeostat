//! Client HTTP du canal agents (7171).

use crate::config::{write_private, AgentConfig, Paths};
use crate::servers::Servers;
use crate::tls;
use anyhow::{bail, Context, Result};
use homeostat_common::*;
use std::sync::Arc;
use std::time::Duration;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Api {
    http: reqwest::Client,
    servers: Arc<Servers>,
}

/// Réponse HTTP en erreur, avec son code (pour distinguer erreurs définitives et transitoires).
#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

impl std::error::Error for HttpError {}

/// Code HTTP d'une erreur renvoyée par [`Api`], s'il y en a un.
pub fn http_status(e: &anyhow::Error) -> Option<u16> {
    e.downcast_ref::<HttpError>().map(|h| h.status)
}

fn build(cfg: rustls::ClientConfig, timeout: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(15))
        .user_agent(format!("homeostat-agent/{AGENT_VERSION}"))
        .build()?)
}

impl Api {
    pub fn new(cfg: &AgentConfig, paths: &Paths, servers: Arc<Servers>) -> Result<Self> {
        let ca = std::fs::read_to_string(paths.ca())?;
        let cert = std::fs::read_to_string(paths.cert())?;
        let key = std::fs::read_to_string(paths.key())?;
        let tls = tls::mtls_config(&ca, &cert, &key, cfg.relaxed_hostname_check)?;
        Ok(Api {
            http: build(tls, Duration::from_secs(90))?,
            servers,
        })
    }

    /// Ce serveur répond-il à cette adresse, avec notre CA ?
    pub async fn reachable(&self, base: &str) -> bool {
        self.http
            .get(format!("{base}/api/v1/ca"))
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// Le serveur reconnaît-il cet agent ? Sans effet sur ses tâches.
    pub async fn hello(&self) -> Result<()> {
        let base = self.servers.current();
        let r = self.http.get(format!("{base}/api/v1/hello")).send().await;
        if r.is_err() {
            self.servers.failed(&base);
        }
        Self::check(r?).await?;
        Ok(())
    }

    /// Fichier servi par le serveur (`/downloads/`).
    pub async fn download(&self, file: &str) -> Result<Vec<u8>> {
        let r = self
            .http
            .get(format!("{}/downloads/{file}", self.servers.current()))
            .timeout(Duration::from_secs(600))
            .send()
            .await?;
        Ok(Self::check(r).await?.bytes().await?.to_vec())
    }

    async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let msg = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_else(|| body.chars().take(300).collect());
        Err(HttpError {
            status: status.as_u16(),
            message: msg,
        }
        .into())
    }

    /// `jobs` : ceux que l'agent a reçus et pas encore terminés. Le serveur clôt les autres.
    pub async fn poll(&self, base: &str, wait: u64, jobs: &[i64]) -> Result<PollResponse> {
        let jobs = jobs.iter().map(i64::to_string).collect::<Vec<_>>();
        let r = self
            .http
            .get(format!(
                "{base}/api/v1/poll?wait={wait}&jobs={}",
                jobs.join(",")
            ))
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION.to_string())
            .send()
            .await?;
        Ok(Self::check(r).await?.json().await?)
    }

    pub async fn inventory(&self, inv: &Inventory) -> Result<()> {
        let r = self
            .http
            .post(format!("{}/api/v1/inventory", self.servers.current()))
            .json(inv)
            .send()
            .await?;
        Self::check(r).await?;
        Ok(())
    }

    /// `Ok(false)` si le serveur a annulé le job entre-temps.
    pub async fn job_start(&self, id: i64) -> Result<bool> {
        let r = self
            .http
            .post(format!("{}/api/v1/jobs/{id}/start", self.servers.current()))
            .send()
            .await?;
        if r.status() == reqwest::StatusCode::CONFLICT {
            return Ok(false);
        }
        Self::check(r).await?;
        Ok(true)
    }

    /// Avancement d'un job en cours (journal en direct).
    pub async fn job_progress(&self, id: i64, p: &JobProgress) -> Result<ProgressAck> {
        let r = self
            .http
            .post(format!(
                "{}/api/v1/jobs/{id}/progress",
                self.servers.current()
            ))
            .timeout(std::time::Duration::from_secs(20))
            .json(p)
            .send()
            .await?;
        Ok(Self::check(r).await?.json().await?)
    }

    pub async fn job_result(&self, id: i64, res: &JobResult) -> Result<()> {
        let r = self
            .http
            .post(format!(
                "{}/api/v1/jobs/{id}/result",
                self.servers.current()
            ))
            .json(res)
            .send()
            .await?;
        Self::check(r).await?;
        Ok(())
    }

    /// Renouvelle le certificat client : nouvelle clé générée localement, CSR signée
    /// par le serveur, puis remplacement des fichiers sans fenêtre d'incohérence.
    pub async fn renew_certificate(&self, paths: &Paths) -> Result<()> {
        let (key, csr_pem) = new_key_and_csr()?;
        let r = self
            .http
            .post(format!("{}/api/v1/renew", self.servers.current()))
            .json(&RenewRequest { csr_pem })
            .send()
            .await?;
        let resp: RenewResponse = Self::check(r).await?.json().await?;
        anyhow::ensure!(
            !tls::pem_certs(&resp.cert_pem)?.is_empty(),
            "certificat renouvelé vide"
        );
        // La clé d'abord, le certificat ensuite : la présence de agent.crt.new
        // signifie que la paire est complète (cf. finish_pending_renewal).
        write_private(&pending(&paths.key()), key.serialize_pem().as_bytes())?;
        write_private(&pending(&paths.cert()), resp.cert_pem.as_bytes())?;
        finish_pending_renewal(paths)?;
        Ok(())
    }
}

fn pending(p: &std::path::Path) -> std::path::PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".new");
    s.into()
}

/// Termine un renouvellement interrompu (arrêt pendant le remplacement des fichiers).
/// Renvoie `true` si une nouvelle paire clé/certificat a été mise en place.
pub fn finish_pending_renewal(paths: &Paths) -> Result<bool> {
    let (key_new, cert_new) = (pending(&paths.key()), pending(&paths.cert()));
    if !cert_new.exists() {
        // Paire incomplète (arrêt pendant l'écriture) : on la jette, l'ancienne reste valide.
        let _ = std::fs::remove_file(&key_new);
        return Ok(false);
    }
    if key_new.exists() {
        std::fs::rename(&key_new, paths.key())?;
    }
    std::fs::rename(&cert_new, paths.cert())?;
    Ok(true)
}

fn new_key_and_csr() -> Result<(rcgen::KeyPair, String)> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, crate::sysinfo::hostname());
    let csr = params.serialize_request(&key)?;
    Ok((key, csr.pem()?))
}

/// Enrôlement : récupère la CA, vérifie son empreinte, envoie la CSR.
/// Le jeton a déjà servi à enrôler `host_id` (commande d'installation rejouée).
#[derive(Debug, serde::Deserialize)]
pub struct AlreadyEnrolled {
    pub host_id: String,
    #[serde(rename = "error")]
    pub message: String,
    code: String,
}

impl std::fmt::Display for AlreadyEnrolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AlreadyEnrolled {}

fn parse_already_enrolled(body: &str) -> Option<AlreadyEnrolled> {
    serde_json::from_str::<AlreadyEnrolled>(body)
        .ok()
        .filter(|e| e.code == ALREADY_ENROLLED)
}

pub async fn enroll(cfg: &mut AgentConfig, paths: &Paths, os: OsKind) -> Result<String> {
    let token = cfg
        .enroll_token
        .clone()
        .filter(|t| !t.is_empty())
        .context("aucun jeton d'enrôlement (--token)")?;
    anyhow::ensure!(!cfg.server_url.is_empty(), "server_url manquant (--server)");
    anyhow::ensure!(
        !cfg.ca_fingerprint.is_empty(),
        "empreinte de CA manquante (--ca-fingerprint)"
    );
    let base = cfg.server_url.trim_end_matches('/').to_string();

    // 1. CA du serveur, vérifiée par empreinte.
    let insecure = build(tls::insecure_config()?, Duration::from_secs(30))?;
    let ca_pem = insecure
        .get(format!("{base}/api/v1/ca"))
        .send()
        .await
        .with_context(|| format!("connexion à {base}"))?
        .error_for_status()?
        .text()
        .await?;
    let ca_der = tls::pem_certs(&ca_pem)?.remove(0);
    let got = fingerprint_der(&ca_der);
    let want = normalize_fingerprint(&cfg.ca_fingerprint);
    if got != want {
        bail!("empreinte de la CA inattendue !\n  attendue : {want}\n  reçue    : {got}\nConnexion interrompue (possible interception).");
    }

    // 2. Clé + CSR générées localement (la clé privée ne quitte jamais la machine).
    let (key, csr_pem) = new_key_and_csr()?;
    let hostname = crate::sysinfo::hostname();

    let client = build(
        tls::pinned_config(&ca_pem, cfg.relaxed_hostname_check)?,
        Duration::from_secs(60),
    )?;
    let r = client
        .post(format!("{base}/api/v1/enroll"))
        .json(&EnrollRequest {
            token,
            hostname,
            os,
            csr_pem,
            agent_version: AGENT_VERSION.into(),
        })
        .send()
        .await?;
    let status = r.status().as_u16();
    if status == 409 {
        let body = r.text().await.unwrap_or_default();
        return match parse_already_enrolled(&body) {
            Some(e) => Err(e.into()),
            None => Err(HttpError {
                status,
                message: body.chars().take(300).collect(),
            }
            .into()),
        };
    }
    let resp: EnrollResponse = Api::check(r).await?.json().await?;
    // La CA renvoyée doit être exactement celle épinglée.
    let returned = tls::pem_certs(&resp.ca_pem)?
        .into_iter()
        .next()
        .context("CA absente de la réponse")?;
    anyhow::ensure!(
        fingerprint_der(&returned) == want,
        "la CA renvoyée à l'enrôlement diffère de la CA épinglée"
    );

    crate::config::lock_down(paths);
    write_private(&paths.key(), key.serialize_pem().as_bytes())?;
    write_private(&paths.cert(), resp.cert_pem.as_bytes())?;
    write_private(&paths.ca(), resp.ca_pem.as_bytes())?;
    write_private(&paths.host_id(), resp.host_id.as_bytes())?;

    cfg.enroll_token = None;
    cfg.ca_fingerprint = want;
    cfg.save(&paths.config)?;
    Ok(resp.host_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayed_enrollment_is_recognised() {
        let e = parse_already_enrolled(
            r#"{"error":"déjà enrôlée : …","code":"already_enrolled","host_id":"abc"}"#,
        )
        .unwrap();
        assert_eq!(e.host_id, "abc");
        assert!(parse_already_enrolled(r#"{"error":"conflit"}"#).is_none());
        assert!(
            parse_already_enrolled(r#"{"error":"x","code":"autre","host_id":"abc"}"#).is_none()
        );
    }

    fn paths(name: &str) -> Paths {
        let base =
            std::env::temp_dir().join(format!("homeostat-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        Paths {
            config: base.join("agent.toml"),
            data: base.clone(),
            logs: base.join("logs"),
        }
    }

    #[test]
    fn pending_renewal_is_completed_or_discarded() {
        let p = paths("renew");
        std::fs::write(p.key(), "old-key").unwrap();
        std::fs::write(p.cert(), "old-cert").unwrap();

        // Clé seule (arrêt avant l'écriture du certificat) : jetée, ancienne paire conservée.
        write_private(&pending(&p.key()), b"new-key").unwrap();
        assert!(!finish_pending_renewal(&p).unwrap());
        assert_eq!(std::fs::read_to_string(p.key()).unwrap(), "old-key");
        assert!(!pending(&p.key()).exists());

        // Paire complète : mise en place.
        write_private(&pending(&p.key()), b"new-key").unwrap();
        write_private(&pending(&p.cert()), b"new-cert").unwrap();
        assert!(finish_pending_renewal(&p).unwrap());
        assert_eq!(std::fs::read_to_string(p.key()).unwrap(), "new-key");
        assert_eq!(std::fs::read_to_string(p.cert()).unwrap(), "new-cert");

        // Arrêt entre les deux renommages : seul le certificat reste à déplacer.
        write_private(&pending(&p.cert()), b"newer-cert").unwrap();
        assert!(finish_pending_renewal(&p).unwrap());
        assert_eq!(std::fs::read_to_string(p.cert()).unwrap(), "newer-cert");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(p.key()).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&p.data);
    }
}
