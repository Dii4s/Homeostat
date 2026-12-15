//! Client HTTP du canal agents (7171).

use crate::config::{restrict, AgentConfig, Paths};
use crate::tls;
use anyhow::{bail, Context, Result};
use patchwarden_common::*;
use std::time::Duration;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Api {
    http: reqwest::Client,
    base: String,
}

fn build(cfg: rustls::ClientConfig, timeout: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(15))
        .user_agent(format!("patchwarden-agent/{AGENT_VERSION}"))
        .build()?)
}

impl Api {
    pub fn new(cfg: &AgentConfig, paths: &Paths) -> Result<Self> {
        let ca = std::fs::read_to_string(paths.ca())?;
        let cert = std::fs::read_to_string(paths.cert())?;
        let key = std::fs::read_to_string(paths.key())?;
        let tls = tls::mtls_config(&ca, &cert, &key, cfg.relaxed_hostname_check)?;
        Ok(Api { http: build(tls, Duration::from_secs(90))?, base: cfg.server_url.trim_end_matches('/').to_string() })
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
            .unwrap_or(body);
        bail!("HTTP {status}: {msg}")
    }

    pub async fn poll(&self, wait: u64) -> Result<PollResponse> {
        let r = self
            .http
            .get(format!("{}/api/v1/poll?wait={wait}", self.base))
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION.to_string())
            .send()
            .await?;
        Ok(Self::check(r).await?.json().await?)
    }

    pub async fn inventory(&self, inv: &Inventory) -> Result<()> {
        let r = self.http.post(format!("{}/api/v1/inventory", self.base)).json(inv).send().await?;
        Self::check(r).await?;
        Ok(())
    }

    /// `Ok(false)` si le serveur a annulé le job entre-temps.
    pub async fn job_start(&self, id: i64) -> Result<bool> {
        let r = self.http.post(format!("{}/api/v1/jobs/{id}/start", self.base)).send().await?;
        if r.status() == reqwest::StatusCode::CONFLICT {
            return Ok(false);
        }
        Self::check(r).await?;
        Ok(true)
    }

    pub async fn job_result(&self, id: i64, res: &JobResult) -> Result<()> {
        let r = self.http.post(format!("{}/api/v1/jobs/{id}/result", self.base)).json(res).send().await?;
        Self::check(r).await?;
        Ok(())
    }
}

/// Enrôlement : récupère la CA, vérifie son empreinte, envoie la CSR.
pub async fn enroll(cfg: &mut AgentConfig, paths: &Paths, os: OsKind) -> Result<String> {
    let token = cfg.enroll_token.clone().filter(|t| !t.is_empty()).context("aucun jeton d'enrôlement (--token)")?;
    anyhow::ensure!(!cfg.server_url.is_empty(), "server_url manquant (--server)");
    anyhow::ensure!(!cfg.ca_fingerprint.is_empty(), "empreinte de CA manquante (--ca-fingerprint)");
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

    // 2. Clé + CSR générées localement.
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::default();
    let hostname = crate::sysinfo::hostname();
    params.distinguished_name.push(rcgen::DnType::CommonName, hostname.clone());
    let csr = params.serialize_request(&key)?;

    let client = build(tls::pinned_config(&ca_pem, cfg.relaxed_hostname_check)?, Duration::from_secs(60))?;
    let r = client
        .post(format!("{base}/api/v1/enroll"))
        .json(&EnrollRequest { token, hostname, os, csr_pem: csr.pem()?, agent_version: AGENT_VERSION.into() })
        .send()
        .await?;
    let resp: EnrollResponse = Api::check(r).await?.json().await?;

    std::fs::create_dir_all(&paths.data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&paths.data, std::fs::Permissions::from_mode(0o700));
    }
    std::fs::write(paths.key(), key.serialize_pem())?;
    restrict(&paths.key());
    std::fs::write(paths.cert(), &resp.cert_pem)?;
    std::fs::write(paths.ca(), &resp.ca_pem)?;
    std::fs::write(paths.host_id(), &resp.host_id)?;

    cfg.enroll_token = None;
    cfg.ca_fingerprint = want;
    cfg.save(&paths.config)?;
    Ok(resp.host_id)
}
