//! PKI interne : CA Homeostat, certificat serveur du canal agents (7171),
//! certificat auto-signé de l'interface web (7272) et signature des CSR agents.

use anyhow::{bail, Context, Result};
use base64::Engine;
use homeostat_common::fingerprint_der;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

pub struct Pki {
    dir: PathBuf,
    ca_cert: Certificate,
    ca_key: KeyPair,
    pub ca_pem: String,
    pub ca_fingerprint: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    /// SHA-256 (hex) du certificat serveur 7171 — épinglage PowerShell.
    pub server_cert_sha256: String,
    /// `sha256//<base64>` de la clé publique serveur 7171 — épinglage curl.
    pub server_spki_pin: String,
}

pub fn write_private(path: &Path, content: &str) -> Result<()> {
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Noms et IP du certificat 7171 en place.
pub fn issued_sans(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("server.sans"))
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn random_serial() -> SerialNumber {
    let mut b: [u8; 16] = rand::random();
    b[0] &= 0x7f; // positif
    SerialNumber::from(b.to_vec())
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut rd = pem.as_bytes();
    let cert = rustls_pemfile::certs(&mut rd)
        .next()
        .context("aucun certificat PEM")??;
    Ok(cert.to_vec())
}

impl Pki {
    /// Charge ou crée la PKI dans `dir`. `sans` = noms/IP du certificat 7171.
    pub fn load_or_create(dir: &Path, sans: &[String]) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let ca_crt = dir.join("ca.crt");
        let ca_key_p = dir.join("ca.key");

        if !ca_crt.exists() || !ca_key_p.exists() {
            tracing::info!("génération de la CA Homeostat");
            let key = KeyPair::generate()?;
            let mut p = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "Homeostat Internal CA");
            dn.push(DnType::OrganizationName, "Homeostat");
            p.distinguished_name = dn;
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            p.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
            p.not_after = OffsetDateTime::now_utc() + Duration::days(365 * 20);
            p.serial_number = Some(random_serial());
            let cert = p.self_signed(&key)?;
            std::fs::write(&ca_crt, cert.pem())?;
            write_private(&ca_key_p, &key.serialize_pem())?;
        }

        let ca_pem = std::fs::read_to_string(&ca_crt)?;
        let ca_key = KeyPair::from_pem(&std::fs::read_to_string(&ca_key_p)?)?;
        let ca_params = CertificateParams::from_ca_cert_pem(&ca_pem)?;
        // Re-signature en mémoire : même DN + même clé => émetteur valide pour la chaîne.
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_fingerprint = fingerprint_der(&pem_to_der(&ca_pem)?);

        let mut pki = Pki {
            dir: dir.to_path_buf(),
            ca_cert,
            ca_key,
            ca_pem,
            ca_fingerprint,
            server_cert_pem: String::new(),
            server_key_pem: String::new(),
            server_cert_sha256: String::new(),
            server_spki_pin: String::new(),
        };
        pki.ensure_server_cert(sans)?;
        Ok(pki)
    }

    fn ensure_server_cert(&mut self, sans: &[String]) -> Result<()> {
        let crt = self.dir.join("server.crt");
        let key = self.dir.join("server.key");
        let sans_file = self.dir.join("server.sans");
        let mut sans: Vec<String> = sans
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        sans.sort();
        sans.dedup();
        let wanted = sans.join(",");
        let current = std::fs::read_to_string(&sans_file).unwrap_or_default();

        if !crt.exists() || !key.exists() || current.trim() != wanted {
            tracing::info!(sans = %wanted, "émission du certificat serveur du canal agents");
            // On réutilise la clé existante pour ne pas casser l'épinglage des scripts d'installation.
            let kp = match std::fs::read_to_string(&key)
                .ok()
                .and_then(|k| KeyPair::from_pem(&k).ok())
            {
                Some(k) => k,
                None => KeyPair::generate()?,
            };
            let mut p = CertificateParams::new(sans.clone())?;
            let mut dn = DistinguishedName::new();
            dn.push(
                DnType::CommonName,
                sans.first().cloned().unwrap_or_else(|| "homeostat".into()),
            );
            p.distinguished_name = dn;
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            p.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
            p.not_after = OffsetDateTime::now_utc() + Duration::days(825);
            p.serial_number = Some(random_serial());
            let cert = p.signed_by(&kp, &self.ca_cert, &self.ca_key)?;
            std::fs::write(&crt, cert.pem())?;
            write_private(&key, &kp.serialize_pem())?;
            std::fs::write(&sans_file, &wanted)?;
        }

        self.server_cert_pem = std::fs::read_to_string(&crt)?;
        self.server_key_pem = std::fs::read_to_string(&key)?;
        let der = pem_to_der(&self.server_cert_pem)?;
        self.server_cert_sha256 = hex::encode(Sha256::digest(&der)).to_uppercase();
        let kp = KeyPair::from_pem(&self.server_key_pem)?;
        let spki = Sha256::digest(kp.public_key_der());
        self.server_spki_pin = format!(
            "sha256//{}",
            base64::engine::general_purpose::STANDARD.encode(spki)
        );
        Ok(())
    }

    /// Signe la CSR d'un agent. Le CN est forcé à l'UUID de l'hôte, EKU = clientAuth.
    pub fn sign_agent_csr(&self, csr_pem: &str, host_id: &str, days: i64) -> Result<String> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem).context("CSR invalide")?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host_id);
        dn.push(DnType::OrganizationName, "Homeostat Agent");
        csr.params.distinguished_name = dn;
        csr.params.subject_alt_names = vec![];
        csr.params.is_ca = IsCa::ExplicitNoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        csr.params.not_after = OffsetDateTime::now_utc() + Duration::days(days.max(1));
        csr.params.serial_number = Some(random_serial());
        csr.params.use_authority_key_identifier_extension = true;
        let cert = csr.signed_by(&self.ca_cert, &self.ca_key)?;
        Ok(cert.pem())
    }

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(ring_provider())
    }

    /// TLS du port 7171 : certificat client facultatif au niveau TLS
    /// (l'enrôlement s'en passe), exigé ensuite par l'application.
    pub fn agent_tls_config(&self) -> Result<Arc<ServerConfig>> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(pem_to_der(&self.ca_pem)?))?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Self::provider())
                .allow_unauthenticated()
                .build()?;
        let chain = vec![
            CertificateDer::from(pem_to_der(&self.server_cert_pem)?),
            CertificateDer::from(pem_to_der(&self.ca_pem)?),
        ];
        let key = load_key(&self.server_key_pem)?;
        let mut cfg = ServerConfig::builder_with_provider(Self::provider())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

fn load_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let mut rd = pem.as_bytes();
    match rustls_pemfile::private_key(&mut rd)? {
        Some(k) => Ok(k),
        None => bail!("clé privée PEM introuvable"),
    }
}

fn load_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut rd = pem.as_bytes();
    let v: Result<Vec<_>, _> = rustls_pemfile::certs(&mut rd).collect();
    let v = v?;
    if v.is_empty() {
        bail!("aucun certificat PEM");
    }
    Ok(v)
}

/// TLS de l'interface web (7272).
pub fn web_tls_config(cert_pem: &str, key_pem: &str) -> Result<Arc<ServerConfig>> {
    let mut cfg = ServerConfig::builder_with_provider(Pki::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(load_chain(cert_pem)?, load_key(key_pem)?)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Certificat auto-signé de l'UI, régénéré si absent.
pub fn ensure_web_self_signed(dir: &Path, sans: &[String]) -> Result<(String, String)> {
    let crt = dir.join("web.crt");
    let key = dir.join("web.key");
    if !crt.exists() || !key.exists() {
        tracing::info!("génération du certificat auto-signé de l'interface web");
        let kp = KeyPair::generate()?;
        let mut sans = sans.to_vec();
        sans.retain(|s| !s.is_empty());
        let mut p = CertificateParams::new(sans.clone())?;
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            sans.first().cloned().unwrap_or_else(|| "homeostat".into()),
        );
        dn.push(DnType::OrganizationName, "Homeostat");
        p.distinguished_name = dn;
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        p.not_after = OffsetDateTime::now_utc() + Duration::days(825);
        p.serial_number = Some(random_serial());
        let cert = p.self_signed(&kp)?;
        std::fs::write(&crt, cert.pem())?;
        write_private(&key, &kp.serialize_pem())?;
    }
    Ok((std::fs::read_to_string(crt)?, std::fs::read_to_string(key)?))
}

/// Empreinte du certificat client présenté (DER).
pub fn client_fingerprint(der: &[u8]) -> String {
    fingerprint_der(der)
}

/// Fournisseur crypto `ring` (pas de dépendance C/cmake, cross-compilation simple).
#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
