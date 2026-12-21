//! TLS côté agent : épinglage de la CA du serveur + certificat client.

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use std::sync::Arc;

#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Vérifie la chaîne vers la CA épinglée ; tolère (option) un nom ne
/// correspondant pas au SAN. L'EKU serverAuth reste exigé, un certificat
/// d'agent (clientAuth) ne peut donc pas se faire passer pour le serveur.
#[derive(Debug)]
struct PinnedCa {
    inner: Arc<WebPkiServerVerifier>,
    relaxed_name: bool,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        {
            Ok(v) => Ok(v),
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
            | Err(Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. }))
                if self.relaxed_name =>
            {
                Ok(ServerCertVerified::assertion())
            }
            Err(e) => Err(e),
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// N'accepte que la récupération initiale de la CA, dont l'empreinte est
/// ensuite comparée à celle fournie par l'administrateur.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let v: std::result::Result<Vec<_>, _> = rustls_pemfile::certs(&mut pem.as_bytes()).collect();
    let v = v?;
    if v.is_empty() {
        bail!("aucun certificat dans le PEM");
    }
    Ok(v)
}

pub fn pem_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut pem.as_bytes())?.context("clé privée absente")
}

fn base_builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    Ok(ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?)
}

pub fn insecure_config() -> Result<ClientConfig> {
    Ok(base_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider())))
        .with_no_client_auth())
}

fn pinned_verifier(ca_pem: &str, relaxed: bool) -> Result<Arc<PinnedCa>> {
    let mut roots = RootCertStore::empty();
    for c in pem_certs(ca_pem)? {
        roots.add(c)?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build()?;
    Ok(Arc::new(PinnedCa {
        inner,
        relaxed_name: relaxed,
    }))
}

/// Client sans certificat (enrôlement), CA épinglée.
pub fn pinned_config(ca_pem: &str, relaxed: bool) -> Result<ClientConfig> {
    Ok(base_builder()?
        .dangerous()
        .with_custom_certificate_verifier(pinned_verifier(ca_pem, relaxed)?)
        .with_no_client_auth())
}

/// Client mTLS (fonctionnement normal).
pub fn mtls_config(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    relaxed: bool,
) -> Result<ClientConfig> {
    Ok(base_builder()?
        .dangerous()
        .with_custom_certificate_verifier(pinned_verifier(ca_pem, relaxed)?)
        .with_client_auth_cert(pem_certs(cert_pem)?, pem_key(key_pem)?)?)
}
