//! API de Portainer (`/api`, en-tête `X-API-Key`), et celle de Docker qu'il relaie.

use homeostat_common::docker::{enc, string, Found};
use reqwest::Method;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Certificat refusé : son empreinte, et s'il devait être un autre.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub fingerprint: String,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    Certificate(Refused),
    /// Réponse en erreur : code HTTP et message.
    Status(u16, String),
    Unreachable(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Certificate(r) if r.changed => write!(
                f,
                "le certificat de Portainer a changé (empreinte {}) : vérifiez-le, puis confirmez-le dans Intégrations",
                r.fingerprint
            ),
            Error::Certificate(r) => write!(
                f,
                "certificat non reconnu (empreinte {}) : à confirmer dans Intégrations",
                r.fingerprint
            ),
            Error::Status(401, _) => write!(f, "clé refusée par Portainer"),
            Error::Status(403, m) => write!(f, "droits insuffisants pour cette clé : {m}"),
            Error::Status(s, m) if m.is_empty() => write!(f, "réponse {s} de Portainer"),
            Error::Status(_, m) => write!(f, "{m}"),
            Error::Unreachable(m) => write!(f, "Portainer injoignable : {m}"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

/// Vérification normale, ou un seul certificat accepté s'il est épinglé.
#[derive(Debug)]
struct Check {
    /// `None` : aucune autorité connue sur cette machine.
    normal: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
    pin: Option<String>,
    refused: Arc<Mutex<Option<Refused>>>,
}

impl ServerCertVerifier for Check {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let fingerprint = format!("sha256:{}", hex::encode(Sha256::digest(cert)));
        let r = match &self.pin {
            Some(p) if *p == fingerprint => Ok(ServerCertVerified::assertion()),
            Some(_) => Err(CertificateError::ApplicationVerificationFailure.into()),
            None => match &self.normal {
                Some(v) => v.verify_server_cert(cert, intermediates, name, ocsp, now),
                None => Err(CertificateError::UnknownIssuer.into()),
            },
        };
        if r.is_err() {
            *self.refused.lock().unwrap() = Some(Refused {
                fingerprint,
                changed: self.pin.is_some(),
            });
        }
        r
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub struct Client {
    http: reqwest::Client,
    base: String,
    key: reqwest::header::HeaderValue,
    env: i64,
    refused: Arc<Mutex<Option<Refused>>>,
}

// États d'une stack ; 1 : active.
pub const STOPPED: i64 = 2;
pub const DEPLOYING: i64 = 3;
pub const FAILED: i64 = 4;

/// Stack telle que Portainer la donne. `env` porte ses mots de passe : jamais affiché,
/// enregistré ni journalisé.
#[derive(Clone)]
pub struct Stack {
    pub id: i64,
    pub name: String,
    pub status: i64,
    pub compose: bool,
    /// Branche Git ; `None` : stack écrite dans Portainer.
    pub git_ref: Option<String>,
    env: Value,
    message: String,
}

impl Stack {
    fn parse(v: &Value) -> Option<Stack> {
        Some(Stack {
            id: v["Id"].as_i64()?,
            name: string(&v["Name"])?,
            status: v["Status"].as_i64().unwrap_or(0),
            compose: v["Type"].as_i64() == Some(2),
            git_ref: v["GitConfig"].is_object().then(|| {
                v["GitConfig"]["ReferenceName"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            }),
            env: v["Env"].clone(),
            message: v["DeploymentStatus"]
                .as_array()
                .and_then(|a| a.last())
                .and_then(|s| string(&s["Message"]))
                .unwrap_or_default(),
        })
    }

    /// Remplace les valeurs des variables de la stack dans un texte destiné au journal.
    pub fn scrub(&self, text: &str) -> String {
        let mut values: Vec<&str> = self
            .env
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["value"].as_str())
            .flat_map(|v| v.lines())
            .filter(|v| v.len() >= 4)
            .collect();
        // Une valeur peut en contenir une autre.
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        values
            .into_iter()
            .fold(text.to_string(), |t, v| t.replace(v, "•••"))
    }

    pub fn message(&self) -> String {
        self.scrub(&self.message)
    }
}

/// Image présente sur la machine.
pub struct Image {
    pub id: String,
    pub tags: Vec<String>,
    /// Empreintes sous lesquelles son registre la connaît.
    pub digests: Vec<String>,
}

impl Client {
    /// `url` : adresse de Portainer, sans `/api`.
    pub fn new(url: &str, key: &str, env: i64, pin: Option<&str>) -> anyhow::Result<Client> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let refused = Arc::new(Mutex::new(None));
        let provider = Arc::new(crate::pki::ring_provider());
        let check = Check {
            normal: WebPkiServerVerifier::builder_with_provider(roots.into(), provider.clone())
                .build()
                .ok(),
            algorithms: provider.signature_verification_algorithms,
            pin: pin.map(String::from),
            refused: refused.clone(),
        };
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(check))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut key = reqwest::header::HeaderValue::from_str(key)?;
        key.set_sensitive(true);
        Ok(Client {
            http: reqwest::Client::builder()
                .use_preconfigured_tls(tls)
                // La clé ne doit partir que vers l'adresse réglée.
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(45))
                .user_agent(concat!("homeostat/", env!("CARGO_PKG_VERSION")))
                .build()?,
            base: format!("{}/api", url.trim_end_matches('/')),
            key,
            env,
            refused,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("X-API-Key", self.key.clone());
        if let Some(b) = body {
            req = req.json(&b);
        }
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        self.refused.lock().unwrap().take();
        let r = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                if let Some(r) = self.refused.lock().unwrap().take() {
                    return Err(Error::Certificate(r));
                }
                let cause = anyhow::Error::from(e.without_url());
                return Err(Error::Unreachable(format!("{cause:#}")));
            }
        };
        let status = r.status();
        let bytes = r.bytes().await.map_err(|e| {
            Error::Unreachable(format!("{:#}", anyhow::Error::from(e.without_url())))
        })?;
        if status.is_success() {
            return Ok(bytes.to_vec());
        }
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let text = |k: &str| v[k].as_str().unwrap_or_default().trim().to_string();
        let (message, details) = (text("message"), text("details"));
        let message = if details.is_empty() || details == message {
            message
        } else {
            format!("{message} ({details})")
        };
        Err(Error::Status(
            status.as_u16(),
            message.chars().take(400).collect(),
        ))
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let bytes = self.send(method, path, body, None).await?;
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    async fn get(&self, path: &str) -> Result<Value> {
        self.call(Method::GET, path, None).await
    }
    fn docker(&self, path: &str) -> String {
        format!("/endpoints/{}/docker{path}", self.env)
    }

    // --- Portainer ---

    pub async fn version(&self) -> Result<String> {
        let unknown = || Error::Unreachable("cette adresse n'est pas celle d'un Portainer".into());
        match self.get("/system/status").await {
            Err(Error::Status(404, _)) => string(&self.get("/status").await?["Version"]),
            r => string(&r?["Version"]),
        }
        .ok_or_else(unknown)
    }

    /// La clé est-elle celle d'un administrateur de Portainer ?
    pub async fn is_admin(&self) -> Result<bool> {
        Ok(self.get("/users/me").await?["Role"].as_i64() == Some(1))
    }

    /// Environnements Docker (sans Swarm ni Kubernetes) : identifiant et nom.
    pub async fn environments(&self) -> Result<Vec<(i64, String)>> {
        let v = self.get("/endpoints").await?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .filter(|e| matches!(e["Type"].as_i64(), Some(1 | 2 | 4)))
            .filter_map(|e| Some((e["Id"].as_i64()?, string(&e["Name"])?)))
            .collect())
    }

    pub async fn stacks(&self) -> Result<Vec<Stack>> {
        let v = self.get("/stacks").await?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["EndpointId"].as_i64() == Some(self.env))
            .filter_map(Stack::parse)
            .collect())
    }

    pub async fn stack(&self, id: i64) -> Result<Stack> {
        Stack::parse(&self.get(&format!("/stacks/{id}")).await?)
            .ok_or_else(|| Error::Status(500, "réponse illisible".into()))
    }

    /// « Pull and redeploy ». Les variables sont renvoyées telles quelles : sans elles,
    /// Portainer les effacerait.
    pub async fn redeploy(&self, s: &Stack, pull: bool) -> Result<()> {
        let path = format!("/stacks/{}/git/redeploy?endpointId={}", s.id, self.env);
        let env = if s.env.is_array() {
            s.env.clone()
        } else {
            json!([])
        };
        let body = json!({
            "env": env,
            "prune": false,
            "pullImage": pull,
            "repositoryReferenceName": s.git_ref,
        });
        // D'anciennes versions ne répondent qu'une fois la stack déployée.
        let wait = Some(Duration::from_secs(1800));
        self.send(Method::PUT, &path, Some(body), wait).await?;
        Ok(())
    }

    // --- Docker, à travers Portainer ---

    pub async fn containers(&self) -> Result<Vec<Found>> {
        let list = self.get(&self.docker("/containers/json?all=1")).await?;
        let mut v = vec![];
        for id in list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["Id"].as_str())
        {
            match self
                .get(&self.docker(&format!("/containers/{}/json", enc(id))))
                .await
            {
                Ok(d) => v.extend(Found::parse(&d)),
                // Supprimé entre-temps.
                Err(Error::Status(404, _)) => {}
                Err(e) => return Err(e),
            }
        }
        v.retain(|f| !f.oneoff);
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }

    /// `None` : image absente.
    pub async fn image(&self, reference: &str) -> Result<Option<Image>> {
        let path = self.docker(&format!("/images/{}/json", enc(reference)));
        let v = match self.get(&path).await {
            Err(Error::Status(404, _)) => return Ok(None),
            r => r?,
        };
        let list = |k: &str| -> Vec<String> {
            v[k].as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| Some(s.as_str()?.to_string()))
                .collect()
        };
        Ok(string(&v["Id"]).map(|id| Image {
            id,
            tags: list("RepoTags"),
            digests: list("RepoDigests")
                .iter()
                .filter_map(|d| Some(d.split_once('@')?.1.to_string()))
                .collect(),
        }))
    }

    /// Empreinte actuelle d'une image dans son registre, demandée par Docker lui-même.
    pub async fn remote_digest(&self, image: &str) -> Result<String> {
        let path = self.docker(&format!("/distribution/{}/json", enc(image)));
        string(&self.get(&path).await?["Descriptor"]["digest"])
            .ok_or_else(|| Error::Status(500, "réponse sans empreinte".into()))
    }

    /// Fait pointer `reference` (`dépôt:étiquette`) sur l'image `id`.
    pub async fn tag(&self, id: &str, reference: &str) -> Result<()> {
        let repo = homeostat_common::image_name(reference);
        let tag = reference[repo.len()..].trim_start_matches(':');
        let path = self.docker(&format!(
            "/images/{}/tag?repo={}&tag={}",
            enc(id),
            enc(repo),
            if tag.is_empty() { "latest" } else { tag }
        ));
        self.call(Method::POST, &path, Some(json!({}))).await?;
        Ok(())
    }

    /// Étiquettes dont le dépôt commence par ce préfixe (`nom/`).
    pub async fn tags(&self, prefix: &str) -> Result<Vec<String>> {
        // {"reference":["<préfixe>*"]}
        let filters = format!("%7B%22reference%22%3A%5B%22{prefix}%2A%22%5D%7D");
        let v = self
            .get(&self.docker(&format!("/images/json?filters={filters}")))
            .await?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .flat_map(|i| i["RepoTags"].as_array().into_iter().flatten())
            .filter_map(|t| Some(t.as_str()?.to_string()))
            .filter(|t| t.starts_with(prefix))
            .collect())
    }

    /// Sans `force` : Docker garde une image encore utilisée.
    pub async fn remove_image(&self, reference: &str) -> Result<()> {
        let path = self.docker(&format!("/images/{}", enc(reference)));
        self.call(Method::DELETE, &path, None).await?;
        Ok(())
    }

    pub async fn logs(&self, container: &str) -> Result<String> {
        let path = self.docker(&format!(
            "/containers/{}/logs?stdout=1&stderr=1&tail=20",
            enc(container)
        ));
        Ok(demux(&self.send(Method::GET, &path, None, None).await?))
    }

    /// Le conteneur a-t-il un tunnel VPN monté ?
    pub async fn has_tunnel(&self, container: &str) -> Result<bool> {
        let path = self.docker(&format!("/containers/{}/exec", enc(container)));
        let cmd = json!({ "AttachStdout": true, "Cmd": ["cat", "/proc/net/dev"] });
        let v = self.call(Method::POST, &path, Some(cmd)).await?;
        let id = string(&v["Id"]).unwrap_or_default();
        let path = self.docker(&format!("/exec/{}/start", enc(&id)));
        let start = json!({ "Detach": false, "Tty": false });
        let out = self.send(Method::POST, &path, Some(start), None).await?;
        Ok(tunnel(&demux(&out)))
    }
}

fn tunnel(net_dev: &str) -> bool {
    net_dev
        .lines()
        .filter_map(|l| l.split_once(':'))
        .any(|(name, _)| ["tun", "wg"].iter().any(|p| name.trim().starts_with(p)))
}

/// Sortie d'un conteneur : Docker la découpe en blocs de 8 octets d'en-tête, sauf avec un
/// terminal.
fn demux(mut b: &[u8]) -> String {
    let mut out = vec![];
    while b.len() >= 8 && b[0] <= 2 && b[1..4] == [0, 0, 0] {
        let n = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize;
        let end = (8 + n).min(b.len());
        out.extend_from_slice(&b[8..end]);
        b = &b[end..];
    }
    out.extend_from_slice(b);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_output() {
        let mut b = vec![1, 0, 0, 0, 0, 0, 0, 3];
        b.extend(b"abc");
        b.extend([2, 0, 0, 0, 0, 0, 0, 2]);
        b.extend(b"d\n");
        assert_eq!(demux(&b), "abcd\n");
        assert_eq!(demux(b"brut"), "brut");
        let dev = "Inter-| Receive\n face |bytes\n    lo: 0 0\n  eth0: 1 1\n";
        assert!(!tunnel(dev));
        assert!(tunnel(&format!("{dev}  tun0: 0 0\n")));
        assert!(tunnel(&format!("{dev}   wg0: 0 0\n")));
    }

    #[test]
    fn stack_variables_never_show() {
        let s = Stack::parse(&json!({
            "Id": 1, "Name": "app", "Type": 2, "Status": 4, "GitConfig": {"ReferenceName": "refs/heads/main"},
            "Env": [{"name": "A", "value": "secret"}, {"name": "B", "value": "secret-long"}, {"name": "C", "value": "1"}],
            "DeploymentStatus": [{"Status": 3}, {"Status": 4, "Message": "mot de passe secret-long refusé, secret, 1"}],
        }))
        .unwrap();
        assert_eq!(s.message(), "mot de passe ••• refusé, •••, 1");
        assert_eq!(s.git_ref.as_deref(), Some("refs/heads/main"));
    }
}
