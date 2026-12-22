//! Conteneurs Docker Compose : recherche de Docker sur la machine, images plus récentes
//! dans les registres, mise à jour avec retour à l'ancienne image si la nouvelle ne
//! démarre pas.
//!
//! Seuls les services Compose en marche dont l'image vient d'un registre sont mis à jour.
//! Tout le reste est listé avec la raison pour laquelle Homeostat n'y touche pas.

use crate::linux::{self, UnitCtx};
use crate::live;
use crate::sysinfo::{run, Output};
use crate::ApplyOutcome;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use homeostat_common::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

const SOCKET: &str = "/var/run/docker.sock";
const SEARCH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin";
/// `HOME` : docker y lit les identifiants des registres (`docker login` fait en root).
const ENV: &[(&str, &str)] = &[
    ("LC_ALL", "C.UTF-8"),
    ("HOME", "/root"),
    ("PATH", SEARCH_PATH),
];
const PULL_TIMEOUT: Duration = Duration::from_secs(3600);
const UP_TIMEOUT: Duration = Duration::from_secs(900);
/// Attente d'un conteneur dont le contrôle de santé n'a pas encore répondu.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(300);
/// Un conteneur doit tenir ce temps sans redémarrer.
const STABLE_FOR: Duration = Duration::from_secs(15);
/// Un contrôle de santé en échec laisse ce temps au conteneur pour se rétablir.
const UNHEALTHY_FOR: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// API du moteur Docker (socket locale)
// ---------------------------------------------------------------------------

struct Engine(reqwest::Client);

/// Réponse en erreur du moteur : code HTTP (0 : pas de réponse) et message.
#[derive(Debug, Clone)]
struct EngineError(u16, String);

impl Engine {
    fn new() -> Result<Self> {
        Ok(Engine(
            reqwest::Client::builder()
                .unix_socket(SOCKET)
                .no_proxy()
                .timeout(Duration::from_secs(45))
                .build()?,
        ))
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<Value, EngineError> {
        let r = req
            .send()
            .await
            .map_err(|e| EngineError(0, format!("{:#}", anyhow::Error::from(e.without_url()))))?;
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(v);
        }
        let msg = v["message"].as_str().unwrap_or(body.trim()).to_string();
        Err(EngineError(status.as_u16(), msg))
    }

    async fn get(&self, path: &str) -> Result<Value, EngineError> {
        self.call(self.0.get(format!("http://docker{path}"))).await
    }

    async fn image(&self, reference: &str) -> Result<Value, EngineError> {
        self.get(&format!("/images/{}/json", enc(reference))).await
    }

    async fn image_id(&self, reference: &str) -> Option<String> {
        string(&self.image(reference).await.ok()?["Id"])
    }

    /// Fait pointer `reference` (`dépôt:étiquette`) sur l'image `id`.
    async fn tag(&self, id: &str, reference: &str) -> Result<(), EngineError> {
        let repo = image_name(reference);
        let tag = reference[repo.len()..].trim_start_matches(':');
        let url = format!(
            "http://docker/images/{}/tag?repo={}&tag={}",
            enc(id),
            enc(repo),
            if tag.is_empty() { "latest" } else { tag }
        );
        self.call(self.0.post(url)).await.map(|_| ())
    }

    async fn remove_image(&self, reference: &str) -> Result<(), EngineError> {
        let url = format!("http://docker/images/{}", enc(reference));
        self.call(self.0.delete(url)).await.map(|_| ())
    }

    /// Empreinte actuelle de l'image dans son registre.
    async fn remote_digest(&self, image: &str) -> Result<String, EngineError> {
        let url = format!("http://docker/distribution/{}/json", enc(image));
        let mut req = self.0.get(url);
        if let Some(auth) = registry_auth(image, &docker_config()) {
            req = req.header("X-Registry-Auth", auth);
        }
        let v = self.call(req).await?;
        string(&v["Descriptor"]["digest"])
            .ok_or_else(|| EngineError(0, "réponse sans empreinte".into()))
    }

    /// Conteneurs présents, avec le détail de chacun.
    async fn containers(&self) -> Result<Vec<Found>, EngineError> {
        let list = self.get("/containers/json?all=true").await?;
        let mut v = vec![];
        for c in list.as_array().into_iter().flatten() {
            let Some(id) = c["Id"].as_str() else { continue };
            // Supprimé entre-temps : ignoré.
            if let Ok(d) = self.get(&format!("/containers/{id}/json")).await {
                v.extend(Found::parse(&d));
            }
        }
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }
}

/// Référence d'image utilisable dans une URL : seuls ses caractères valides sont gardés.
fn enc(reference: &str) -> String {
    reference
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "/:@._-".contains(*c))
        .collect()
}

fn string(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// Registre d'une image, sous le nom que `docker login` lui donne dans sa configuration.
fn registry_of(image: &str) -> &str {
    match image.split_once('/') {
        Some((h, _)) if h.contains(['.', ':']) || h == "localhost" => h,
        _ => "https://index.docker.io/v1/",
    }
}

fn docker_config() -> Value {
    std::fs::read("/root/.docker/config.json")
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// En-tête `X-Registry-Auth` d'après la configuration de `docker login`.
fn registry_auth(image: &str, config: &Value) -> Option<String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let server = registry_of(image);
    let raw = b64.decode(config["auths"][server]["auth"].as_str()?).ok()?;
    let raw = String::from_utf8(raw).ok()?;
    let (user, password) = raw.split_once(':')?;
    let auth = json!({ "username": user, "password": password, "serveraddress": server });
    Some(base64::engine::general_purpose::URL_SAFE.encode(auth.to_string()))
}

// ---------------------------------------------------------------------------
// Conteneurs et projets Compose
// ---------------------------------------------------------------------------

/// Projet Compose, d'après les étiquettes que Compose pose sur ses conteneurs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Project {
    name: String,
    dir: String,
    files: Vec<String>,
    env_files: Vec<String>,
}

/// Conteneur présent sur la machine.
#[derive(Debug, Clone)]
struct Found {
    id: String,
    name: String,
    image: String,
    image_id: String,
    project: Option<Project>,
    service: Option<String>,
    config_hash: Option<String>,
    /// Lancé par `docker compose run` : ponctuel.
    oneoff: bool,
    running: bool,
    restarting: bool,
    restarts: i64,
    exit_code: i64,
    health: Option<String>,
    network_mode: String,
    /// Dernière erreur de démarrage donnée par Docker.
    error: String,
    version: Option<String>,
}

impl Found {
    fn parse(d: &Value) -> Option<Found> {
        let labels = &d["Config"]["Labels"];
        let label = |k: &str| string(&labels[k]);
        let list = |k: &str| -> Vec<String> {
            label(k)
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        Some(Found {
            id: string(&d["Id"])?,
            name: string(&d["Name"])?.trim_start_matches('/').to_string(),
            image: string(&d["Config"]["Image"])?,
            image_id: string(&d["Image"]).unwrap_or_default(),
            project: label("com.docker.compose.project").map(|name| Project {
                name,
                dir: label("com.docker.compose.project.working_dir").unwrap_or_default(),
                files: list("com.docker.compose.project.config_files"),
                env_files: list("com.docker.compose.project.environment_file"),
            }),
            service: label("com.docker.compose.service"),
            config_hash: label("com.docker.compose.config-hash"),
            oneoff: label("com.docker.compose.oneoff").is_some_and(|v| v == "True"),
            running: d["State"]["Running"] == json!(true),
            restarting: d["State"]["Restarting"] == json!(true),
            restarts: d["RestartCount"].as_i64().unwrap_or(0),
            exit_code: d["State"]["ExitCode"].as_i64().unwrap_or(0),
            health: string(&d["State"]["Health"]["Status"]).filter(|h| h != "none"),
            network_mode: string(&d["HostConfig"]["NetworkMode"]).unwrap_or_default(),
            error: string(&d["State"]["Error"]).unwrap_or_default(),
            version: label("org.opencontainers.image.version"),
        })
    }
}

/// `docker compose` (extension) ou `docker-compose`, version 2 ou plus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Compose {
    program: String,
    plugin: bool,
}

impl Compose {
    /// Arguments communs à toute commande sur un projet.
    fn args(&self, p: &Project) -> Vec<String> {
        let mut v: Vec<String> = vec![];
        if self.plugin {
            v.push("compose".into());
        }
        v.extend(["--ansi", "never", "--progress", "plain", "-p"].map(String::from));
        v.push(p.name.clone());
        v.extend(["--project-directory".into(), p.dir.clone()]);
        for f in &p.files {
            v.extend(["-f".into(), f.clone()]);
        }
        for f in &p.env_files {
            v.extend(["--env-file".into(), f.clone()]);
        }
        v
    }

    async fn run(&self, p: &Project, args: &[&str]) -> Result<Output> {
        let base = self.args(p);
        let all: Vec<&str> = base
            .iter()
            .map(String::as_str)
            .chain(args.iter().copied())
            .collect();
        run(&self.program, &all, ENV, Duration::from_secs(60)).await
    }
}

/// Ce que le fichier Compose dit d'un service aujourd'hui.
#[derive(Debug, Clone, Default)]
struct ServiceConfig {
    image: Option<String>,
    build: bool,
    hash: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ProjectConfig {
    services: HashMap<String, ServiceConfig>,
    /// Variables utilisées par le fichier mais sans valeur.
    unset: Vec<String>,
}

/// `The "TAG" variable is not set. Defaulting to a blank string.`
fn unset_variables(stderr: &str) -> Vec<String> {
    let mut v: Vec<String> = stderr
        .lines()
        .filter_map(|l| {
            let name = l
                .split(" variable is not set")
                .next()
                .filter(|h| h.len() < l.len())?;
            let name = name.rsplit("The ").next()?;
            Some(name.trim_matches(['\\', '"', ' ']).to_string())
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

fn parse_config(config: &str, hashes: &str, stderr: &str) -> Result<ProjectConfig> {
    let v: Value = serde_json::from_str(config)?;
    let hashes: HashMap<&str, &str> = hashes
        .lines()
        .filter_map(|l| l.trim().split_once(' '))
        .collect();
    Ok(ProjectConfig {
        services: v["services"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, s)| {
                let c = ServiceConfig {
                    image: string(&s["image"]),
                    build: !s["build"].is_null(),
                    hash: hashes.get(name.as_str()).map(|h| h.to_string()),
                };
                (name.clone(), c)
            })
            .collect(),
        unset: unset_variables(stderr),
    })
}

/// Lit le fichier Compose d'un projet ; l'erreur est affichée telle quelle.
async fn project_config(compose: &Compose, p: &Project) -> Result<ProjectConfig, String> {
    if p.files.is_empty() {
        return Err("projet Compose sans fichier connu".into());
    }
    if let Some(f) = p.files.iter().find(|f| !Path::new(f).is_file()) {
        return Err(format!(
            "fichier Compose introuvable sur la machine : {f} (déplacé, ou projet créé par un outil comme Portainer)"
        ));
    }
    let run = |args: &'static [&'static str]| async move {
        let mut all = vec!["--profile", "*", "config"];
        all.extend(args);
        compose.run(p, &all).await.map_err(|e| format!("{e:#}"))
    };
    let out = run(&["--format", "json"]).await?;
    if !out.ok() {
        return Err(format!(
            "fichier Compose invalide : {}",
            last_line(&out.stderr)
        ));
    }
    let hashes = run(&["--hash", "*"])
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();
    parse_config(&out.stdout, &hashes, &out.stderr)
        .map_err(|e| format!("fichier Compose illisible : {e}"))
}

/// Dernière ligne utile d'une sortie de docker, sans l'habillage de ses journaux.
fn last_line(s: &str) -> String {
    let l = s
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("aucun détail");
    let l = match l.split_once("msg=\"") {
        Some((_, m)) => m.strip_suffix('"').unwrap_or(m).replace("\\\"", "\""),
        None => l.to_string(),
    };
    l.chars().take(400).collect()
}

/// Raison de ne pas toucher à un conteneur (`None` : Homeostat peut le mettre à jour).
fn hands_off(c: &Found, cfg: Option<&Result<ProjectConfig, String>>) -> Option<String> {
    let Some((project, service)) = c.project.as_ref().zip(c.service.as_ref()) else {
        return Some("lancé sans Docker Compose".into());
    };
    if c.image.contains("@sha256:") || c.image.starts_with("sha256:") {
        return Some("version figée par son empreinte dans le fichier Compose".into());
    }
    let cfg = match cfg {
        None => return Some("Docker Compose introuvable".into()),
        Some(Err(e)) => return Some(e.clone()),
        Some(Ok(cfg)) => cfg,
    };
    let Some(s) = cfg.services.get(service) else {
        return Some(format!(
            "le service {service} n'est plus dans le fichier Compose de {}",
            project.name
        ));
    };
    if s.build {
        return Some("image construite sur cette machine".into());
    }
    if let Some(wanted) = s.image.as_ref().filter(|i| **i != c.image) {
        return Some(format!(
            "le fichier Compose demande maintenant {wanted} : lancez « docker compose up -d » pour l'appliquer"
        ));
    }
    // Lancé avec des variables tapées à la main : recréé par Homeostat, il les perdrait.
    if !cfg.unset.is_empty() && s.hash != c.config_hash {
        return Some(format!(
            "le fichier Compose utilise {} sans valeur : ajoutez-la au fichier .env du projet",
            cfg.unset.join(", ")
        ));
    }
    if !c.running {
        return Some("à l'arrêt".into());
    }
    None
}

// ---------------------------------------------------------------------------
// Recherche de Docker
// ---------------------------------------------------------------------------

fn find_program(name: &str) -> Option<String> {
    SEARCH_PATH
        .split(':')
        .map(|d| format!("{d}/{name}"))
        .find(|p| Path::new(p).is_file())
}

/// Sockets d'un Docker lancé sans root par un utilisateur.
fn rootless_sockets() -> Vec<String> {
    let Ok(rd) = std::fs::read_dir("/run/user") else {
        return vec![];
    };
    rd.filter_map(|e| Some(e.ok()?.path().join("docker.sock")))
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

/// `systemctl show` : (unité installée, état).
fn unit_status(show: &str) -> (bool, String) {
    let get = |k: &str| {
        show.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or("")
            .trim()
            .to_string()
    };
    (get("LoadState=") == "loaded", get("ActiveState="))
}

fn major(version: &str) -> u32 {
    let v = version.trim().trim_start_matches('v');
    v.split('.')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Conclusion de la recherche. `installed` : service systemd ou socket présents.
fn diagnose(answers: bool, compose: bool, installed: bool, rootless: bool) -> Option<DockerIssue> {
    match (answers, compose) {
        (true, true) => None,
        (true, false) => Some(DockerIssue::ComposeMissing),
        _ if installed => Some(DockerIssue::Stopped),
        _ if rootless => Some(DockerIssue::Rootless),
        _ => Some(DockerIssue::NotInstalled),
    }
}

struct Probe {
    engine: Option<Engine>,
    compose: Option<Compose>,
    report: DockerReport,
}

async fn probe_engine(active: &str, stopped: bool) -> (Option<(Engine, String)>, String) {
    if stopped {
        // Pas interrogé : la socket de systemd relancerait un service arrêté exprès.
        return (
            None,
            format!("service docker à l'arrêt (systemd : {active})"),
        );
    }
    if !Path::new(SOCKET).exists() {
        return (None, "aucun service docker sur cette machine".into());
    }
    let engine = match Engine::new() {
        Ok(e) => e,
        Err(e) => return (None, format!("{e:#}")),
    };
    match engine.get("/version").await {
        Ok(v) => {
            let version = string(&v["Version"]).unwrap_or_else(|| "?".into());
            (
                Some((engine, version.clone())),
                format!("version {version}"),
            )
        }
        Err(e) => (None, format!("ne répond pas : {}", e.1)),
    }
}

/// Compose 2 : extension de docker, ou programme à part.
async fn probe_compose(cli: Option<&String>) -> (Option<(Compose, String)>, String) {
    let mut old = None;
    let candidates = [
        (cli.cloned(), true),
        (find_program("docker-compose"), false),
    ];
    for (program, plugin) in candidates {
        let Some(program) = program else { continue };
        let args: &[&str] = if plugin {
            &["compose", "version", "--short"]
        } else {
            &["version", "--short"]
        };
        let Ok(o) = run(&program, args, ENV, Duration::from_secs(30)).await else {
            continue;
        };
        let version = o.stdout.trim().trim_start_matches('v').to_string();
        if !o.ok() || version.is_empty() {
            continue;
        }
        if major(&version) >= 2 {
            let detail = format!("version {version}");
            return (Some((Compose { program, plugin }, version)), detail);
        }
        old = Some(version);
    }
    let detail = match old {
        Some(v) => format!("docker-compose {v} trouvé, version 2 ou plus nécessaire"),
        None => "ni « docker compose », ni « docker-compose »".into(),
    };
    (None, detail)
}

async fn probe() -> Probe {
    let cli = find_program("docker");
    let (unit, active) = match run(
        "systemctl",
        &["show", "--property=LoadState,ActiveState", "docker.service"],
        ENV,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(o) if o.ok() => unit_status(&o.stdout),
        _ => (false, String::new()), // sans systemd
    };
    let stopped = unit && !matches!(active.as_str(), "active" | "activating" | "reloading");
    let socket = Path::new(SOCKET).exists();
    let (engine, service_detail) = probe_engine(&active, stopped).await;
    let (compose, compose_detail) = probe_compose(cli.as_ref()).await;
    let check = |what: &str, found: bool, detail: String| DockerCheck {
        what: what.into(),
        found,
        detail,
    };
    let mut checks = vec![
        check(
            "Commande docker",
            cli.is_some(),
            cli.unwrap_or_else(|| "absente de /usr/bin, /usr/local/bin et /snap/bin".into()),
        ),
        check(
            "Socket du service",
            socket,
            if socket {
                SOCKET.into()
            } else {
                format!("{SOCKET} n'existe pas")
            },
        ),
        check("Service docker", engine.is_some(), service_detail),
        check("Docker Compose", compose.is_some(), compose_detail),
    ];
    let rootless = rootless_sockets();
    if engine.is_none() {
        if !rootless.is_empty() {
            checks.push(check("Docker sans root", true, rootless.join(", ")));
        }
        if let Some(p) = find_program("podman") {
            checks.push(check("Podman", true, format!("{p}, non pris en charge")));
        }
    }
    let issue = diagnose(
        engine.is_some(),
        compose.is_some(),
        unit || socket,
        !rootless.is_empty(),
    );
    let (engine, engine_version) = engine.unzip();
    let (compose, compose_version) = compose.unzip();
    Probe {
        engine,
        compose,
        report: DockerReport {
            issue,
            checks,
            engine: engine_version,
            compose: compose_version,
            ..Default::default()
        },
    }
}

// ---------------------------------------------------------------------------
// Registres
// ---------------------------------------------------------------------------

/// Dernières réponses des registres. Les interroger compte dans les limites de
/// téléchargement (Docker Hub : 100 par tranche de 6 h sans compte).
#[derive(Default)]
pub struct Digests {
    last: Option<(Instant, DateTime<Utc>)>,
    known: HashMap<String, Digest>,
}

#[derive(Debug, Clone, Default)]
struct Digest {
    digest: Option<String>,
    error: Option<String>,
}

/// Au plus une interrogation par heure, et 60 images par tranche de 6 h.
fn registry_interval(images: usize) -> Duration {
    Duration::from_secs(3600.max(360 * images as u64))
}

fn registry_error(e: &EngineError) -> String {
    let m = e.1.to_lowercase();
    if e.0 == 429 || m.contains("toomanyrequests") || m.contains("rate limit") {
        "limite de téléchargement du registre atteinte, nouvel essai plus tard".into()
    } else if matches!(e.0, 401 | 403 | 404)
        || ["denied", "unauthorized", "not found", "manifest unknown"]
            .iter()
            .any(|w| m.contains(w))
    {
        "introuvable dans le registre, ou accès refusé (« docker login » à faire en root sur la machine)".into()
    } else {
        format!("registre injoignable : {}", last_line(&e.1))
    }
}

impl Digests {
    async fn refresh(&mut self, engine: &Engine, images: &BTreeSet<String>, force: bool) {
        self.known.retain(|k, _| images.contains(k));
        let due = force
            || self
                .last
                .is_none_or(|(t, _)| t.elapsed() >= registry_interval(images.len()));
        let mut failures = 0;
        let mut asked = false;
        for image in images {
            if !due && self.known.contains_key(image) {
                continue;
            }
            asked = true;
            match engine.remote_digest(image).await {
                Ok(d) => {
                    failures = 0;
                    let d = Digest {
                        digest: Some(d),
                        error: None,
                    };
                    self.known.insert(image.clone(), d);
                }
                Err(e) => {
                    tracing::info!(image, "registre : {}", e.1);
                    // L'empreinte déjà connue reste valable.
                    self.known.entry(image.clone()).or_default().error = Some(registry_error(&e));
                    // Registre muet : inutile d'attendre le délai de chaque image.
                    failures += (e.0 == 0 || e.0 >= 500) as u32;
                    if failures >= 3 {
                        break;
                    }
                }
            }
        }
        if due && asked {
            self.last = Some((Instant::now(), Utc::now()));
        }
    }
}

// ---------------------------------------------------------------------------
// Rapport
// ---------------------------------------------------------------------------

/// Fichiers Compose des projets rencontrés, lus une fois chacun.
async fn configs(
    compose: Option<&Compose>,
    found: &[Found],
) -> HashMap<Project, Result<ProjectConfig, String>> {
    let mut map = HashMap::new();
    let Some(compose) = compose else { return map };
    for p in found.iter().filter_map(|f| f.project.as_ref()) {
        if !map.contains_key(p) {
            map.insert(p.clone(), project_config(compose, p).await);
        }
    }
    map
}

/// État de Docker et de ses conteneurs. `force` : interroger les registres même si la
/// dernière réponse est récente.
pub async fn report(digests: &tokio::sync::Mutex<Digests>, force: bool) -> DockerReport {
    let Probe {
        engine,
        compose,
        mut report,
    } = probe().await;
    let Some(engine) = engine else { return report };
    let mut found = match engine.containers().await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!("liste des conteneurs : {}", e.1);
            return report;
        }
    };
    let faults: HashMap<String, String> = found
        .iter()
        .filter_map(|f| Some((f.name.clone(), lost_network(f, &found)?)))
        .collect();
    found.retain(|f| !f.oneoff);
    let cfgs = configs(compose.as_ref(), &found).await;
    let mut list = vec![];
    for f in &found {
        // Empreintes sous lesquelles l'image en service est connue de son registre.
        let image = engine.image(&f.image_id).await.unwrap_or(Value::Null);
        let mut own: Vec<String> = image["RepoDigests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str()?.split_once('@').map(|(_, d)| d.to_string()))
            .collect();
        let mut note = hands_off(f, f.project.as_ref().and_then(|p| cfgs.get(p)));
        if note.is_none() && own.is_empty() && !image.is_null() {
            note = Some("image construite ou importée sur cette machine".into());
        }
        if !own.contains(&f.image_id) {
            own.push(f.image_id.clone());
        }
        list.push((f, own, note));
    }
    let images: BTreeSet<String> = list
        .iter()
        .filter(|(_, _, note)| note.is_none())
        .map(|(f, ..)| f.image.clone())
        .collect();
    let mut digests = digests.lock().await;
    digests.refresh(&engine, &images, force).await;
    report.checked_at = digests.last.map(|(_, at)| at);
    report.containers = list
        .into_iter()
        .map(|(f, own, note)| {
            let known = note
                .is_none()
                .then(|| digests.known.get(&f.image))
                .flatten();
            let latest = known.and_then(|d| d.digest.clone());
            let state = match (&note, &latest) {
                (Some(_), _) => ContainerState::Unmanaged,
                (None, None) => ContainerState::Unknown,
                (None, Some(d)) if own.contains(d) => ContainerState::UpToDate,
                (None, Some(_)) => ContainerState::Available,
            };
            Container {
                name: f.name.clone(),
                image: f.image.clone(),
                project: f.project.as_ref().map(|p| p.name.clone()),
                service: f.service.clone(),
                running: f.running,
                version: f.version.clone(),
                state,
                current: own.first().cloned(),
                latest,
                note: note.or_else(|| known.and_then(|d| d.error.clone())),
                fault: faults.get(&f.name).cloned(),
            }
        })
        .collect();
    report
}

// ---------------------------------------------------------------------------
// Mise à jour
// ---------------------------------------------------------------------------

/// Commandes lancées pour un service, chacune dans son unité systemd.
pub const STEPS: [&str; 4] = ["pull", "up", "rollback", "dependents"];

/// Service à mettre à jour, tel qu'il était avant.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Target {
    project: Project,
    service: String,
    image: String,
    old_id: String,
    /// Conteneurs du service (plusieurs s'il est répliqué).
    containers: Vec<String>,
    ids: Vec<String>,
    /// Son contrôle de santé était bon (ou absent) avant la mise à jour.
    healthy: bool,
}

/// Conteneur qui passe par le réseau du service mis à jour.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Dependent {
    name: String,
    /// Projet, service et nombre d'exemplaires ; `None` : lancé sans Compose.
    service: Option<(Project, String, usize)>,
}

/// Avancement, écrit après chaque service pour reprendre après un arrêt de l'agent.
#[derive(Debug, Serialize, Deserialize)]
struct State {
    compose: Compose,
    targets: Vec<Target>,
    next: usize,
    /// Relevés avant de remplacer le service en cours : après une coupure de la machine,
    /// Docker ne peut plus les relancer et rien ne les distingue de conteneurs arrêtés.
    #[serde(default)]
    dependents: Option<Vec<Dependent>>,
    cleanup: bool,
    applied: Vec<String>,
    failed: Vec<String>,
    rejected: Vec<String>,
    errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub applied: Vec<String>,
    pub failed: Vec<String>,
    pub rejected: Vec<String>,
    pub error: Option<String>,
}

impl Outcome {
    pub fn split(self) -> (ApplyOutcome, Vec<String>) {
        let o = ApplyOutcome {
            applied: self.applied,
            failed: self.failed,
            error: self.error,
            ..Default::default()
        };
        (o, self.rejected)
    }
}

fn failure(msg: impl Into<String>) -> Outcome {
    Outcome {
        error: Some(msg.into()),
        ..Default::default()
    }
}

/// Étiquette qui garde l'image précédente d'un service, pour y revenir.
fn backup_tag(t: &Target) -> String {
    let mut name = String::new();
    for c in format!("{}-{}", t.project.name, t.service)
        .to_lowercase()
        .chars()
    {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    format!("homeostat-precedent/{}:latest", name.trim_end_matches('-'))
}

/// Regroupe les conteneurs demandés par service. Rend aussi ceux qui sont écartés.
fn targets(
    found: &[Found],
    cfgs: &HashMap<Project, Result<ProjectConfig, String>>,
    only: &[String],
    exclusions: &[String],
) -> (Vec<Target>, Vec<String>) {
    let mut v: Vec<Target> = vec![];
    let mut skipped = vec![];
    for name in only {
        let Some(f) = found.iter().find(|f| f.name == *name) else {
            skipped.push(format!("{name} : n'existe plus sur la machine"));
            continue;
        };
        let banned = container_excluded(
            &Container {
                name: f.name.clone(),
                image: f.image.clone(),
                service: f.service.clone(),
                ..Default::default()
            },
            exclusions,
        );
        if let Some(p) = banned {
            skipped.push(format!("{name} : banni ({p})"));
            continue;
        }
        if let Some(why) = hands_off(f, f.project.as_ref().and_then(|p| cfgs.get(p))) {
            skipped.push(format!("{name} : {why}"));
            continue;
        }
        let (Some(project), Some(service)) = (&f.project, &f.service) else {
            continue;
        };
        if v.iter()
            .any(|t| t.project == *project && t.service == *service)
        {
            continue; // autre exemplaire du même service
        }
        let same: Vec<&Found> = found
            .iter()
            .filter(|o| o.running && !o.oneoff && o.project == f.project && o.service == f.service)
            .collect();
        v.push(Target {
            project: project.clone(),
            service: service.clone(),
            image: f.image.clone(),
            old_id: f.image_id.clone(),
            containers: same.iter().map(|o| o.name.clone()).collect(),
            ids: same.iter().map(|o| o.id.clone()).collect(),
            healthy: same
                .iter()
                .all(|o| o.health.as_deref().is_none_or(|h| h == "healthy")),
        });
    }
    (v, skipped)
}

/// Met à jour les conteneurs demandés, service par service.
pub async fn update(
    ctx: &UnitCtx,
    digests: &tokio::sync::Mutex<Digests>,
    only: &[String],
    exclusions: &[String],
    cleanup: bool,
    log: &mut String,
) -> Outcome {
    live::step(JobStep::Refresh);
    let p = probe().await;
    let (Some(engine), Some(compose)) = (p.engine, p.compose) else {
        let missing: Vec<String> = p
            .report
            .checks
            .iter()
            .filter(|c| !c.found)
            .map(|c| format!("{} : {}", c.what, c.detail))
            .collect();
        return failure(format!("Docker inutilisable : {}", missing.join(" ; ")));
    };
    let found = match engine.containers().await {
        Ok(f) => f,
        Err(e) => return failure(format!("liste des conteneurs : {}", e.1)),
    };
    let cfgs = configs(Some(&compose), &found).await;
    let (targets, skipped) = targets(&found, &cfgs, only, exclusions);
    for s in &skipped {
        log.push_str(&format!("Ignoré : {s}\n"));
    }
    let mut state = State {
        compose,
        targets,
        next: 0,
        dependents: None,
        cleanup,
        applied: vec![],
        failed: vec![],
        rejected: vec![],
        errors: vec![],
    };
    if state.targets.is_empty() {
        log.push_str("Aucun conteneur à mettre à jour.\n");
        return Outcome::default();
    }
    run_targets(ctx, &engine, digests, &mut state, log).await
}

/// Reprise après un arrêt de l'agent. `None` : rien n'avait commencé.
pub async fn resume(
    ctx: &UnitCtx,
    digests: &tokio::sync::Mutex<Digests>,
    log: &mut String,
) -> Option<Outcome> {
    let mut state: State = serde_json::from_slice(&std::fs::read(ctx.state()).ok()?).ok()?;
    for step in STEPS {
        let c = ctx.sub(step);
        if let Some(o) = linux::finish_detached(&c, PULL_TIMEOUT).await {
            log.push_str(&format!("\n$ (unité {})\n{}", c.unit, o.combined()));
            live::sync(log);
        }
    }
    // La machine a pu redémarrer : Docker est peut-être encore en train de se lancer.
    let mut engine = None;
    for _ in 0..12 {
        engine = probe().await.engine;
        if engine.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    let Some(engine) = engine else {
        return Some(failure("Docker ne répond pas après la reprise"));
    };
    if !log.is_empty() && !log.ends_with('\n') {
        log.push('\n');
    }
    log.push_str("Reprise de la mise à jour des conteneurs.\n");
    Some(run_targets(ctx, &engine, digests, &mut state, log).await)
}

fn save(ctx: &UnitCtx, state: &State) {
    let r = std::fs::create_dir_all(&ctx.dir)
        .and_then(|_| std::fs::write(ctx.state(), serde_json::to_vec(state).unwrap_or_default()));
    if let Err(e) = r {
        tracing::warn!("état du job {} : {e}", ctx.unit);
    }
}

async fn run_targets(
    ctx: &UnitCtx,
    engine: &Engine,
    digests: &tokio::sync::Mutex<Digests>,
    state: &mut State,
    log: &mut String,
) -> Outcome {
    live::expect(state.targets.len(), vec![]);
    while state.next < state.targets.len() {
        live::done(state.next);
        let t = state.targets[state.next].clone();
        let dependents = match state.dependents.take() {
            Some(d) => Ok(d),
            None => engine.containers().await.map(|f| dependents_of(&f, &t)),
        };
        state.dependents = dependents.as_ref().ok().cloned();
        save(ctx, state);
        log.push_str(&format!(
            "\n=== {} / {} ({}) ===\n",
            t.project.name, t.service, t.image
        ));
        let job = Step {
            ctx,
            engine,
            compose: &state.compose,
            t: &t,
            dependents: dependents.as_deref().unwrap_or_default(),
            cleanup: state.cleanup,
        };
        let mut lost = vec![];
        let done = match &dependents {
            Ok(_) => job.run(log, &mut lost).await,
            Err(e) => Err(Failure {
                why: format!("liste des conteneurs, rien n'a été changé : {}", e.1),
                rejected: false,
            }),
        };
        match done {
            Ok(true) => state.applied.extend(t.containers.clone()),
            Ok(false) => {}
            Err(Failure { why, rejected }) => {
                log.push_str(&format!("ERREUR : {why}\n"));
                state.errors.push(format!("{} : {why}", t.service));
                state.failed.extend(t.containers.clone());
                if rejected {
                    state.rejected.extend(t.containers.clone());
                }
            }
        }
        for (name, why) in lost {
            log.push_str(&format!("ERREUR : {why}\n"));
            state.errors.push(why);
            state.failed.push(name);
        }
        // L'image téléchargée peut être plus récente que la dernière réponse du registre.
        digests.lock().await.known.remove(&t.image);
        live::sync(log);
        state.next += 1;
        state.dependents = None;
    }
    live::done(state.next);
    save(ctx, state);
    Outcome {
        applied: std::mem::take(&mut state.applied),
        failed: std::mem::take(&mut state.failed),
        rejected: std::mem::take(&mut state.rejected),
        error: (!state.errors.is_empty()).then(|| state.errors.join(" ; ")),
    }
}

struct Failure {
    why: String,
    /// La nouvelle image est en cause (et non le réseau ou le registre).
    rejected: bool,
}

/// Mise à jour d'un service.
struct Step<'a> {
    ctx: &'a UnitCtx,
    engine: &'a Engine,
    compose: &'a Compose,
    t: &'a Target,
    dependents: &'a [Dependent],
    cleanup: bool,
}

impl Step<'_> {
    /// `Ok(true)` : nouvelle image en service ; `Ok(false)` : rien de nouveau. `lost` reçoit
    /// les conteneurs qui dépendent du service et n'ont pas pu être recréés.
    async fn run(
        &self,
        log: &mut String,
        lost: &mut Vec<(String, String)>,
    ) -> Result<bool, Failure> {
        let t = self.t;
        let backup = backup_tag(t);
        // Sans étiquette, l'ancienne image pourrait disparaître dès le téléchargement.
        if self.engine.image_id(&backup).await.as_deref() != Some(t.old_id.as_str()) {
            let _ = self.engine.remove_image(&backup).await;
            if let Err(e) = self.engine.tag(&t.old_id, &backup).await {
                return Err(Failure {
                    why: format!(
                        "image en service non sauvegardée, rien n'a été changé : {}",
                        e.1
                    ),
                    rejected: false,
                });
            }
        }
        live::step(JobStep::Download);
        let pulled = self
            .compose(
                "pull",
                &t.project,
                &["pull".into(), t.service.clone()],
                PULL_TIMEOUT,
                log,
            )
            .await;
        let new_id = self.engine.image_id(&t.image).await;
        if let Err(e) = pulled {
            // Reprise après une coupure, réseau pas encore revenu : l'image est déjà là et le
            // service peut-être déjà remplacé. S'arrêter ici laisserait le travail à moitié fait.
            if new_id.is_none() || new_id.as_deref() == Some(t.old_id.as_str()) {
                let _ = self.engine.remove_image(&backup).await;
                return Err(Failure {
                    why: format!("téléchargement impossible, rien n'a été changé : {e:#}"),
                    rejected: false,
                });
            }
            log.push_str("Registre injoignable, mais la nouvelle image est déjà sur la machine.\n");
        }
        if new_id.as_deref() == Some(t.old_id.as_str()) {
            log.push_str("Image déjà à jour.\n");
            let _ = self.engine.remove_image(&backup).await;
            return Ok(false);
        }
        live::step(JobStep::Install);
        let up = match self.up("up", log).await {
            Ok(()) => self.verify(log).await,
            Err(e) => Err(format!("{e:#}")),
        };
        if let Err(why) = up {
            let failure = self.rollback(&backup, new_id.as_deref(), why, log).await;
            self.dependents(log, lost).await;
            return Err(failure);
        }
        self.dependents(log, lost).await;
        if self.cleanup {
            live::step(JobStep::Cleanup);
            let _ = self.engine.remove_image(&backup).await;
            match self.engine.remove_image(&t.old_id).await {
                Ok(()) | Err(EngineError(404, _)) => log.push_str("Ancienne image supprimée.\n"),
                // Encore utilisée par un autre conteneur.
                Err(e) => log.push_str(&format!("Ancienne image gardée : {}\n", e.1)),
            }
        } else {
            log.push_str(&format!("Ancienne image gardée sous {backup}\n"));
        }
        Ok(true)
    }

    /// Remet l'ancienne image en service.
    async fn rollback(
        &self,
        backup: &str,
        new_id: Option<&str>,
        why: String,
        log: &mut String,
    ) -> Failure {
        let t = self.t;
        log.push_str(&format!("La nouvelle image ne démarre pas : {why}\n"));
        self.container_logs(log).await;
        log.push_str("Retour à l'ancienne image.\n");
        let restored = match self.engine.tag(&t.old_id, &t.image).await {
            Err(e) => Err(e.1),
            Ok(()) => match self.up("rollback", log).await {
                Ok(()) => self.verify(log).await,
                Err(e) => Err(format!("{e:#}")),
            },
        };
        let why = match restored {
            Ok(()) => {
                let _ = self.engine.remove_image(backup).await;
                if let (true, Some(id)) = (self.cleanup, new_id) {
                    match self.engine.remove_image(id).await {
                        Ok(()) => log.push_str("Image refusée supprimée.\n"),
                        Err(e) => log.push_str(&format!("Image refusée gardée : {}\n", e.1)),
                    }
                }
                format!("la nouvelle image ne démarre pas ({why}), l'ancienne a été remise en service")
            }
            Err(e) => format!(
                "la nouvelle image ne démarre pas ({why}) et l'ancienne non plus ({e}) : à reprendre à la main, l'ancienne image est sous {backup}"
            ),
        };
        Failure {
            why,
            rejected: true,
        }
    }

    /// Recrée le service avec l'image présente sur la machine, sans toucher aux autres.
    async fn up(&self, step: &str, log: &mut String) -> Result<()> {
        let args = up_args(&[(&self.t.service, self.t.containers.len())], false);
        self.compose(step, &self.t.project, &args, UP_TIMEOUT, log)
            .await
    }

    /// Recrée les conteneurs qui passent par le réseau de celui qui vient d'être remplacé
    /// (VPN par exemple) : ils pointent sur l'ancien, qui n'existe plus.
    async fn dependents(&self, log: &mut String, lost: &mut Vec<(String, String)>) {
        let parent = &self.t.service;
        for d in self.dependents {
            let Some((project, service, n)) = &d.service else {
                let why = format!("{} utilisait le réseau de {parent} et n'est pas géré par Compose : à recréer à la main", d.name);
                lost.push((d.name.clone(), why));
                continue;
            };
            log.push_str(&format!(
                "{} utilise le réseau de {parent} : recréé aussi.\n",
                d.name
            ));
            let args = up_args(&[(service, *n)], true);
            if let Err(e) = self
                .compose("dependents", project, &args, UP_TIMEOUT, log)
                .await
            {
                let why = format!(
                    "{} utilise le réseau de {parent} et n'a pas pu être recréé : {e:#}",
                    d.name
                );
                lost.push((d.name.clone(), why));
            }
        }
    }

    async fn compose(
        &self,
        step: &str,
        p: &Project,
        args: &[String],
        timeout: Duration,
        log: &mut String,
    ) -> Result<()> {
        let mut all = self.compose.args(p);
        all.extend(args.iter().cloned());
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        log.push_str(&format!("$ docker compose {}\n", args.join(" ")));
        live::sync(log);
        let program = &self.compose.program;
        let out = linux::run_detached(&self.ctx.sub(step), ENV, program, &all, timeout).await?;
        let shown = compact(&out.combined());
        log.push_str(&shown);
        live::sync(log);
        if out.ok() {
            Ok(())
        } else {
            Err(anyhow!("{}", last_line(&shown)))
        }
    }

    /// Le service tourne-t-il vraiment ? Tous ses conteneurs doivent rester en marche, et
    /// leur contrôle de santé ne pas échouer s'il était bon avant.
    async fn verify(&self, log: &mut String) -> Result<(), String> {
        let start = Instant::now();
        let mut unhealthy: Option<Instant> = None;
        loop {
            let found = self.engine.containers().await.map_err(|e| e.1)?;
            let mine: Vec<&Found> = found
                .iter()
                .filter(|f| {
                    !f.oneoff
                        && f.project
                            .as_ref()
                            .is_some_and(|p| p.name == self.t.project.name)
                        && f.service.as_ref() == Some(&self.t.service)
                })
                .collect();
            match health(&mine, self.t.healthy) {
                Health::Down(why) => return Err(why),
                Health::Good if start.elapsed() >= STABLE_FOR => {
                    log.push_str("En marche.\n");
                    return Ok(());
                }
                Health::Good => unhealthy = None,
                Health::Bad => {
                    if unhealthy.get_or_insert(Instant::now()).elapsed() >= UNHEALTHY_FOR {
                        return Err("contrôle de santé en échec".into());
                    }
                }
                Health::Starting => {
                    unhealthy = None;
                    // Une longue migration de données : revenir en arrière l'abîmerait.
                    if start.elapsed() >= HEALTH_TIMEOUT {
                        log.push_str("AVERTISSEMENT : en marche, mais le contrôle de santé n'a pas encore répondu.\n");
                        return Ok(());
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn container_logs(&self, log: &mut String) {
        let program = find_program("docker").unwrap_or_else(|| "docker".into());
        for c in &self.t.containers {
            let o = run(
                &program,
                &["logs", "--tail", "20", c],
                ENV,
                Duration::from_secs(20),
            )
            .await;
            if let Ok(o) = o {
                log.push_str(&format!(
                    "--- fin du journal de {c} ---\n{}\n---\n",
                    o.combined().trim_end()
                ));
            }
        }
    }
}

/// `up` limité aux services donnés. Le nombre d'exemplaires est gardé : sans `--scale`,
/// Compose reviendrait à un seul.
fn up_args(services: &[(&str, usize)], recreate: bool) -> Vec<String> {
    let mut v: Vec<String> = ["up", "-d", "--no-deps", "--no-build", "--pull", "never"]
        .map(String::from)
        .into();
    if recreate {
        v.push("--force-recreate".into());
    }
    for (s, n) in services.iter().filter(|(_, n)| *n > 1) {
        v.extend(["--scale".into(), format!("{s}={n}")]);
    }
    v.extend(services.iter().map(|(s, _)| s.to_string()));
    v
}

fn shares_network(f: &Found, t: &Target) -> bool {
    f.network_mode
        .strip_prefix("container:")
        .is_some_and(|c| t.ids.iter().chain(&t.containers).any(|x| x == c))
}

/// Conteneurs en marche qui passent par le réseau de ce service, un par service Compose.
fn dependents_of(found: &[Found], t: &Target) -> Vec<Dependent> {
    let mut v: Vec<Dependent> = vec![];
    for f in found.iter().filter(|f| f.running && shares_network(f, t)) {
        let service = match (&f.project, &f.service) {
            (Some(p), Some(s)) if !f.oneoff => {
                let same = |o: &&Found| {
                    o.running && !o.oneoff && o.project == f.project && o.service == f.service
                };
                Some((p.clone(), s.clone(), found.iter().filter(same).count()))
            }
            _ => None,
        };
        if service.is_none() || v.iter().all(|d| d.service != service) {
            v.push(Dependent {
                name: f.name.clone(),
                service,
            });
        }
    }
    v
}

/// Le conteneur dont celui-ci utilise le réseau a été supprimé : il est coupé du réseau, ou
/// Docker n'arrive plus à le démarrer. Un conteneur arrêté volontairement n'est pas signalé.
fn lost_network(f: &Found, all: &[Found]) -> Option<String> {
    let parent = f.network_mode.strip_prefix("container:")?;
    let gone = !all.iter().any(|o| o.id == parent || o.name == parent);
    if !gone || !(f.running || f.error.to_lowercase().contains("no such container")) {
        return None;
    }
    let fix = match (&f.project, &f.service) {
        (Some(p), Some(s)) => format!("dans {}, lancer « docker compose up -d {s} »", p.dir),
        _ => "à recréer à la main".into(),
    };
    Some(format!(
        "le conteneur dont il utilise le réseau n'existe plus : {fix}"
    ))
}

#[derive(Debug, PartialEq)]
enum Health {
    Good,
    Starting,
    Bad,
    Down(String),
}

fn health(containers: &[&Found], was_healthy: bool) -> Health {
    if containers.is_empty() {
        return Health::Down("conteneur absent".into());
    }
    for c in containers {
        if c.restarting || c.restarts > 0 {
            return Health::Down(format!("il redémarre en boucle (code {})", c.exit_code));
        }
        if !c.running {
            return Health::Down(format!("il s'est arrêté (code {})", c.exit_code));
        }
    }
    if !was_healthy {
        return Health::Good;
    }
    let is = |s: &str| containers.iter().any(|c| c.health.as_deref() == Some(s));
    if is("unhealthy") {
        Health::Bad
    } else if is("starting") {
        Health::Starting
    } else {
        Health::Good
    }
}

/// Retire de la sortie de Compose le détail de chaque couche téléchargée.
fn compact(out: &str) -> String {
    let noise = |l: &str| {
        let l = l.trim();
        let mut words = l.split_whitespace();
        let first = words.next().unwrap_or("");
        first.len() == 12 && first.chars().all(|c| c.is_ascii_hexdigit()) && words.next().is_some()
    };
    let mut s = String::new();
    for l in out.lines().filter(|l| !noise(l) && !l.trim().is_empty()) {
        s.push_str(l.trim_end());
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(name: &str, service: &str) -> Found {
        Found {
            id: format!("id-{name}"),
            name: name.into(),
            image: "nginx:1.29".into(),
            image_id: "sha256:old".into(),
            project: Some(Project {
                name: "site".into(),
                dir: "/srv/site".into(),
                files: vec!["/srv/site/compose.yml".into()],
                env_files: vec![],
            }),
            service: Some(service.into()),
            config_hash: Some("h1".into()),
            oneoff: false,
            running: true,
            restarting: false,
            restarts: 0,
            exit_code: 0,
            health: None,
            network_mode: "site_default".into(),
            error: String::new(),
            version: None,
        }
    }

    fn config(
        image: &str,
        build: bool,
        hash: &str,
        unset: &[&str],
    ) -> Result<ProjectConfig, String> {
        let s = ServiceConfig {
            image: Some(image.into()),
            build,
            hash: Some(hash.into()),
        };
        Ok(ProjectConfig {
            services: HashMap::from([("web".into(), s)]),
            unset: unset.iter().map(|s| s.to_string()).collect(),
        })
    }

    /// Retour 4, H2 : coupure de la machine pendant la mise à jour d'un VPN.
    #[test]
    fn shared_network_survives_a_power_cut() {
        let vpn = found("site-vpn-1", "vpn");
        let mut client = found("site-client-1", "client");
        client.network_mode = "container:id-site-vpn-1".into();
        let mut idle = client.clone();
        idle.name = "site-idle-1".into();
        idle.service = Some("idle".into());
        idle.running = false;
        let mut alone = client.clone();
        alone.name = "solo".into();
        (alone.project, alone.service) = (None, None);
        let all = vec![vpn.clone(), client.clone(), idle.clone(), alone.clone()];
        let (t, _) = targets(
            &all,
            &HashMap::from([(
                vpn.project.clone().unwrap(),
                Ok(ProjectConfig {
                    services: HashMap::from([(
                        "vpn".into(),
                        ServiceConfig {
                            image: Some("nginx:1.29".into()),
                            build: false,
                            hash: Some("h1".into()),
                        },
                    )]),
                    unset: vec![],
                }),
            )]),
            &["site-vpn-1".into()],
            &[],
        );
        // Relevés avant le remplacement : le client en marche, pas celui qui était arrêté.
        let d = dependents_of(&all, &t[0]);
        assert_eq!(
            d.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            ["site-client-1", "solo"]
        );
        assert_eq!(d[0].service.as_ref().unwrap().1, "client");
        assert!(d[1].service.is_none());

        // La liste passe la reprise, et l'état écrit par un agent 0.3.0 reste lisible.
        let state = State {
            compose: Compose {
                program: "docker".into(),
                plugin: true,
            },
            targets: t,
            next: 0,
            dependents: Some(d.clone()),
            cleanup: false,
            applied: vec![],
            failed: vec![],
            rejected: vec![],
            errors: vec![],
        };
        let mut v = serde_json::to_value(&state).unwrap();
        let back: State = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back.dependents, Some(d));
        v.as_object_mut().unwrap().remove("dependents");
        assert!(serde_json::from_value::<State>(v)
            .unwrap()
            .dependents
            .is_none());

        // Après la coupure : le VPN a un nouvel identifiant.
        let mut new_vpn = vpn;
        new_vpn.id = "id-neuf".into();
        client.running = false;
        client.error = "No such container: id-site-vpn-1".into();
        let after = [new_vpn, client.clone(), idle.clone()];
        let why = lost_network(&client, &after).unwrap();
        assert!(
            why.contains("/srv/site") && why.contains("up -d client"),
            "{why}"
        );
        // Arrêté volontairement avant, ou parent présent : rien à signaler.
        assert!(lost_network(&idle, &after).is_none());
        assert!(lost_network(&all[1], &all).is_none());
    }

    #[test]
    fn search_conclusions() {
        assert_eq!(diagnose(true, true, true, false), None);
        assert_eq!(
            diagnose(true, false, true, false),
            Some(DockerIssue::ComposeMissing)
        );
        assert_eq!(
            diagnose(false, true, true, false),
            Some(DockerIssue::Stopped)
        );
        assert_eq!(
            diagnose(false, false, false, true),
            Some(DockerIssue::Rootless)
        );
        assert_eq!(
            diagnose(false, false, false, false),
            Some(DockerIssue::NotInstalled)
        );
        assert_eq!(
            unit_status("LoadState=loaded\nActiveState=inactive\n"),
            (true, "inactive".into())
        );
        assert!(!unit_status("LoadState=not-found\nActiveState=inactive\n").0);
        assert_eq!((major("v2.40.3"), major("1.29.2"), major("x")), (2, 1, 0));
    }

    #[test]
    fn containers_left_alone() {
        let c = found("site-web-1", "web");
        let ok = config("nginx:1.29", false, "h1", &[]);
        assert_eq!(hands_off(&c, Some(&ok)), None);
        let why = |c: &Found, cfg: &Result<ProjectConfig, String>| hands_off(c, Some(cfg)).unwrap();
        assert!(why(&c, &config("nginx:1.29", true, "h1", &[])).contains("construite"));
        assert!(why(&c, &config("nginx:1.30", false, "h1", &[])).contains("nginx:1.30"));
        assert!(why(&c, &Err("fichier absent".into())).contains("fichier absent"));
        // Variable sans valeur : sans danger seulement si le conteneur a été créé ainsi.
        assert!(why(&c, &config("nginx:1.29", false, "h2", &["TAG"])).contains("TAG"));
        assert_eq!(
            hands_off(&c, Some(&config("nginx:1.29", false, "h1", &["TAG"]))),
            None
        );
        let pinned = Found {
            image: "nginx@sha256:00".into(),
            ..c.clone()
        };
        assert!(why(&pinned, &ok).contains("figée"));
        let stopped = Found {
            running: false,
            ..c.clone()
        };
        assert!(why(&stopped, &ok).contains("arrêt"));
        assert!(why(
            &Found {
                project: None,
                ..c.clone()
            },
            &ok
        )
        .contains("sans Docker Compose"));
        assert!(why(&found("site-db-1", "db"), &ok).contains("n'est plus dans"));
    }

    #[test]
    fn one_target_per_service() {
        let all = [found("site-web-1", "web"), found("site-web-2", "web")];
        let cfgs = HashMap::from([(
            all[0].project.clone().unwrap(),
            config("nginx:1.29", false, "h1", &[]),
        )]);
        let only: Vec<String> = ["site-web-1", "site-web-2", "parti"]
            .map(String::from)
            .into();
        let (t, skipped) = targets(&all, &cfgs, &only, &[]);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].containers, ["site-web-1", "site-web-2"]);
        assert_eq!(skipped, ["parti : n'existe plus sur la machine"]);
        // Les exemplaires sont gardés.
        assert!(up_args(&[("web", 2)], false).contains(&"web=2".to_string()));
        assert!(!up_args(&[("web", 1)], false).contains(&"--scale".to_string()));
        // Banni : jamais mis à jour, même demandé.
        let (t, skipped) = targets(&all, &cfgs, &only[..1], &["docker:web".into()]);
        assert!(t.is_empty() && skipped[0].contains("banni"));
        assert_eq!(
            backup_tag(&Target {
                project: Project {
                    name: "mon_site".into(),
                    ..all[0].project.clone().unwrap()
                },
                service: "Web.Front_".into(),
                image: String::new(),
                old_id: String::new(),
                containers: vec![],
                ids: vec![],
                healthy: true,
            }),
            "homeostat-precedent/mon-site-web-front:latest"
        );
    }

    #[test]
    fn health_after_update() {
        let ok = found("a", "web");
        let with = |h: &str| Found {
            health: Some(h.into()),
            ..ok.clone()
        };
        assert_eq!(health(&[&ok], true), Health::Good);
        assert_eq!(health(&[&with("starting")], true), Health::Starting);
        assert_eq!(health(&[&with("unhealthy")], true), Health::Bad);
        // Déjà en mauvaise santé avant : on demande seulement qu'il tourne.
        assert_eq!(health(&[&with("unhealthy")], false), Health::Good);
        assert!(matches!(
            health(
                &[
                    &ok,
                    &Found {
                        running: false,
                        ..ok.clone()
                    }
                ],
                true
            ),
            Health::Down(_)
        ));
        assert!(matches!(
            health(
                &[&Found {
                    restarts: 1,
                    ..ok.clone()
                }],
                true
            ),
            Health::Down(_)
        ));
        assert!(matches!(health(&[], true), Health::Down(_)));
    }

    #[test]
    fn compose_output() {
        let err = "time=\"2026\" level=warning msg=\"The \\\"XX\\\" variable is not set. Defaulting to a blank string.\"\nautre\n";
        assert_eq!(unset_variables(err), ["XX"]);
        let c = parse_config(
            r#"{"services":{"a":{"image":"x:1"},"b":{"build":{"context":"."}}}}"#,
            "a abc\nb def\n",
            "",
        )
        .unwrap();
        assert_eq!(c.services["a"].hash.as_deref(), Some("abc"));
        assert!(c.services["b"].build && !c.services["a"].build);
        assert_eq!(
            last_line("x\ntime=\"t\" level=error msg=\"no \\\"y\\\"\"\n\n"),
            "no \"y\""
        );
    }

    #[test]
    fn registries() {
        assert_eq!(registry_of("nginx:1"), "https://index.docker.io/v1/");
        assert_eq!(registry_of("lscr.io/linuxserver/x"), "lscr.io");
        assert_eq!(registry_of("localhost:5000/x"), "localhost:5000");
        let cfg = json!({ "auths": { "ghcr.io": { "auth": "bW9pOnA6dw==" } } });
        let h = registry_auth("ghcr.io/a/b", &cfg).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE.decode(h).unwrap();
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            (v["username"].as_str(), v["password"].as_str()),
            (Some("moi"), Some("p:w"))
        );
        assert_eq!(registry_auth("nginx", &cfg), None);
        // Docker Hub sans compte : 100 demandes par tranche de 6 h.
        assert_eq!(registry_interval(3).as_secs(), 3600);
        assert_eq!(registry_interval(50).as_secs(), 5 * 3600);
        assert!(registry_error(&EngineError(500, "toomanyrequests: …".into())).contains("limite"));
        assert!(
            registry_error(&EngineError(500, "pull access denied".into())).contains("docker login")
        );
    }
}
