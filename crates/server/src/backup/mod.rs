//! Sauvegarde chiffrée de la configuration (base, PKI, `server.toml`) et restauration.
//!
//! La restauration ne touche à rien tant qu'elle n'est pas confirmée : le fichier est
//! déchiffré et vérifié à part, puis mis en place au redémarrage du serveur, avant
//! l'ouverture de la base (`apply_pending`). L'état remplacé est gardé à côté.

pub mod container;
mod restore;
pub mod web;

pub use restore::{apply_pending, clean as clean_staged, confirm, marker, stage, Summary};

use crate::config::Config;
use crate::contacts::{self, Level, Notice};
use crate::db::{self, Db};
use crate::state::{AppState, Shared};
use crate::vault::Vault;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use container::{Header, Key};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const CONFIG_KEY: &str = "backup";
const STATE_KEY: &str = "backup_state";
/// Dossier choisi et son témoin.
const FOLDER_KEY: &str = "backup_folder";
/// Clé tirée du mot de passe, chiffrée par le coffre.
const SECRET_KEY: &str = "backup_key";
const EXT: &str = ".hbk";
pub const MIN_PASSWORD: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    /// `HH:MM`, chaque jour.
    pub time: String,
    pub timezone: String,
    /// `None` : `<data_dir>/backups`.
    pub dir: Option<PathBuf>,
    /// Nombre de fichiers gardés.
    pub keep: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            time: "02:00".into(),
            timezone: "Europe/Paris".into(),
            dir: None,
            keep: 14,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Dernier créneau réussi (ou date d'activation).
    pub slot: Option<String>,
    pub last_attempt: Option<String>,
    pub last_ok: Option<String>,
    pub last_file: Option<String>,
    pub last_error: Option<String>,
    /// Dernier message d'échec envoyé aux contacts.
    pub last_notified: Option<String>,
}

/// Un fichier témoin est posé dans le dossier choisi. Il manque : le partage n'est pas monté, et
/// une sauvegarde irait sur le disque du serveur sans que rien ne le montre.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Folder {
    dir: PathBuf,
    id: String,
    /// Repris de la 0.3.4 sur le disque du serveur : à signaler une fois aux contacts.
    tell_local: bool,
}

async fn read<T: serde::de::DeserializeOwned + Default>(db: &Db, key: &str) -> sqlx::Result<T> {
    Ok(db::setting(db, key)
        .await?
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default())
}

pub async fn settings(db: &Db) -> sqlx::Result<Settings> {
    read(db, CONFIG_KEY).await
}

pub async fn state(db: &Db) -> sqlx::Result<State> {
    read(db, STATE_KEY).await
}

async fn save_state(db: &Db, s: &State) -> sqlx::Result<()> {
    db::set_setting(db, STATE_KEY, &json!(s).to_string()).await
}

pub async fn key(db: &Db, vault: &Vault) -> Result<Option<Key>> {
    match db::setting(db, SECRET_KEY).await? {
        Some(v) => Ok(Some(serde_json::from_slice(&vault.open(&v, SECRET_KEY)?)?)),
        None => Ok(None),
    }
}

pub fn default_dir(cfg: &Config) -> PathBuf {
    cfg.server.data_dir.join("backups")
}

pub fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn witness(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!(".homeostat-dossier-{id}"))
}

fn missing(dir: &Path, id: &str) -> bool {
    fs::symlink_metadata(witness(dir, id)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Le dossier est-il sur un disque du serveur (données ou système) ? Un partage n'y est jamais.
#[cfg(unix)]
fn on_server_disk(dir: &Path, data: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| p.metadata().map(|m| m.dev()).ok();
    let d = dev(dir);
    d.is_some() && (d == dev(data) || d == dev(Path::new("/")))
}
#[cfg(not(unix))]
fn on_server_disk(dir: &Path, data: &Path) -> bool {
    dir.starts_with(data)
}

/// Le témoin manque : dit pourquoi, selon ce qui se trouve à cet endroit.
fn not_ours(dir: &Path, data: &Path) -> String {
    let d = dir.display();
    if dir.exists() && !on_server_disk(dir, data) {
        return format!(
            "{d} : ce n'est pas le dossier déjà utilisé (autre disque ou partage, ou dossier vidé). Rien n'y est \
             écrit. Si c'est bien le bon, enregistrez de nouveau les réglages de sauvegarde"
        );
    }
    format!(
        "{d} : partage non monté, ou dossier vidé. Rien n'y est écrit. Montez le partage ; si ce dossier est \
         bien le bon, enregistrez de nouveau les réglages de sauvegarde"
    )
}

/// Pose un nouveau témoin. Renvoie son identifiant.
fn mark(dir: &Path) -> Result<String> {
    let id = hex::encode(rand::random::<[u8; 6]>());
    create_private(&witness(dir, &id))
        .and_then(|mut f| {
            f.write_all(
                "Homeostat vérifie avec ce fichier que le partage est monté. À garder.\n"
                    .as_bytes(),
            )?;
            f.sync_all()
        })
        .with_context(|| format!("écriture dans {}", dir.display()))?;
    Ok(id)
}

/// Témoin attendu dans ce dossier, s'il a déjà été posé.
async fn folder_id(db: &Db, dir: &Path) -> sqlx::Result<Option<String>> {
    let f: Folder = read(db, FOLDER_KEY).await?;
    Ok((f.dir == dir && !f.id.is_empty()).then_some(f.id))
}

async fn save_folder(db: &Db, f: &Folder) -> sqlx::Result<()> {
    db::set_setting(db, FOLDER_KEY, &json!(f).to_string()).await
}

/// Où écrire, et le témoin à y trouver (aucun pour le dossier par défaut).
pub async fn target(
    db: &Db,
    cfg: &Config,
    s: &Settings,
    ca: &str,
) -> Result<(PathBuf, Option<String>)> {
    let Some(dir) = s.dir.clone() else {
        return Ok((default_dir(cfg), None));
    };
    if let Some(id) = folder_id(db, &dir).await? {
        return Ok((dir, Some(id)));
    }
    let used = state(db).await?.last_file.is_some();
    let (d, data, ca) = (dir.clone(), cfg.server.data_dir.clone(), ca.to_string());
    let f = tokio::task::spawn_blocking(move || adopt(d, &data, &ca, used)).await??;
    save_folder(db, &f).await?;
    Ok((dir, Some(f.id)))
}

/// Dossier réglé avant la 0.3.5, sans témoin. Sur un autre disque, le partage est monté. Sur celui
/// du serveur, il faut y trouver nos sauvegardes, et le dire : la 0.3.4 a pu les y écrire faute de
/// partage.
fn adopt(dir: PathBuf, data: &Path, ca: &str, used: bool) -> Result<Folder> {
    let local = on_server_disk(&dir, data);
    if !dir.exists() || (local && used && !list(&dir).iter().any(|f| f.ca == ca)) {
        bail!(not_ours(&dir, data));
    }
    check_dir(&dir)?;
    let id = mark(&dir)?;
    Ok(Folder {
        dir,
        id,
        tell_local: local,
    })
}

/// Fichier lisible par le seul compte du serveur, dès sa création.
fn create_private(path: &Path) -> io::Result<File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Le dossier accepte-t-il un fichier ? L'erreur dit quoi faire.
pub fn check_dir(dir: &Path) -> Result<()> {
    let test = dir.join(".homeostat-test");
    let r = fs::create_dir_all(dir)
        .and_then(|()| create_private(&test))
        .and_then(|mut f| f.write_all(b"test"));
    let _ = fs::remove_file(&test);
    let Err(e) = r else { return Ok(()) };
    let d = dir.display();
    if Path::new("/.dockerenv").exists() {
        bail!("{d} : {e}. Dans Docker, montez d'abord ce dossier dans le conteneur (volumes:), accessible en écriture.");
    }
    if ["/home", "/root", "/run/user"]
        .iter()
        .any(|p| dir.starts_with(p))
    {
        bail!(
            "{d} : {e}. Le service n'a pas accès à /home ni à /root : choisissez un autre dossier."
        );
    }
    if e.kind() == io::ErrorKind::ReadOnlyFilesystem {
        bail!(
            "{d} : le service n'a pas le droit d'écrire là. Lancez « sudo systemctl edit homeostat-server », \
             ajoutez « [Service] » puis « ReadWritePaths={d} » sur deux lignes, et redémarrez le service."
        );
    }
    if e.kind() == io::ErrorKind::PermissionDenied {
        bail!("{d} : accès refusé. Si c'est un partage réseau, vérifiez d'abord qu'il est monté. Sinon, donnez ce dossier au compte du service : sudo install -d -o homeostat -g homeostat -m 0750 {d}");
    }
    bail!("{d} : {e}")
}

fn slug(host: &str) -> String {
    host.chars()
        .take(60)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// `homeostat-<serveur>-AAAAMMJJ-HHMMSS.hbk`, et rien d'autre : ce nom vient aussi des URL.
pub fn valid_name(name: &str) -> bool {
    let Some(core) = name
        .strip_prefix("homeostat-")
        .and_then(|n| n.strip_suffix(EXT))
    else {
        return false;
    };
    let ok = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    if core.len() < 17 || core.len() > 100 || !core.chars().all(ok) {
        return false;
    }
    let (host, stamp) = core.split_at(core.len() - 16);
    !host.is_empty()
        && stamp.char_indices().all(|(i, c)| match i {
            0 | 9 => c == '-',
            _ => c.is_ascii_digit(),
        })
}

#[derive(Debug, Serialize)]
pub struct Found {
    pub name: String,
    pub size: u64,
    pub created_at: String,
    pub host: String,
    pub version: String,
    #[serde(skip)]
    pub ca: String,
}

/// Sauvegardes du dossier, la plus récente d'abord.
pub fn list(dir: &Path) -> Vec<Found> {
    let mut v: Vec<Found> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok().filter(|n| valid_name(n))?;
            let (h, _) = container::read_header(&mut File::open(e.path()).ok()?).ok()?;
            Some(Found {
                name,
                size: e.metadata().ok()?.len(),
                created_at: h.created_at,
                host: h.host,
                version: h.version,
                ca: h.ca,
            })
        })
        .collect();
    v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.name.cmp(&a.name)));
    v
}

/// Ce qu'il faut pour écrire une sauvegarde, sans accès à l'état du serveur.
pub struct Job {
    pub cfg: Config,
    pub cfg_path: PathBuf,
    pub ca: String,
    pub dir: PathBuf,
    /// Témoin attendu dans `dir`.
    pub folder_id: Option<String>,
    pub keep: usize,
    pub key: Key,
}

pub fn ca_id(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect::<String>()
        .to_lowercase()
}

/// Écrit une sauvegarde et supprime les plus anciennes de ce serveur. Renvoie son nom.
pub async fn write(db: &Db, job: Job) -> Result<String> {
    let work = job.cfg.server.data_dir.join("backup-tmp");
    let snapshot = work.join("homeostat.db");
    let _ = fs::remove_dir_all(&work);
    private_dir(&work).with_context(|| format!("création de {}", work.display()))?;
    let r = async {
        // Copie cohérente, même pendant que le serveur écrit.
        sqlx::query("VACUUM INTO ?")
            .bind(snapshot.to_string_lossy().into_owned())
            .execute(db)
            .await
            .context("copie de la base")?;
        let snapshot = snapshot.clone();
        tokio::task::spawn_blocking(move || pack(&snapshot, &job)).await?
    }
    .await;
    let _ = fs::remove_dir_all(&work);
    r
}

fn pack(snapshot: &Path, job: &Job) -> Result<String> {
    if job
        .folder_id
        .as_ref()
        .is_some_and(|id| missing(&job.dir, id))
    {
        bail!(not_ours(&job.dir, &job.cfg.server.data_dir));
    }
    check_dir(&job.dir)?;
    let now = Utc::now();
    let host = slug(&job.cfg.server.public_host);
    let name = format!("homeostat-{host}-{}{EXT}", now.format("%Y%m%d-%H%M%S"));
    let header = Header {
        created_at: db::fmt(now),
        host: job.cfg.server.public_host.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        ca: job.ca.clone(),
        salt: job.key.salt.clone(),
        file: hex::encode(rand::random::<[u8; 32]>()),
    };
    // Nom définitif seulement une fois le fichier complet et sur le disque.
    let part = job.dir.join(format!(".{name}.part"));
    let r = write_file(&part, snapshot, job, &header).and_then(|()| {
        fs::rename(&part, job.dir.join(&name)).context("renommage de la sauvegarde")
    });
    if r.is_err() {
        let _ = fs::remove_file(&part);
    }
    r?;
    if let Ok(d) = File::open(&job.dir) {
        let _ = d.sync_all();
    }
    for old in list(&job.dir)
        .into_iter()
        .filter(|f| f.ca == job.ca && f.name != name)
        .skip(job.keep.max(1) - 1)
    {
        match fs::remove_file(job.dir.join(&old.name)) {
            Ok(()) => tracing::info!(file = %old.name, "ancienne sauvegarde supprimée"),
            Err(e) => tracing::warn!(file = %old.name, "ancienne sauvegarde non supprimée : {e}"),
        }
    }
    Ok(name)
}

fn write_file(part: &Path, snapshot: &Path, job: &Job, header: &Header) -> Result<()> {
    let file = create_private(part).with_context(|| format!("création de {}", part.display()))?;
    let enc = container::Writer::new(io::BufWriter::new(file), &job.key, header)?;
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        enc,
        flate2::Compression::default(),
    ));
    let mut add = |name: String, path: &Path| -> Result<()> {
        let mut f = File::open(path).with_context(|| format!("lecture de {}", path.display()))?;
        let mut h = tar::Header::new_gnu();
        h.set_size(f.metadata()?.len());
        h.set_mode(0o600);
        tar.append_data(&mut h, &name, &mut f)
            .context("écriture de la sauvegarde")
    };
    add("homeostat.db".into(), snapshot)?;
    for e in fs::read_dir(job.cfg.pki_dir()).context("lecture de la PKI")? {
        let e = e?;
        if e.file_type()?.is_file() {
            add(
                format!("pki/{}", e.file_name().to_string_lossy()),
                &e.path(),
            )?;
        }
    }
    if job.cfg_path.is_file() {
        add("server.toml".into(), &job.cfg_path)?;
    }
    let out = tar
        .into_inner()
        .and_then(|gz| gz.finish())
        .and_then(|enc| enc.finish())
        .context("écriture de la sauvegarde")?;
    out.into_inner()
        .map_err(|e| e.into_error())
        .and_then(|f| f.sync_all())
        .context("écriture de la sauvegarde")
}

/// Sauvegarde du serveur en marche, avec suivi du résultat.
pub async fn run(st: &AppState) -> Result<String> {
    let Ok(_one) = st.backup_lock.try_lock() else {
        bail!("une sauvegarde est déjà en cours");
    };
    let r = async {
        let s = settings(&st.db).await?;
        let key = key(&st.db, &st.vault)
            .await?
            .context("choisissez d'abord le mot de passe des sauvegardes")?;
        let ca = ca_id(&st.pki.ca_fingerprint);
        let (dir, folder_id) = target(&st.db, &st.cfg, &s, &ca).await?;
        let job = Job {
            cfg: st.cfg.clone(),
            cfg_path: st.cfg_path.clone(),
            ca,
            dir,
            folder_id,
            keep: s.keep,
            key,
        };
        write(&st.db, job).await
    }
    .await;
    // Relu : les réglages ont pu changer pendant l'écriture.
    let mut s = state(&st.db).await?;
    s.last_attempt = Some(db::now());
    match &r {
        Ok(name) => {
            s.last_ok = s.last_attempt.clone();
            s.last_file = Some(name.clone());
            s.last_error = None;
            s.last_notified = None;
        }
        Err(e) => {
            let text = format!("{e:#}");
            tracing::error!("sauvegarde : {text}");
            if remind(Utc::now(), &s) {
                notify_failure(st, &text);
                s.last_notified = s.last_attempt.clone();
            }
            s.last_error = Some(text);
        }
    }
    save_state(&st.db, &s).await?;
    if r.is_ok() {
        tell_local(st).await?;
    }
    r
}

/// Premier échec, puis un rappel par jour tant que ça dure.
fn remind(now: DateTime<Utc>, s: &State) -> bool {
    let last = s.last_notified.as_deref().and_then(db::parse);
    last.is_none_or(|t| now - t >= Duration::days(1))
}

fn notify_failure(st: &AppState, error: &str) {
    let host = &st.cfg.server.public_host;
    let text = format!("❌ Homeostat — sauvegarde du serveur {host} en échec : {error}");
    let body = json!({ "text": text, "content": text, "event": "backup.failed", "host": host, "error": error });
    let title = "Sauvegarde de Homeostat en échec";
    notify(st, Level::Critical, title, error.to_string(), body);
}

/// La sauvegarde a réussi, mais sur le disque du serveur, sans que personne l'ait confirmé.
async fn tell_local(st: &AppState) -> Result<()> {
    let mut f: Folder = read(&st.db, FOLDER_KEY).await?;
    if !f.tell_local {
        return Ok(());
    }
    let host = &st.cfg.server.public_host;
    let detail = format!(
        "{} est sur le disque du serveur. Si vous attendiez un partage réseau, il n'est pas monté.",
        f.dir.display()
    );
    tracing::warn!("sauvegarde : {detail}");
    let text = format!("⚠️ Homeostat — sauvegarde du serveur {host} : {detail}");
    let body = json!({ "text": text, "content": text, "event": "backup.local", "host": host, "detail": detail });
    let title = "Sauvegarde sur le disque du serveur";
    notify(st, Level::Warning, title, detail, body);
    f.tell_local = false;
    save_folder(&st.db, &f).await?;
    Ok(())
}

fn notify(st: &AppState, level: Level, title: &str, text: String, body: serde_json::Value) {
    contacts::push(
        st,
        Notice {
            topic: "backup",
            level,
            title: title.into(),
            text,
            link: format!("{}/#/settings", st.cfg.web_url()),
            body,
        },
    );
}

/// Dernier créneau passé.
fn last_slot(now: DateTime<Utc>, s: &Settings) -> Option<DateTime<Utc>> {
    let tz: Tz = s.timezone.parse().ok()?;
    let time = NaiveTime::parse_from_str(&s.time, "%H:%M").ok()?;
    let today = now.with_timezone(&tz).date_naive();
    [today, today - Duration::days(1)]
        .into_iter()
        .filter_map(|d| {
            let at = d.and_time(time);
            // Heure sautée au passage à l'heure d'été : une heure plus tard.
            tz.from_local_datetime(&at).earliest().or_else(|| {
                tz.from_local_datetime(&(at + Duration::hours(1)))
                    .earliest()
            })
        })
        .map(|t| t.with_timezone(&Utc))
        .find(|t| *t <= now)
}

/// Créneau à honorer maintenant : jamais fait, et pas d'essai raté depuis moins d'une heure.
fn due(now: DateTime<Utc>, s: &Settings, state: &State) -> Option<DateTime<Utc>> {
    if !s.enabled {
        return None;
    }
    let slot = last_slot(now, s)?;
    let at = |v: &Option<String>| v.as_deref().and_then(db::parse);
    if at(&state.slot).is_some_and(|done| done >= slot) {
        return None;
    }
    let failed = state.last_error.is_some();
    if failed && at(&state.last_attempt).is_some_and(|t| t >= slot && now - t < Duration::hours(1))
    {
        return None;
    }
    Some(slot)
}

/// Appelé toutes les 30 s. L'écriture se fait à part : un partage réseau bloqué ne doit pas
/// arrêter le reste.
pub async fn tick(st: &Shared) -> Result<()> {
    let Some(slot) = due(Utc::now(), &settings(&st.db).await?, &state(&st.db).await?) else {
        return Ok(());
    };
    if st.backup_lock.try_lock().is_err() {
        return Ok(());
    }
    let st = st.clone();
    tokio::spawn(async move {
        if let Ok(name) = run(&st).await {
            db::audit(&st.db, "system", "backup.created", &name, "planifiée").await;
            let r = async {
                let mut s = state(&st.db).await?;
                s.slot = Some(db::fmt(slot));
                save_state(&st.db, &s).await
            };
            if let Err(e) = r.await {
                tracing::error!("sauvegarde : {e}");
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reprise d'un dossier de la 0.3.4, sans témoin.
    #[cfg(unix)]
    #[test]
    fn adoption_of_an_older_folder() {
        let data = std::env::temp_dir().join(format!("homeostat-adopt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let dir = data.join("nas");
        let go = |d: &Path, used| adopt(d.into(), &data, "ca", used);
        assert!(go(&dir, true).is_err() && !dir.exists(), "jamais créé ici");
        fs::create_dir_all(&dir).unwrap();
        assert!(go(&dir, true).is_err(), "point de montage vide");
        assert!(list(&dir).is_empty() && fs::read_dir(&dir).unwrap().next().is_none());
        assert!(go(&dir, false).unwrap().tell_local);

        // Autre disque : le partage est monté, même si nos sauvegardes n'y sont plus.
        let shm = Path::new("/dev/shm").join(data.file_name().unwrap());
        if fs::create_dir_all(&shm).is_ok() && !on_server_disk(&shm, &data) {
            let f = go(&shm, true).unwrap();
            assert!(!f.tell_local && !missing(&shm, &f.id));
            assert!(not_ours(&shm, &data).contains("autre disque"));
        }
        let _ = fs::remove_dir_all(&shm);
        assert!(not_ours(&dir, &data).contains("non monté"));
        fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn only_our_names() {
        assert!(valid_name("homeostat-patch.lan-20260101-020000.hbk"));
        for bad in [
            "homeostat-20260101-020000.hbk",
            "homeostat-x-20260101-020000.hbk.part",
            "homeostat-../../etc/x-20260101-020000.hbk",
            "homeostat-x-2026010A-020000.hbk",
            "autre-x-20260101-020000.hbk",
            "homeostat-é-20260101-020000.hbk",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!(slug("Patch_1.lan"), "patch-1.lan");
    }

    #[test]
    fn slots() {
        let t = |s: &str| db::parse(s).unwrap();
        let s = Settings {
            enabled: true,
            ..Default::default()
        };
        // 02:00 à Paris en hiver = 01:00 UTC.
        assert_eq!(
            last_slot(t("2026-01-10T01:00:00Z"), &s),
            Some(t("2026-01-10T01:00:00Z"))
        );
        assert_eq!(
            last_slot(t("2026-01-10T00:59:00Z"), &s),
            Some(t("2026-01-09T01:00:00Z"))
        );
        // 29 mars 2026 : 02:00 n'existe pas à Paris, la sauvegarde se fait à 03:00 (01:00 UTC).
        assert_eq!(
            last_slot(t("2026-03-29T12:00:00Z"), &s),
            Some(t("2026-03-29T01:00:00Z"))
        );

        let now = t("2026-01-10T09:00:00Z");
        let mut st = State {
            slot: Some("2026-01-09T01:00:00Z".into()),
            ..Default::default()
        };
        assert!(
            due(now, &s, &st).is_some(),
            "serveur éteint à 02:00 : rattrapé"
        );
        st.last_attempt = Some("2026-01-10T08:30:00Z".into());
        st.last_error = Some("disque plein".into());
        assert!(due(now, &s, &st).is_none(), "réessai après une heure");
        assert!(due(t("2026-01-10T09:31:00Z"), &s, &st).is_some());
        st.slot = Some("2026-01-10T01:00:00Z".into());
        assert!(due(t("2026-01-10T09:31:00Z"), &s, &st).is_none());
        assert!(due(now, &Settings::default(), &State::default()).is_none());

        assert!(remind(now, &st), "premier échec");
        st.last_notified = Some("2026-01-09T09:30:00Z".into());
        assert!(!remind(now, &st));
        assert!(
            remind(t("2026-01-10T09:30:00Z"), &st),
            "rappel le lendemain"
        );
    }
}
