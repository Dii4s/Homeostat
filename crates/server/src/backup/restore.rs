//! Restauration : préparation à part, puis mise en place au démarrage.

use super::container::Reader;
use super::private_dir;
use crate::config::Config;
use crate::db::{self, Db};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

/// Présent : la restauration est confirmée. Contient le nom du dossier où ranger l'état remplacé.
const MARKER: &str = "apply";
const SUMMARY: &str = "summary.json";

fn root(cfg: &Config) -> PathBuf {
    cfg.server.data_dir.join("restore")
}
fn staged(cfg: &Config) -> PathBuf {
    root(cfg).join("staged")
}
/// Fichier reçu par l'interface, en attente de son mot de passe.
pub fn upload_path(cfg: &Config) -> PathBuf {
    root(cfg).join("upload.hbk")
}

/// Ce qui sera restauré, montré avant la confirmation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    pub created_at: String,
    pub host: String,
    pub version: String,
    pub hosts: i64,
    pub users: Vec<String>,
    /// Hosts actuels que la sauvegarde ne connaît pas (ou avec un ancien certificat).
    pub lost_hosts: Vec<String>,
    /// `server.toml` de la sauvegarde différent de l'actuel.
    pub config_differs: bool,
}

pub fn summary(cfg: &Config) -> Option<Summary> {
    serde_json::from_slice(&fs::read(root(cfg).join(SUMMARY)).ok()?).ok()
}

/// Fichier qui confirme la restauration.
pub fn marker(cfg: &Config) -> PathBuf {
    root(cfg).join(MARKER)
}

fn stuck(dir: &Path) -> String {
    format!(
        "{d} n'est pas accessible au service, supprimez-le avec « sudo rm -rf {d} »",
        d = dir.display()
    )
}

/// Efface une restauration préparée et pas confirmée.
pub fn clean(cfg: &Config) -> Result<()> {
    let r = root(cfg);
    if r.join(MARKER).exists() || !r.exists() {
        return Ok(());
    }
    fs::remove_dir_all(&r).with_context(|| stuck(&r))
}

/// Seuls les fichiers attendus sont écrits, jamais un chemin venu de l'archive.
fn extract(src: impl Read, password: &str, to: &Path) -> Result<super::container::Header> {
    let (reader, header) = Reader::new(src, password)?;
    private_dir(&to.join("pki"))?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    for e in tar.entries()? {
        let mut e = e?;
        let name = String::from_utf8(e.path_bytes().into_owned()).context("archive illisible")?;
        let known = match name.strip_prefix("pki/") {
            Some(f) => {
                !f.is_empty()
                    && !f.starts_with('.')
                    && f.chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
            }
            None => name == "homeostat.db" || name == "server.toml",
        };
        if !known || !e.header().entry_type().is_file() {
            bail!("contenu inattendu dans la sauvegarde : {name}");
        }
        let mut out = super::create_private(&to.join(&name))?;
        io::copy(&mut e, &mut out)?;
        out.sync_all()?;
    }
    // Lit jusqu'au bout : la marque de fin prouve que le fichier est entier.
    io::copy(&mut tar.into_inner(), &mut io::sink())?;
    Ok(header)
}

/// Déchiffre et vérifie un fichier. L'état du serveur n'est pas modifié.
pub async fn stage(
    cfg: &Config,
    cfg_path: &Path,
    file: PathBuf,
    password: String,
    current: Option<&Db>,
    actor: &str,
) -> Result<Summary> {
    let r = root(cfg);
    anyhow::ensure!(
        !r.join(MARKER).exists(),
        "une restauration est déjà confirmée"
    );
    let dir = staged(cfg);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_file(r.join(SUMMARY));
    private_dir(&r).with_context(|| stuck(&r))?;
    private_dir(&dir)?;
    let result = prepare(cfg, cfg_path, file, password, current, actor).await;
    if result.is_err() {
        let _ = fs::remove_dir_all(&dir);
    }
    result
}

async fn prepare(
    cfg: &Config,
    cfg_path: &Path,
    file: PathBuf,
    password: String,
    current: Option<&Db>,
    actor: &str,
) -> Result<Summary> {
    let dir = staged(cfg);
    let to = dir.clone();
    let header = tokio::task::spawn_blocking(move || {
        let f = File::open(&file).with_context(|| format!("lecture de {}", file.display()))?;
        extract(BufReader::new(f), &password, &to)
    })
    .await??;

    let pki = dir.join("pki");
    for f in ["ca.crt", "ca.key"] {
        anyhow::ensure!(
            pki.join(f).is_file(),
            "sauvegarde incomplète : pki/{f} absent"
        );
    }
    // Avec ses propres noms : rien à réémettre tant que la restauration n'est pas confirmée.
    let names = match crate::pki::issued_sans(&pki) {
        v if v.is_empty() => crate::sans(cfg),
        v => v,
    };
    crate::pki::Pki::load_or_create(&pki, &names).context("PKI de la sauvegarde")?;

    let db_file = dir.join("homeostat.db");
    anyhow::ensure!(db_file.is_file(), "sauvegarde incomplète : base absente");
    // Met la copie au schéma de cette version ; une base plus récente est refusée.
    let db = db::connect(&db_file).await.with_context(|| {
        format!(
            "base de la sauvegarde refusée (faite par la version {}, ce serveur est en {})",
            header.version,
            env!("CARGO_PKG_VERSION")
        )
    })?;
    let r = settle(&db, current, &header, actor).await;
    // Fermeture propre : tout est dans le fichier principal.
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&db)
        .await;
    db.close().await;
    let (hosts, users, lost_hosts) = r?;

    let toml = dir.join("server.toml");
    let config_differs = match (fs::read(&toml), fs::read(cfg_path)) {
        (Ok(theirs), Ok(ours)) if theirs == ours => {
            fs::remove_file(&toml)?;
            false
        }
        (Ok(_), _) => true,
        (Err(_), _) => false,
    };
    let s = Summary {
        id: hex::encode(rand::random::<[u8; 16]>()),
        created_at: header.created_at,
        host: header.host,
        version: header.version,
        hosts,
        users,
        lost_hosts,
        config_differs,
    };
    fs::write(root(cfg).join(SUMMARY), serde_json::to_vec(&s)?)?;
    Ok(s)
}

/// Adapte la copie : ni session ouverte, ni opération en cours d'une autre époque.
async fn settle(
    db: &Db,
    current: Option<&Db>,
    header: &super::container::Header,
    actor: &str,
) -> Result<(i64, Vec<String>, Vec<String>)> {
    let ok: String = sqlx::query_scalar("PRAGMA quick_check(1)")
        .fetch_one(db)
        .await?;
    anyhow::ensure!(ok == "ok", "base de la sauvegarde abîmée : {ok}");
    let users: Vec<String> =
        sqlx::query_scalar("SELECT username FROM users WHERE disabled = 0 ORDER BY username")
            .fetch_all(db)
            .await?;
    anyhow::ensure!(
        !users.is_empty(),
        "aucun compte utilisable dans la sauvegarde"
    );
    let hosts = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
        .fetch_one(db)
        .await?;
    sqlx::query("DELETE FROM sessions").execute(db).await?;
    sqlx::query("DELETE FROM oidc_states").execute(db).await?;
    sqlx::query(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?, error = 'sauvegarde restaurée'
         WHERE status IN ('queued','sent','running')",
    )
    .bind(db::now())
    .execute(db)
    .await?;
    // Dans la copie seulement : rien n'est restauré tant que ce n'est pas confirmé.
    let detail = format!("sauvegarde du {}", header.created_at);
    db::audit_row(db, actor, "backup.restored", &header.host, &detail).await;

    let mut lost = vec![];
    if let Some(cur) = current {
        const PRINTS: &str = "SELECT name, cert_fingerprint, cert_fingerprint_prev FROM hosts WHERE status = 'active' ORDER BY name";
        type Row = (String, Option<String>, Option<String>);
        let known: Vec<Row> = sqlx::query_as(PRINTS).fetch_all(db).await?;
        let now: Vec<Row> = sqlx::query_as(PRINTS).fetch_all(cur).await?;
        lost = now
            .into_iter()
            .filter(|h| h.1.is_some() && !known.iter().any(|k| k.1 == h.1 || k.2 == h.1))
            .map(|h| h.0)
            .collect();
    }
    Ok((hosts, users, lost))
}

/// Confirme : la mise en place se fera au prochain démarrage.
pub fn confirm(cfg: &Config, id: &str) -> Result<Summary> {
    let s = summary(cfg)
        .filter(|s| s.id == id && staged(cfg).join("homeostat.db").is_file())
        .context("cette restauration n'est plus prête, rouvrez le fichier")?;
    let keep = format!(
        "before-restore-{}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    let r = root(cfg);
    let tmp = r.join("apply.tmp");
    fs::write(&tmp, keep)?;
    File::open(&tmp)?.sync_all()?;
    fs::rename(&tmp, r.join(MARKER))?;
    // Sans cela, une coupure de courant juste après peut faire oublier la confirmation.
    let dir = staged(cfg);
    for d in [&dir.join("pki"), &dir, &r, &cfg.server.data_dir] {
        sync_dir(d);
    }
    Ok(s)
}

/// Écrit sur le disque la liste des fichiers d'un dossier (créations et renommages).
fn sync_dir(dir: &Path) {
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!("{} : {e}", dir.display());
    }
}

/// Un ménage impossible ne doit pas empêcher le serveur de démarrer.
fn clean_or_warn(cfg: &Config) {
    if let Err(e) = clean(cfg) {
        tracing::warn!("ménage d'une restauration abandonnée : {e:#}");
    }
}

/// À appeler avant d'ouvrir la base et la PKI. Peut être interrompu puis repris n'importe où.
/// Renvoie le dossier où l'état précédent est gardé.
pub fn apply_pending(cfg: &Config) -> Result<Option<PathBuf>> {
    let marker = root(cfg).join(MARKER);
    let Ok(keep) = fs::read_to_string(&marker) else {
        clean_or_warn(cfg);
        return Ok(None);
    };
    let data = &cfg.server.data_dir;
    let keep = data.join(keep.trim());
    private_dir(&keep)?;
    let from = staged(cfg);
    let set_aside = |name: &str| -> io::Result<()> {
        if data.join(name).exists() {
            fs::rename(data.join(name), keep.join(name))?;
        }
        Ok(())
    };
    // Tant que la copie préparée est là, ce qui est en place est l'ancien état.
    if from.join("homeostat.db").exists() {
        for f in [
            "homeostat.db-wal",
            "homeostat.db-shm",
            "initial-admin-password",
            "homeostat.db",
        ] {
            set_aside(f)?;
        }
        fs::rename(from.join("homeostat.db"), cfg.db_path())?;
    }
    if from.join("pki").exists() {
        set_aside("pki")?;
        fs::rename(from.join("pki"), cfg.pki_dir())?;
    }
    if from.join("server.toml").exists() {
        fs::rename(from.join("server.toml"), data.join("server.toml.restored"))?;
    }
    sync_dir(&keep);
    sync_dir(data);
    fs::remove_file(&marker)?;
    clean_or_warn(cfg);
    Ok(Some(keep))
}

#[cfg(test)]
mod tests {
    use super::super::{container::Key, list, write, Job};
    use super::*;

    const PW: &str = "mot de passe long";

    fn cfg(name: &str) -> Config {
        let dir = std::env::temp_dir().join(format!("homeostat-bk-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut c = Config::default();
        c.server.data_dir = dir;
        c.server.public_host = "patch.lan".into();
        c
    }

    async fn users(db: &Db) -> Vec<String> {
        sqlx::query_scalar("SELECT username FROM users ORDER BY username")
            .fetch_all(db)
            .await
            .unwrap()
    }

    async fn add_user(db: &Db, name: &str) {
        sqlx::query("INSERT INTO users (username, role) VALUES (?, 'admin')")
            .bind(name)
            .execute(db)
            .await
            .unwrap();
    }

    fn job(cfg: &Config, keep: usize) -> Job {
        Job {
            cfg: cfg.clone(),
            cfg_path: cfg.server.data_dir.join("server.toml"),
            ca: "ca".into(),
            dir: cfg.server.data_dir.join("backups"),
            folder_id: None,
            keep,
            key: Key::new(PW).unwrap(),
        }
    }

    #[tokio::test]
    async fn backup_then_restore() {
        let c = cfg("cycle");
        let data = c.server.data_dir.clone();
        let toml = data.join("server.toml");
        fs::write(&toml, "avant").unwrap();
        let pki = crate::pki::Pki::load_or_create(&c.pki_dir(), &crate::sans(&c)).unwrap();
        let db = db::connect(&c.db_path()).await.unwrap();
        add_user(&db, "ancien").await;
        sqlx::query("INSERT INTO hosts (id, name, os) VALUES ('h1', 'srv', 'debian')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO jobs (host_id, kind, params, trigger, status, created_at) VALUES ('h1','scan','{}','system','queued','2026-01-01T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        let name = write(&db, job(&c, 5)).await.unwrap();
        let file = data.join("backups").join(&name);
        // Rien de lisible dans le fichier.
        let raw = fs::read(&file).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"ancien" || w == b"SQLite"));

        // Changements faits après la sauvegarde : ils seront remplacés.
        add_user(&db, "nouveau").await;
        sqlx::query("INSERT INTO hosts (id, name, os, status, cert_fingerprint) VALUES ('h2', 'apres', 'debian', 'active', 'xx')")
            .execute(&db)
            .await
            .unwrap();
        fs::write(&toml, "apres").unwrap();

        let open = |pw: &str| stage(&c, &toml, file.clone(), pw.to_string(), Some(&db), "admin");
        assert!(open("mauvais mot de passe").await.is_err());
        let s = open(PW).await.unwrap();
        assert_eq!((s.hosts, &s.users[..]), (1, &["ancien".to_string()][..]));
        assert_eq!(s.lost_hosts, ["apres"]);
        assert!(s.config_differs);
        // Pas confirmée : un démarrage ne change rien et efface la copie déchiffrée.
        assert!(apply_pending(&c).unwrap().is_none());
        assert!(!root(&c).exists());
        assert_eq!(users(&db).await, ["ancien", "nouveau"]);

        let s = open(PW).await.unwrap();
        assert!(confirm(&c, "autre").is_err());
        confirm(&c, &s.id).unwrap();
        db.close().await;
        let keep = apply_pending(&c).unwrap().unwrap();
        let db = db::connect(&c.db_path()).await.unwrap();
        assert_eq!(users(&db).await, ["ancien"]);
        let st: String = sqlx::query_scalar("SELECT status FROM jobs")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(st, "cancelled");
        let again = crate::pki::Pki::load_or_create(&c.pki_dir(), &crate::sans(&c)).unwrap();
        assert_eq!(again.ca_fingerprint, pki.ca_fingerprint);
        // server.toml n'est pas écrasé ; l'ancien état est gardé, et utilisable.
        assert_eq!(fs::read_to_string(&toml).unwrap(), "apres");
        assert_eq!(
            fs::read_to_string(data.join("server.toml.restored")).unwrap(),
            "avant"
        );
        let old = db::connect(&keep.join("homeostat.db")).await.unwrap();
        assert_eq!(users(&old).await, ["ancien", "nouveau"]);
        assert!(keep.join("pki/ca.key").exists());
        assert!(!root(&c).exists());
        assert!(apply_pending(&c).unwrap().is_none());
        fs::remove_dir_all(&data).unwrap();
    }

    /// Mauvais mot de passe en ligne de commande : rien ne reste, l'interface n'est pas bloquée.
    #[tokio::test]
    async fn refused_cli_restore_leaves_nothing() {
        let c = cfg("refus");
        let data = c.server.data_dir.clone();
        crate::pki::Pki::load_or_create(&c.pki_dir(), &crate::sans(&c)).unwrap();
        let db = db::connect(&c.db_path()).await.unwrap();
        add_user(&db, "ancien").await;
        let name = write(&db, job(&c, 5)).await.unwrap();
        let file = data.join("backups").join(&name);
        let broken = data.join("abime.hbk");
        fs::write(&broken, &fs::read(&file).unwrap()[..2000]).unwrap();
        for (f, pw) in [
            (&file, "mauvais mot de passe"),
            (&broken, PW),
            (&data.join("absent"), PW),
        ] {
            let r = crate::prepare_restore(&c, &data.join("x"), f.clone(), pw.into()).await;
            assert!(r.is_err());
            assert!(!root(&c).exists(), "{}", f.display());
        }
        crate::prepare_restore(&c, &data.join("x"), file, PW.into())
            .await
            .unwrap();
        assert!(marker(&c).exists());
        fs::remove_dir_all(&data).unwrap();
    }

    /// Un reste impossible à effacer (ici, un fichier à la place du dossier) : démarrage quand même.
    #[test]
    fn stuck_leftovers_do_not_stop_the_server() {
        let c = cfg("reste");
        fs::write(root(&c), "x").unwrap();
        assert!(clean(&c).is_err());
        assert!(apply_pending(&c).unwrap().is_none());
        fs::remove_dir_all(&c.server.data_dir).unwrap();
    }

    /// Coupure de courant au milieu de la mise en place : le démarrage suivant la termine.
    #[tokio::test]
    async fn interrupted_restore_is_finished() {
        let c = cfg("coupure");
        let data = c.server.data_dir.clone();
        crate::pki::Pki::load_or_create(&c.pki_dir(), &crate::sans(&c)).unwrap();
        let db = db::connect(&c.db_path()).await.unwrap();
        add_user(&db, "ancien").await;
        let name = write(&db, job(&c, 5)).await.unwrap();
        add_user(&db, "nouveau").await;
        let file = data.join("backups").join(&name);
        let s = stage(&c, &data.join("x"), file, PW.into(), None, "a")
            .await
            .unwrap();
        confirm(&c, &s.id).unwrap();
        db.close().await;
        // Arrêt juste après la mise de côté de la base, avant la pose de la nouvelle.
        let keep = data.join(fs::read_to_string(root(&c).join(MARKER)).unwrap());
        private_dir(&keep).unwrap();
        fs::rename(c.db_path(), keep.join("homeostat.db")).unwrap();
        assert_eq!(apply_pending(&c).unwrap().unwrap(), keep);
        let db = db::connect(&c.db_path()).await.unwrap();
        assert_eq!(users(&db).await, ["ancien"]);
        assert!(c.pki_dir().join("ca.key").exists() && keep.join("pki/ca.key").exists());
        fs::remove_dir_all(&data).unwrap();
    }

    #[tokio::test]
    async fn rotation_spares_other_servers() {
        let c = cfg("rotation");
        let data = c.server.data_dir.clone();
        crate::pki::Pki::load_or_create(&c.pki_dir(), &crate::sans(&c)).unwrap();
        let db = db::connect(&c.db_path()).await.unwrap();
        let dir = data.join("backups");
        let first = write(&db, job(&c, 2)).await.unwrap();
        // Même contenu, autres dates : trois fichiers à nous, un d'un autre serveur, un étranger.
        let mut other = job(&c, 2);
        other.ca = "autre".into();
        let foreign = write(&db, other).await.unwrap_or_default();
        fs::rename(
            dir.join(&foreign),
            dir.join("homeostat-autre-20200101-000000.hbk"),
        )
        .unwrap();
        if first != foreign {
            fs::rename(
                dir.join(&first),
                dir.join("homeostat-patch.lan-20200101-000000.hbk"),
            )
            .unwrap();
        }
        fs::write(dir.join("photo.jpg"), "x").unwrap();
        for _ in 0..3 {
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            write(&db, job(&c, 2)).await.unwrap();
        }
        let l = list(&dir);
        assert_eq!(l.iter().filter(|f| f.ca == "ca").count(), 2);
        assert_eq!(l.iter().filter(|f| f.ca == "autre").count(), 1);
        assert!(dir.join("photo.jpg").exists());
        assert!(!data.join("backup-tmp").exists());
        fs::remove_dir_all(&data).unwrap();
    }
}
