//! Failles corrigées par chaque mise à jour, d'après des listes publiques téléchargées
//! entières : rien de ce qui est installé dans le parc ne sort du serveur. Facultatif : rien
//! n'est téléchargé tant qu'un administrateur ne l'a pas activé.
//!
//! - Debian : liste OSV de toutes les versions de Debian (reprise du suivi de sécurité de
//!   Debian). Celle d'une seule version (« Debian:13 ») n'est plus tenue à jour depuis 2024 ;
//! - Windows : bulletins mensuels du MSRC, qui relient chaque KB à ses failles ;
//! - CISA KEV : failles exploitées dans la nature.

use crate::db::{self, Db};
use crate::integrations::{load, record};
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::support::debian_release;
use crate::web::auth::CurrentUser;
use anyhow::{bail, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Datelike, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::QueryBuilder;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek};

const KIND: &str = "cve";
/// Suite du dernier téléchargement (`State`), en JSON.
const KEY: &str = "cve_state";
/// Durée de conservation des listes, en jours.
const KEEP: &str = "cve_keep_days";
const KEEP_DEFAULT: i64 = 7;
const KEEP_MAX: i64 = 90;
const EVERY_HOURS: i64 = 24;
const RETRY_HOURS: i64 = 2;
/// Une liste reçue, ou illisible, depuis moins longtemps n'est pas reprise.
const FRESH_HOURS: i64 = 20;
/// Une liste qui n'a pas changé depuis n'est plus tenue à jour par sa source.
const STALE_DAYS: i64 = 14;
const KEV_STALE_DAYS: i64 = 60;
/// Liste Debian dans `State_` : la même pour toutes les versions.
const DEBIAN: &str = "debian";
/// Bulletins Windows relus : un KB cumulatif n'est décrit que dans celui de son mois.
const MONTHS: u32 = 4;
/// Une liste Debian fait 45 Mo compressée. Au-delà, quelque chose ne va pas.
const MAX_DOWNLOAD: u64 = 400 * 1024 * 1024;
const MAX_ENTRY: u64 = 32 * 1024 * 1024;
/// Bulletin décompressé.
const MAX_JSON: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State_ {
    next_at: Option<String>,
    /// Systèmes du parc lors du dernier téléchargement : un nouveau n'attend pas le lendemain.
    seen: BTreeSet<String>,
    /// Empreinte de chaque liste téléchargée : inchangée, elle n'est pas reprise.
    etags: BTreeMap<String, String>,
    /// Dernière fois où chaque liste a été reçue, ou confirmée inchangée.
    got: BTreeMap<String, String>,
    /// Date donnée par la source à chaque liste.
    dates: BTreeMap<String, String>,
    /// Listes reçues mais inutilisables : quand, et pourquoi.
    bad: BTreeMap<String, (String, String)>,
}

/// La source a répondu, mais pas avec une liste utilisable : inutile d'insister avant demain.
#[derive(Debug)]
struct Unusable(String);
impl std::fmt::Display for Unusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Unusable {}

/// Faille corrigée par une MAJ, telle qu'enregistrée et montrée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cve {
    pub id: String,
    pub score: Option<f64>,
    pub exploited: bool,
}

/// Ligne de la table `cves`.
#[derive(Debug, Clone, PartialEq)]
struct Entry {
    package: String,
    cve: String,
    fixed: String,
    score: Option<f64>,
    exploited: bool,
}

// ---------------------------------------------------------------------------
// Versions Debian et note CVSS
// ---------------------------------------------------------------------------

/// Ordre d'un caractère dans une version Debian : `~` avant tout, puis la fin, les lettres,
/// le reste.
fn weight(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn compare_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while a.get(i).is_some_and(|c| !c.is_ascii_digit())
            || b.get(j).is_some_and(|c| !c.is_ascii_digit())
        {
            let o = weight(a.get(i).copied()).cmp(&weight(b.get(j).copied()));
            if o != Ordering::Equal {
                return o;
            }
            i += 1;
            j += 1;
        }
        let number = |s: &[u8], k: &mut usize| {
            while s.get(*k) == Some(&b'0') {
                *k += 1;
            }
            let start = *k;
            while s.get(*k).is_some_and(u8::is_ascii_digit) {
                *k += 1;
            }
            (start, *k)
        };
        let (x, y) = (number(a, &mut i), number(b, &mut j));
        let (x, y) = (&a[x.0..x.1], &b[y.0..y.1]);
        let o = x.len().cmp(&y.len()).then_with(|| x.cmp(y));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Compare deux versions comme `dpkg --compare-versions`.
pub fn compare(a: &str, b: &str) -> Ordering {
    let split = |v: &str| -> (u64, String, String) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) => (e.parse().unwrap_or(0), r),
            None => (0, v),
        };
        let (up, rev) = rest.rsplit_once('-').unwrap_or((rest, ""));
        (epoch, up.to_string(), rev.to_string())
    };
    let (a, b) = (split(a), split(b));
    a.0.cmp(&b.0)
        .then_with(|| compare_part(&a.1, &b.1))
        .then_with(|| compare_part(&a.2, &b.2))
}

/// Note de base CVSS 3.x, à partir du vecteur (`CVSS:3.1/AV:N/AC:L/…`).
fn cvss3(vector: &str) -> Option<f64> {
    let m: HashMap<&str, &str> = vector
        .split('/')
        .filter_map(|p| p.split_once(':'))
        .collect();
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = if *m.get("AC")? == "L" { 0.77 } else { 0.44 };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = if *m.get("UI")? == "N" { 0.85 } else { 0.62 };
    let impact = |k: &str| {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss: f64 = 1.0 - (1.0 - impact("C")?) * (1.0 - impact("I")?) * (1.0 - impact("A")?);
    let i = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if i <= 0.0 {
        return Some(0.0);
    }
    let e = 8.22 * av * ac * pr * ui;
    let raw = if changed { 1.08 * (i + e) } else { i + e };
    // Arrondi au dixième supérieur, tel que défini par la norme (sans erreur de flottant).
    let n = (raw.min(10.0) * 100_000.0).round() as i64;
    Some(if n % 10_000 == 0 {
        n as f64 / 100_000.0
    } else {
        ((n / 10_000) + 1) as f64 / 10.0
    })
}

// ---------------------------------------------------------------------------
// Lecture des listes
// ---------------------------------------------------------------------------

// Seuls les champs utiles sont gardés en lecture : un bulletin fait plusieurs dizaines de Mo.

fn nullable<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// Avis OSV.
#[derive(Deserialize)]
struct Osv {
    id: String,
    withdrawn: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    upstream: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    severity: Vec<Severity>,
    #[serde(default, deserialize_with = "nullable")]
    affected: Vec<Affected>,
}
#[derive(Deserialize)]
struct Severity {
    #[serde(default)]
    score: String,
}
#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default, deserialize_with = "nullable")]
    ranges: Vec<Range>,
    ecosystem_specific: Option<Specific>,
}
#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}
#[derive(Deserialize)]
struct Range {
    #[serde(default, deserialize_with = "nullable")]
    events: Vec<Event>,
}
#[derive(Deserialize)]
struct Event {
    fixed: Option<String>,
}
#[derive(Deserialize)]
struct Specific {
    urgency: Option<String>,
}

/// Failles de quelques versions de Debian (« 13 »).
#[derive(Default)]
struct Debian {
    releases: BTreeSet<String>,
    found: BTreeMap<String, BTreeMap<(String, String), Entry>>,
    /// Failles suivies une par une (version, faille), même sans correctif.
    tracked: HashSet<(String, String)>,
    /// Ce que disent les annonces groupées (DSA, DLA).
    notices: Vec<(String, Entry)>,
}

impl Debian {
    fn new(releases: BTreeSet<String>) -> Self {
        Debian {
            releases,
            ..Default::default()
        }
    }

    fn add(&mut self, v: Osv, exploited: &HashSet<String>) {
        if v.withdrawn.is_some() {
            return;
        }
        // « CVE-2026-1 » ou « DEBIAN-CVE-2026-1 » ; « DSA-1000-1 » en cite plusieurs.
        let id = v.id.strip_prefix("DEBIAN-").unwrap_or(&v.id);
        let single = id.starts_with("CVE-");
        let cves: Vec<&str> = if single {
            vec![id]
        } else {
            v.upstream
                .iter()
                .map(String::as_str)
                .filter(|c| c.starts_with("CVE-"))
                .collect()
        };
        let score = v.severity.iter().find_map(|s| cvss3(&s.score));
        for a in &v.affected {
            let Some(p) = &a.package else { continue };
            let Some(release) = p
                .ecosystem
                .strip_prefix("Debian:")
                .filter(|r| self.releases.contains(*r))
            else {
                continue;
            };
            if single {
                self.tracked.insert((release.into(), id.into()));
            }
            // Debian classe « unimportant » ce qui ne touche pas ses paquets en pratique.
            let urgency = a.ecosystem_specific.as_ref();
            if urgency.is_some_and(|e| e.urgency.as_deref() == Some("unimportant")) {
                continue;
            }
            let mut events = a.ranges.iter().flat_map(|r| &r.events);
            let Some(fixed) = events.find_map(|e| e.fixed.clone()).filter(|f| f != "0") else {
                continue;
            };
            for cve in &cves {
                let e = Entry {
                    package: p.name.clone(),
                    cve: cve.to_string(),
                    fixed: fixed.clone(),
                    score,
                    exploited: exploited.contains(*cve),
                };
                if single {
                    self.keep(release, e);
                } else {
                    self.notices.push((release.into(), e));
                }
            }
        }
    }

    fn keep(&mut self, release: &str, e: Entry) {
        let list = self.found.entry(release.into()).or_default();
        list.insert((e.package.clone(), e.cve.clone()), e);
    }

    /// Une annonce ne sert que pour une faille qui n'a pas son propre suivi : les vieilles
    /// versions de Debian n'en ont pas.
    fn finish(mut self) -> BTreeMap<String, Vec<Entry>> {
        for (release, e) in std::mem::take(&mut self.notices) {
            if !self.tracked.contains(&(release.clone(), e.cve.clone())) {
                self.keep(&release, e);
            }
        }
        let lists = self.found.into_iter();
        lists.map(|(r, l)| (r, l.into_values().collect())).collect()
    }
}

/// Archive OSV de Debian : un fichier JSON par faille.
fn read_osv(
    zip: impl Read + Seek,
    releases: BTreeSet<String>,
    exploited: &HashSet<String>,
) -> Result<BTreeMap<String, Vec<Entry>>> {
    let mut zip = zip::ZipArchive::new(zip)?;
    let mut out = Debian::new(releases);
    let mut text = Vec::new();
    for i in 0..zip.len() {
        let f = zip.by_index(i)?;
        text.clear();
        f.take(MAX_ENTRY).read_to_end(&mut text)?;
        if let Ok(v) = serde_json::from_slice::<Osv>(&text) {
            out.add(v, exploited);
        }
    }
    Ok(out.finish())
}

/// Bulletin mensuel du MSRC : failles corrigées par chaque KB.
#[derive(Deserialize)]
struct Msrc {
    #[serde(rename = "Vulnerability", default, deserialize_with = "nullable")]
    flaws: Vec<Flaw>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Flaw {
    #[serde(rename = "CVE")]
    cve: Option<String>,
    #[serde(rename = "CVSSScoreSets", default, deserialize_with = "nullable")]
    scores: Vec<Score>,
    #[serde(default, deserialize_with = "nullable")]
    threats: Vec<Described>,
    #[serde(default, deserialize_with = "nullable")]
    remediations: Vec<Described>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Score {
    base_score: Option<f64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Described {
    description: Option<Text>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Text {
    value: Option<String>,
}
impl Described {
    fn text(&self) -> &str {
        let d = self.description.as_ref();
        d.and_then(|d| d.value.as_deref()).unwrap_or("").trim()
    }
}

fn parse_msrc(v: &Msrc, exploited: &HashSet<String>) -> Vec<Entry> {
    let mut found: BTreeMap<(String, String), Entry> = BTreeMap::new();
    for x in &v.flaws {
        let Some(cve) = x.cve.as_deref().filter(|c| c.starts_with("CVE-")) else {
            continue;
        };
        let score = x.scores.iter().filter_map(|s| s.base_score);
        let score = score.fold(None, |m: Option<f64>, s| Some(m.map_or(s, |m| m.max(s))));
        let said = |t: &Described| t.text().split(';').any(|p| p.trim() == "Exploited:Yes");
        let known = exploited.contains(cve) || x.threats.iter().any(said);
        for r in &x.remediations {
            let kb = r.text();
            if kb.len() < 6 || !kb.bytes().all(|b| b.is_ascii_digit()) {
                continue; // « Release Notes », « Click to Run »…
            }
            let package = format!("KB{kb}");
            found.insert(
                (package.clone(), cve.into()),
                Entry {
                    package,
                    cve: cve.into(),
                    fixed: String::new(),
                    score,
                    exploited: known,
                },
            );
        }
    }
    found.into_values().collect()
}

/// Catalogue KEV de la CISA.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kev {
    date_released: Option<String>,
    vulnerabilities: Vec<KevEntry>,
}
#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve: String,
}

// ---------------------------------------------------------------------------
// Rapprochement avec les MAJ en attente
// ---------------------------------------------------------------------------

type Pending = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

/// Calcule les failles corrigées par chaque MAJ en attente (`host` : ce host seulement).
pub async fn refresh(db: &Db, host: Option<&str>) -> sqlx::Result<()> {
    // Une seule transaction : un inventaire reçu pendant le calcul changerait les lignes.
    let mut tx = db::write(db).await?;
    let rows: Vec<Pending> = sqlx::query_as(
        "SELECT u.rowid, h.os, COALESCE(h.os_name, ''), u.source, u.kb, u.source_package, u.source_current, u.source_new, u.cves
         FROM updates u JOIN hosts h ON h.id = u.host_id WHERE ?1 IS NULL OR h.id = ?1",
    )
    .bind(host)
    .fetch_all(&mut *tx)
    .await?;
    let mut cache: HashMap<(String, String), Vec<(String, String, Option<f64>, bool)>> =
        HashMap::new();
    let mut changed = vec![];
    for (rowid, os, os_name, source, kb, pkg, current, new, old) in rows {
        let (product, names) = match (os.as_str(), source.as_str()) {
            ("debian", "apt") => {
                let (Some(r), Some(p)) = (debian_release(&os_name), pkg) else {
                    continue;
                };
                (format!("debian:{r}"), vec![p])
            }
            ("windows", "windows_update") => {
                let kbs = kb.unwrap_or_default();
                let kbs = kbs.split(',').map(|k| k.trim().to_string());
                (
                    "windows".to_string(),
                    kbs.filter(|k| !k.is_empty()).collect(),
                )
            }
            _ => continue,
        };
        let mut found: BTreeMap<String, Cve> = BTreeMap::new();
        for name in names {
            let key = (product.clone(), name);
            if !cache.contains_key(&key) {
                let known = sqlx::query_as(
                    "SELECT cve, fixed, score, exploited FROM cves WHERE product = ? AND package = ?",
                )
                .bind(&key.0)
                .bind(&key.1)
                .fetch_all(&mut *tx)
                .await?;
                cache.insert(key.clone(), known);
            }
            for (id, fixed, score, exploited) in &cache[&key] {
                let here = fixed.is_empty()
                    || match (&current, &new) {
                        (Some(c), Some(n)) => {
                            compare(c, fixed) == Ordering::Less
                                && compare(fixed, n) != Ordering::Greater
                        }
                        _ => false,
                    };
                if here {
                    found.insert(
                        id.clone(),
                        Cve {
                            id: id.clone(),
                            score: *score,
                            exploited: *exploited,
                        },
                    );
                }
            }
        }
        let mut list: Vec<Cve> = found.into_values().collect();
        // Les exploitées d'abord, puis les plus graves, puis les plus récentes.
        list.sort_by(|a, b| {
            b.exploited
                .cmp(&a.exploited)
                .then(b.score.unwrap_or(-1.0).total_cmp(&a.score.unwrap_or(-1.0)))
                .then_with(|| number(&b.id).cmp(&number(&a.id)))
        });
        let text = json!(list).to_string();
        if text != old {
            changed.push((rowid, text, list.iter().any(|c| c.exploited)));
        }
    }
    for (rowid, text, exploited) in changed {
        sqlx::query("UPDATE updates SET cves = ?, exploited = ? WHERE rowid = ?")
            .bind(text)
            .bind(exploited)
            .bind(rowid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// « CVE-2026-1234 » → (2026, 1234).
fn number(id: &str) -> (u32, u32) {
    let mut p = id.split('-').skip(1).map(|n| n.parse().unwrap_or(0));
    (p.next().unwrap_or(0), p.next().unwrap_or(0))
}

/// Remplace le contenu d'une liste.
async fn store(db: &Db, product: &str, list: &str, entries: &[Entry]) -> sqlx::Result<()> {
    let mut tx = db::write(db).await?;
    sqlx::query("DELETE FROM cves WHERE list = ?")
        .bind(list)
        .execute(&mut *tx)
        .await?;
    for chunk in entries.chunks(500) {
        let mut q = QueryBuilder::new(
            "INSERT INTO cves (product, package, cve, fixed, score, exploited, list) ",
        );
        q.push_values(chunk, |mut b, e| {
            b.push_bind(product)
                .push_bind(&e.package)
                .push_bind(&e.cve)
                .push_bind(&e.fixed)
                .push_bind(e.score)
                .push_bind(e.exploited)
                .push_bind(list);
        });
        // Un KB cité par deux bulletins reste tant que le plus récent est gardé.
        q.push(
            " ON CONFLICT DO UPDATE SET fixed = excluded.fixed, score = excluded.score,
               exploited = excluded.exploited, list = MAX(list, excluded.list)",
        );
        q.build().execute(&mut *tx).await?;
    }
    tx.commit().await
}

// ---------------------------------------------------------------------------
// Téléchargement
// ---------------------------------------------------------------------------

/// Fichier temporaire, effacé même si le téléchargement échoue.
struct Temp(std::path::PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Liste reçue, encore à lire.
struct Download {
    file: Temp,
    /// Pour les messages d'erreur.
    host: String,
    gzip: bool,
    etag: Option<String>,
    date: Option<DateTime<Utc>>,
}

/// Télécharge une liste. `None` : inchangée depuis la dernière fois.
async fn download(
    st: &AppState,
    url: &str,
    accept: &str,
    etag: Option<&String>,
) -> Result<Option<Download>> {
    use tokio::io::AsyncWriteExt;
    let host = url.split('/').nth(2).unwrap_or(url).to_string();
    let mut req = st
        .http
        .get(url)
        .header("Accept", accept)
        .header("Accept-Encoding", "gzip")
        .timeout(std::time::Duration::from_secs(900));
    if let Some(e) = etag {
        req = req.header("If-None-Match", e);
    }
    let mut r = req
        .send()
        .await
        .map_err(|e| anyhow::Error::from(e.without_url()).context(format!("{host} injoignable")))?;
    if r.status().as_u16() == 304 {
        return Ok(None);
    }
    if !r.status().is_success() {
        bail!("{host} répond {}", r.status().as_u16());
    }
    let header = |k: &str| {
        let v = r.headers().get(k).and_then(|v| v.to_str().ok());
        v.map(String::from)
    };
    // Vu d'avance : inutile de recevoir des dizaines de Mo qu'on ne saura pas lire.
    let kind = header("content-type").unwrap_or_default();
    if ["xml", "html"].iter().any(|k| kind.contains(k)) {
        let kind = kind.split(';').next().unwrap_or("").trim().to_string();
        return Err(Unusable(format!("{host} : format inattendu ({kind})")).into());
    }
    let gzip = header("content-encoding").is_some_and(|e| e.contains("gzip"));
    let etag = header("etag");
    let date = header("last-modified")
        .and_then(|d| DateTime::parse_from_rfc2822(&d).ok())
        .map(|d| d.with_timezone(&Utc));
    let file = Temp(
        st.cfg
            .server
            .data_dir
            .join(format!("cve-{}.tmp", uuid::Uuid::new_v4())),
    );
    let mut out = tokio::fs::File::create(&file.0).await?;
    let mut size = 0u64;
    while let Some(chunk) = r.chunk().await.map_err(|e| {
        anyhow::Error::from(e.without_url()).context(format!("{host} : transfert interrompu"))
    })? {
        size += chunk.len() as u64;
        if size > MAX_DOWNLOAD {
            return Err(Unusable(format!("{host} : liste trop grosse")).into());
        }
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    Ok(Some(Download {
        file,
        host,
        gzip,
        etag,
        date,
    }))
}

impl Download {
    /// Lit la liste hors de la boucle d'événements, puis efface le fichier.
    async fn read<T: Send + 'static>(
        self,
        f: impl FnOnce(std::fs::File) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let host = self.host;
        let r = tokio::task::spawn_blocking(move || {
            let file = self.file;
            f(std::fs::File::open(&file.0)?)
        });
        let r = r.await?;
        r.map_err(|e| Unusable(format!("{host} : liste illisible ({e:#})")).into())
    }

    async fn json<T: serde::de::DeserializeOwned + Send + 'static>(self) -> Result<T> {
        let gzip = self.gzip;
        self.read(move |f| {
            let f: Box<dyn Read> = if gzip {
                Box::new(flate2::read::GzDecoder::new(f))
            } else {
                Box::new(f)
            };
            read_json(f)
        })
        .await
    }
}

/// JSON lu au fil de l'eau, précédé ou non d'une marque d'ordre des octets.
fn read_json<T: serde::de::DeserializeOwned>(f: impl Read) -> Result<T> {
    use std::io::BufRead;
    let mut f = std::io::BufReader::with_capacity(64 * 1024, f.take(MAX_JSON));
    if f.fill_buf()?.starts_with(b"\xEF\xBB\xBF") {
        f.consume(3);
    }
    Ok(serde_json::from_reader(f)?)
}

/// « 2024-10-04 », lisible dans toutes les langues
fn day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

/// Listes utiles au parc : `debian:13`, `windows`.
async fn fleet(db: &Db) -> sqlx::Result<BTreeSet<String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT os, COALESCE(os_name, '') FROM hosts WHERE status = 'active' AND last_inventory_at IS NOT NULL",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|(os, name)| match os.as_str() {
            "windows" => Some("windows".to_string()),
            _ => debian_release(name).map(|r| format!("debian:{r}")),
        })
        .collect())
}

/// Bulletins à lire (« 2026-12 », « 2026-Dec »), du plus récent au plus ancien.
fn months(now: DateTime<Utc>) -> Vec<(String, String)> {
    const NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let first = now.year() as u32 * 12 + now.month0();
    (0..MONTHS)
        .map(|i| first - i)
        .map(|m| (m / 12, m % 12))
        .map(|(y, m)| {
            (
                format!("{y}-{:02}", m + 1),
                format!("{y}-{}", NAMES[m as usize]),
            )
        })
        .collect()
}

/// Failles exploitées, d'après la CISA.
async fn exploited(st: &AppState, now: DateTime<Utc>) -> Result<HashSet<String>> {
    let url = &st.cfg.integrations.kev_url;
    let Some(d) = download(st, url, "application/json, */*;q=0.5", None).await? else {
        return Ok(HashSet::new());
    };
    let host = d.host.clone();
    let kev: Kev = d.json().await?;
    let date = kev.date_released.as_deref();
    if let Some(d) = date.and_then(|d| DateTime::parse_from_rfc3339(d).ok()) {
        fresh_enough(&host, d.with_timezone(&Utc), KEV_STALE_DAYS, now)?;
    }
    Ok(kev.vulnerabilities.into_iter().map(|v| v.cve).collect())
}

/// Une liste que sa source ne tient plus à jour ferait passer une MAJ urgente pour anodine.
fn fresh_enough(host: &str, date: DateTime<Utc>, days: i64, now: DateTime<Utc>) -> Result<()> {
    if now - date > Duration::days(days) {
        let text = format!("{host} : liste trop ancienne, datée du {}", day(date));
        return Err(Unusable(text).into());
    }
    Ok(())
}

/// Liste Debian : une archive pour toutes les versions du parc.
async fn update_debian(
    st: &AppState,
    state: &mut State_,
    releases: BTreeSet<String>,
    kev: &HashSet<String>,
    now: DateTime<Utc>,
) -> Result<()> {
    let base = st.cfg.integrations.osv_url.trim_end_matches('/');
    let url = format!("{base}/Debian/all.zip");
    let products: Vec<String> = releases.iter().map(|r| format!("debian:{r}")).collect();
    // Une version de Debian qui vient d'arriver n'est pas dans ce qui a été gardé.
    let all = products.iter().all(|p| state.got.contains_key(p));
    let etag = state.etags.get(DEBIAN).filter(|_| all);
    let Some(d) = download(st, &url, "application/zip, */*;q=0.5", etag).await? else {
        if let Some(t) = state.dates.get(DEBIAN).and_then(|t| db::parse(t)) {
            let host = url.split('/').nth(2).unwrap_or(&url);
            fresh_enough(host, t, STALE_DAYS, now)?;
        }
        products.iter().for_each(|p| state.keep(p, now));
        return Ok(());
    };
    if let Some(t) = d.date {
        fresh_enough(&d.host, t, STALE_DAYS, now)?;
    }
    let (host, etag, date) = (d.host.clone(), d.etag.clone(), d.date);
    let known = kev.clone();
    let mut lists = d.read(move |f| read_osv(f, releases, &known)).await?;
    let mut missing = vec![];
    for p in &products {
        let release = p.trim_start_matches("debian:");
        let Some(list) = lists.remove(release).filter(|l| !l.is_empty()) else {
            missing.push(release.to_string());
            continue;
        };
        store(&st.db, p, p, &list).await?;
        state.keep(p, now);
        let count = list.iter().map(|e| &e.cve).collect::<HashSet<_>>().len();
        tracing::info!(product = p, failles = count, "liste des failles à jour");
    }
    if !missing.is_empty() {
        let text = format!("{host} : aucune faille pour Debian {}", missing.join(", "));
        return Err(Unusable(text).into());
    }
    let set = |m: &mut BTreeMap<String, String>, v: Option<String>| match v {
        Some(v) => m.insert(DEBIAN.into(), v),
        None => m.remove(DEBIAN),
    };
    set(&mut state.etags, etag);
    set(&mut state.dates, date.map(db::fmt));
    Ok(())
}

async fn update_windows(
    st: &AppState,
    state: &mut State_,
    month: &str,
    name: &str,
    kev: &HashSet<String>,
    now: DateTime<Utc>,
) -> Result<()> {
    let base = st.cfg.integrations.msrc_url.trim_end_matches('/');
    let url = format!("{base}/{name}");
    // Avec un second choix dans cet en-tête, le MSRC répond en XML.
    let etag = state.etags.get(month);
    if let Some(d) = download(st, &url, "application/json", etag).await? {
        let (host, etag) = (d.host.clone(), d.etag.clone());
        let list = parse_msrc(&d.json::<Msrc>().await?, kev);
        if list.is_empty() {
            return Err(Unusable(format!("{host} : aucun KB dans le bulletin {name}")).into());
        }
        store(&st.db, "windows", month, &list).await?;
        tracing::info!(
            bulletin = name,
            lignes = list.len(),
            "liste des failles à jour"
        );
        if let Some(e) = etag {
            state.etags.insert(month.into(), e);
        }
    }
    state.keep(month, now);
    Ok(())
}

/// Reprend les listes qui datent. `all` : toutes, sur demande.
async fn update(
    st: &AppState,
    state: &mut State_,
    fleet: &BTreeSet<String>,
    all: bool,
    now: DateTime<Utc>,
) -> Result<()> {
    let mut errors: Vec<String> = vec![];
    // Failles exploitées : sans cette liste, les autres restent utiles.
    let kev = exploited(st, now).await.unwrap_or_else(|e| {
        errors.push(format!("{e:#}"));
        HashSet::new()
    });
    if all {
        state.bad.clear();
    }
    let recent =
        |at: &str, hours: i64| db::parse(at).is_some_and(|t| now - t < Duration::hours(hours));
    let releases: BTreeSet<String> = fleet
        .iter()
        .filter_map(|p| p.strip_prefix("debian:").map(String::from))
        .collect();
    let known = |state: &State_, list: &str, hours: i64| {
        !all && state.got.get(list).is_some_and(|t| recent(t, hours))
    };
    let current = releases
        .iter()
        .all(|r| known(state, &format!("debian:{r}"), FRESH_HOURS));
    if !current {
        if let Some((_, why)) = state.bad.get(DEBIAN).filter(|b| recent(&b.0, FRESH_HOURS)) {
            errors.push(why.clone());
        } else {
            let r = update_debian(st, state, releases, &kev, now).await;
            state.note(DEBIAN, r, &mut errors, now);
        }
    }
    if fleet.contains("windows") {
        // Un ancien bulletin ne bouge presque plus : une fois par semaine suffit, mais avant
        // que la durée de conservation ne l'efface.
        let old = (keep_days(&st.db).await?.min(7) * 24 - 4).max(FRESH_HOURS);
        for (i, (m, name)) in months(now).iter().enumerate() {
            if known(state, m, if i == 0 { FRESH_HOURS } else { old }) {
                continue;
            }
            if let Some((_, why)) = state
                .bad
                .get("windows")
                .filter(|b| recent(&b.0, FRESH_HOURS))
            {
                errors.push(why.clone());
                break;
            }
            let r = update_windows(st, state, m, name, &kev, now).await;
            // Le bulletin du mois n'existe pas avant son « Patch Tuesday ».
            if i == 0 && r.as_ref().is_err_and(|e| e.to_string().ends_with(" 404")) {
                continue;
            }
            let failed = r.is_err();
            state.note("windows", r, &mut errors, now);
            if failed {
                break; // les autres bulletins ont la même source
            }
        }
    }
    if !kev.is_empty() {
        // Les listes inchangées n'ont pas été relues : leur indicateur suit la liste du jour.
        sqlx::query("UPDATE cves SET exploited = 1 WHERE exploited = 0 AND cve IN (SELECT value FROM json_each(?))")
            .bind(json!(kev).to_string())
            .execute(&st.db)
            .await?;
    }
    refresh(&st.db, None).await?;
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join(" ; "))
    }
}

async fn state(db: &Db) -> sqlx::Result<State_> {
    Ok(db::setting(db, KEY)
        .await?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

impl State_ {
    fn keep(&mut self, list: &str, now: DateTime<Utc>) {
        self.got.insert(list.to_string(), db::fmt(now));
    }

    /// Retient l'échec d'une source ; `bad` seulement si réessayer bientôt ne sert à rien.
    fn note(&mut self, source: &str, r: Result<()>, errors: &mut Vec<String>, now: DateTime<Utc>) {
        self.bad.remove(source);
        if let Err(e) = r {
            let why = format!("{e:#}");
            if e.is::<Unusable>() {
                self.bad.insert(source.into(), (db::fmt(now), why.clone()));
            }
            errors.push(why);
        }
    }
}

async fn keep_days(db: &Db) -> sqlx::Result<i64> {
    let days = db::setting(db, KEEP).await?.and_then(|s| s.parse().ok());
    Ok(days.unwrap_or(KEEP_DEFAULT))
}

/// Efface les listes qui n'ont pas été renouvelées depuis `keep_days` : serveur sans accès,
/// système qui n'est plus dans le parc, vieux bulletin Windows.
async fn purge(db: &Db, state: &mut State_, now: DateTime<Utc>) -> sqlx::Result<()> {
    let limit = now - Duration::days(keep_days(db).await?);
    state
        .got
        .retain(|_, at| db::parse(at).is_some_and(|t| t > limit));
    let State_ { got, etags, .. } = state;
    etags.retain(|list, _| list == DEBIAN || got.contains_key(list));
    let gone = sqlx::query("DELETE FROM cves WHERE list NOT IN (SELECT value FROM json_each(?))")
        .bind(json!(got.keys().collect::<Vec<_>>()).to_string())
        .execute(db)
        .await?
        .rows_affected();
    if gone > 0 {
        tracing::info!(failles = gone, "vieilles listes de failles effacées");
        refresh(db, None).await?;
    }
    Ok(())
}

/// Efface tout, à la désactivation.
async fn clear(db: &Db) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM cves").execute(db).await?;
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(KEY)
        .execute(db)
        .await?;
    refresh(db, None).await
}

/// Lance le téléchargement du jour s'il est dû, sans retenir les autres tâches.
pub async fn tick(st: &Shared) -> Result<()> {
    if !load(st, KIND).await?.enabled {
        return Ok(());
    }
    let s = state(&st.db).await?;
    let due = s
        .next_at
        .as_deref()
        .and_then(db::parse)
        .is_none_or(|t| t <= Utc::now())
        || !fleet(&st.db).await?.is_subset(&s.seen);
    if due {
        let Ok(one) = st.cve_lock.clone().try_lock_owned() else {
            return Ok(());
        };
        let st2 = st.clone();
        st.spawn(async move {
            let _one = one;
            run(&st2).await;
        });
    }
    Ok(())
}

async fn run(st: &AppState) {
    let r = async {
        let mut s = state(&st.db).await?;
        let now = Utc::now();
        let fleet = fleet(&st.db).await?;
        if fleet.is_empty() {
            // Rien à chercher : nouvel essai dès la première machine.
            purge(&st.db, &mut s, now).await?;
            db::set_setting(&st.db, KEY, &json!(s).to_string()).await?;
            return Ok(());
        }
        let all = s.next_at.is_none();
        let done = update(st, &mut s, &fleet, all, now).await;
        s.seen = fleet;
        let hours = if done.is_ok() {
            EVERY_HOURS
        } else {
            RETRY_HOURS
        };
        s.next_at = Some(db::fmt(now + Duration::hours(hours)));
        if !load(st, KIND).await?.enabled {
            return Ok(clear(&st.db).await?); // désactivé pendant le téléchargement
        }
        purge(&st.db, &mut s, now).await?;
        db::set_setting(&st.db, KEY, &json!(s).to_string()).await?;
        let text = done.as_ref().err().map(|e| e.to_string());
        record(st, KIND, text.as_deref().map_or(Ok(()), Err)).await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::error!("listes des failles : {e:#}");
    }
    release_memory();
}

/// Lire ces listes demande cent Mo que la glibc garderait ensuite pour elle.
fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY : aucune condition d'appel ; rend seulement au système la mémoire déjà libérée.
    unsafe {
        libc::malloc_trim(0);
    }
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

pub async fn describe(st: &AppState) -> sqlx::Result<Value> {
    let s = load(st, KIND).await?;
    let got = state(&st.db).await?.got;
    let lists: Vec<(String, i64, String)> =
        sqlx::query_as("SELECT product, COUNT(DISTINCT cve), MAX(list) FROM cves GROUP BY product")
            .fetch_all(&st.db)
            .await?;
    let lists: Vec<Value> = lists
        .iter()
        .map(|(p, n, l)| json!({ "product": p, "count": n, "at": got.get(l) }))
        .collect();
    let mut v = json!(s);
    v["lists"] = json!(lists);
    v["keep_days"] = json!(keep_days(&st.db).await?);
    v["running"] = json!(st.cve_lock.try_lock().is_err());
    Ok(v)
}

#[derive(Deserialize)]
pub struct Switch {
    enabled: bool,
    /// Absent : inchangé.
    keep_days: Option<i64>,
}

pub async fn configure(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(b): Json<Switch>,
) -> ApiResult<StatusCode> {
    u.need_admin()?;
    if b.keep_days.is_some_and(|d| !(1..=KEEP_MAX).contains(&d)) {
        return Err(ApiError::bad("durée de conservation : de 1 à 90 jours"));
    }
    sqlx::query(
        "UPDATE integrations SET enabled = ?, last_error = NULL, error_at = NULL WHERE kind = ?",
    )
    .bind(b.enabled)
    .bind(KIND)
    .execute(&st.db)
    .await?;
    if let Some(d) = b.keep_days {
        db::set_setting(&st.db, KEEP, &d.to_string()).await?;
    }
    if !b.enabled {
        clear(&st.db).await?;
    } else {
        // Pendant un téléchargement, c'est lui qui applique la nouvelle durée, à la fin.
        if let Ok(_one) = st.cve_lock.try_lock() {
            let mut s = state(&st.db).await?;
            purge(&st.db, &mut s, Utc::now()).await?;
            db::set_setting(&st.db, KEY, &json!(s).to_string()).await?;
        }
        tick(&st).await?;
    }
    let what = if b.enabled {
        format!("activées, listes gardées {} j", keep_days(&st.db).await?)
    } else {
        "arrêtées".into()
    };
    db::audit(&st.db, &u.username, "cve.configured", "", what).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Téléchargement demandé à la main.
pub async fn check_now(State(st): State<Shared>, u: CurrentUser) -> ApiResult<StatusCode> {
    u.need_admin()?;
    let mut s = state(&st.db).await?;
    s.next_at = None;
    db::set_setting(&st.db, KEY, &json!(s).to_string()).await?;
    tick(&st).await?;
    Ok(StatusCode::ACCEPTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_versions_are_ordered_like_dpkg() {
        let sorted = [
            "1.0~rc1-1",
            "1.0-1~deb12u1",
            "1.0-1",
            "1.0-1+b1",
            "1.0-1+deb13u1",
            "1.0-1+deb13u2",
            "1.0-1+deb13u10",
            "1.0-2",
            "1.0a-1",
            "1.0+dfsg-1",
            "1.0.1-1",
            "1.10-1",
            "1:0.1-1",
            "2:0-1",
        ];
        for (i, a) in sorted.iter().enumerate() {
            for (j, b) in sorted.iter().enumerate() {
                assert_eq!(compare(a, b), i.cmp(&j), "{a} / {b}");
            }
        }
        assert_eq!(compare("1.01-1", "1.1-1"), Ordering::Equal);
        assert_eq!(compare("6.12.57-1", "6.12.48+1"), Ordering::Greater);
    }

    #[test]
    fn scores_match_the_standard() {
        for (v, s) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            assert_eq!(cvss3(v), Some(s), "{v}");
        }
        assert_eq!(cvss3("CVSS:4.0/AV:N/AC:L"), None);
        assert_eq!(cvss3("n'importe quoi"), None);
    }

    fn osv(id: &str, pkg: &str, eco: &str, fixed: Option<&str>, urgency: &str) -> Osv {
        let mut events = vec![json!({"introduced": "0"})];
        events.extend(fixed.map(|f| json!({ "fixed": f })));
        serde_json::from_value(json!({
            "id": id,
            "upstream": ["CVE-2026-1", "CVE-2026-5", "CVE-2026-7", "DEBIAN-CVE-2026-7"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [
                {"ranges": []},
                {"package": {"name": pkg, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                 "ecosystem_specific": {"urgency": urgency}}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn only_fixed_flaws_of_this_release_are_kept() {
        let kev = HashSet::from(["CVE-2026-1".to_string()]);
        let mut out = Debian::new(BTreeSet::from(["13".to_string()]));
        for v in [
            osv(
                "CVE-2026-1",
                "openssl",
                "Debian:13",
                Some("3.5.4-1~deb13u1"),
                "not yet assigned",
            ),
            osv(
                "DEBIAN-CVE-2026-2",
                "curl",
                "Debian:13",
                Some("8.14.1-2+deb13u1"),
                "low",
            ),
            osv("CVE-2026-3", "openssl", "Debian:12", Some("1"), "low"),
            osv("CVE-2026-4", "openssl", "Debian:13", None, "low"),
            osv(
                "CVE-2026-5",
                "openssl",
                "Debian:13",
                Some("1"),
                "unimportant",
            ),
            osv("CVE-2026-6", "openssl", "Debian:13", Some("0"), "low"),
            // Annonce : seule la faille sans suivi propre en est tirée.
            osv("DSA-6000-1", "bind9", "Debian:13", Some("9.20-1"), ""),
        ] {
            out.add(v, &kev);
        }
        let out = out.finish();
        assert_eq!(out.len(), 1);
        let got: Vec<_> = out["13"]
            .iter()
            .map(|e| (e.package.as_str(), e.cve.as_str(), e.score, e.exploited))
            .collect();
        assert_eq!(
            got,
            [
                ("bind9", "CVE-2026-7", Some(9.8), false),
                ("curl", "CVE-2026-2", Some(9.8), false),
                ("openssl", "CVE-2026-1", Some(9.8), true),
            ]
        );
    }

    #[test]
    fn microsoft_bulletin() {
        let v = json!({"DocumentTitle": {"Value": "December 2026"}, "Vulnerability": [
            {"CVE": "CVE-2026-62221",
             "Threats": [{"Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"}, "Type": 1}],
             "CVSSScoreSets": [{"BaseScore": 7.8}, {"BaseScore": 7.0}],
             "Remediations": [
                {"Description": {"Value": "5072033"}, "Type": 2, "ProductID": ["1"]},
                {"Description": {"Value": "5072033"}, "Type": 2, "ProductID": ["2"]},
                {"Description": {"Value": "Release Notes"}, "Type": 5}]},
            {"CVE": "CVE-2026-1", "Threats": null, "Remediations": [{"Description": null}, {"Description": {}}]},
            {"CVE": "ADV990001", "Remediations": [{"Description": {"Value": "5072033"}}]}
        ]});
        // Avec une marque d'ordre des octets, comme le font certains services de Microsoft.
        let text = format!("\u{feff}{v}");
        let r = parse_msrc(&read_json(text.as_bytes()).unwrap(), &HashSet::new());
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            (r[0].package.as_str(), r[0].score, r[0].exploited),
            ("KB5072033", Some(7.8), true)
        );
        let t = |s: &str| {
            let m = months(db::parse(s).unwrap()).into_iter();
            m.map(|(_, name)| name).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(
            months(db::parse("2027-02-01T00:00:00Z").unwrap())[2].0,
            "2026-12"
        );
        assert_eq!(
            t("2026-12-30T00:00:00Z"),
            "2026-Dec 2026-Nov 2026-Oct 2026-Sep"
        );
        assert_eq!(
            t("2027-02-01T00:00:00Z"),
            "2027-Feb 2027-Jan 2026-Dec 2026-Nov"
        );
    }

    #[tokio::test]
    async fn an_update_lists_what_it_fixes() {
        let db = crate::policy::test_db::new("cve").await;
        sqlx::raw_sql(
            "UPDATE hosts SET os_name = 'Debian GNU/Linux 13 (trixie)';
             INSERT INTO updates (host_id, update_id, name, source, source_package, source_current, source_new) VALUES
               ('h1', 'libssl3t64', 'libssl3t64', 'apt', 'openssl', '3.5.1-1', '3.5.4-1~deb13u1'),
               ('h1', 'autre', 'autre', 'apt', NULL, NULL, NULL);",
        )
        .execute(&db)
        .await
        .unwrap();
        let e = |cve: &str, fixed: &str, score, exploited| Entry {
            package: "openssl".into(),
            cve: cve.into(),
            fixed: fixed.into(),
            score,
            exploited,
        };
        let list = [
            e("CVE-2024-1", "3.4.0-1", Some(9.8), true), // déjà corrigée
            e("CVE-2026-9", "3.5.4-1~deb13u1", Some(5.0), false),
            e("CVE-2026-10", "3.5.2-1", None, false),
            e("CVE-2025-7", "3.5.4-1~deb13u1", Some(4.0), true),
            e("CVE-2026-11", "3.5.5-1", Some(9.0), false), // pas encore dans cette version
        ];
        store(&db, "debian:13", "debian:13", &list).await.unwrap();
        refresh(&db, Some("h1")).await.unwrap();
        let rows: Vec<(String, bool)> =
            sqlx::query_as("SELECT cves, exploited FROM updates ORDER BY update_id DESC")
                .fetch_all(&db)
                .await
                .unwrap();
        let ids: Vec<String> = serde_json::from_str::<Vec<Cve>>(&rows[0].0)
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, ["CVE-2025-7", "CVE-2026-9", "CVE-2026-10"]);
        assert!(rows[0].1);
        assert_eq!(rows[1], ("[]".to_string(), false));
    }

    #[tokio::test]
    async fn lists_are_not_kept_longer_than_asked() {
        let db = crate::policy::test_db::new("cve-duree").await;
        let e = |cve: &str| Entry {
            package: "KB1".into(),
            cve: cve.into(),
            fixed: String::new(),
            score: None,
            exploited: false,
        };
        let left = |db: Db| async move {
            sqlx::query_scalar::<_, String>("SELECT cve || ' ' || list FROM cves ORDER BY cve")
                .fetch_all(&db)
                .await
                .unwrap()
        };
        let now = Utc::now();
        // Le même KB dans deux bulletins : la ligne suit le plus récent, quel que soit l'ordre.
        store(&db, "windows", "2026-12", &[e("CVE-2026-1")])
            .await
            .unwrap();
        store(
            &db,
            "windows",
            "2026-08",
            &[e("CVE-2026-1"), e("CVE-2026-2")],
        )
        .await
        .unwrap();
        store(&db, "debian:13", "debian:13", &[e("CVE-2026-3")])
            .await
            .unwrap();
        let mut s = State_::default();
        for (list, days) in [("2026-12", 0), ("2026-08", 8), ("debian:13", 3)] {
            s.keep(list, now - Duration::days(days));
            s.etags.insert(list.into(), "x".into());
        }
        purge(&db, &mut s, now).await.unwrap();
        assert_eq!(
            left(db.clone()).await,
            ["CVE-2026-1 2026-12", "CVE-2026-3 debian:13"]
        );
        // Sans son empreinte, une liste effacée sera reprise en entier.
        assert!(!s.etags.contains_key("2026-08"));
        db::set_setting(&db, KEEP, "2").await.unwrap();
        purge(&db, &mut s, now).await.unwrap();
        assert_eq!(left(db.clone()).await, ["CVE-2026-1 2026-12"]);
        // Une liste refaite remplace la précédente, elle ne s'y ajoute pas.
        store(&db, "windows", "2026-12", &[e("CVE-2026-9")])
            .await
            .unwrap();
        assert_eq!(left(db.clone()).await, ["CVE-2026-9 2026-12"]);
    }
}
