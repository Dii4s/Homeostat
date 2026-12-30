//! Dépôts apt de la machine : lesquels, lesquels répondent, et d'où vient chaque MAJ.
//! Lecture seule : rien n'est modifié dans `/etc/apt`.

use crate::linux::APT_ENV;
use crate::sysinfo::run;
use homeostat_common::{AvailableUpdate, RepoSource, SourcePackage};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Sortie d'une commande de lecture, vide si elle échoue.
async fn read(program: &str, args: &[&str]) -> String {
    match run(program, args, APT_ENV, Duration::from_secs(120)).await {
        Ok(o) => {
            if !o.ok() {
                tracing::debug!("{program} {args:?} : code {}", o.code);
            }
            o.stdout
        }
        Err(e) => {
            tracing::warn!("{program} : {e:#}");
            String::new()
        }
    }
}

/// Adresse sans compte ni mot de passe, ni `/` final.
fn bare(url: &str) -> String {
    let url = url.trim_end_matches('/');
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let (host, path) = match rest.find('/') {
                Some(i) => rest.split_at(i),
                None => (rest, ""),
            };
            let host = host.rsplit('@').next().unwrap_or(host);
            format!("{scheme}://{host}{path}")
        }
        None => url.to_string(),
    }
}

/// Dépôts configurés, d'après les adresses qu'apt va demander
/// (`apt-get update --print-uris`) : les dépôts en panne y sont aussi.
pub fn parse_uris(text: &str) -> Vec<RepoSource> {
    let mut list: Vec<RepoSource> = vec![];
    for l in text.lines() {
        let Some(uri) = l
            .strip_prefix('\'')
            .and_then(|r| r.split_once('\''))
            .map(|(u, _)| u)
        else {
            continue;
        };
        if let Some(base) = uri.strip_suffix("/InRelease") {
            let (url, suite) = base.split_once("/dists/").unwrap_or((base, ""));
            let (url, suite) = (bare(url.trim_end_matches("/.")), suite.to_string());
            if !list.iter().any(|r| r.url == url && r.suite == suite) {
                list.push(RepoSource {
                    url,
                    suite,
                    ..Default::default()
                });
            }
            continue;
        }
        // « …/dists/trixie/main/binary-amd64/Packages.xz »
        let Some((url, rest)) = uri.split_once("/dists/") else {
            continue;
        };
        let url = bare(url);
        for r in list.iter_mut().filter(|r| r.url == url) {
            let component = rest
                .strip_prefix(r.suite.as_str())
                .and_then(|r| r.strip_prefix('/'))
                .and_then(|r| r.split_once("/binary-"))
                .map(|(c, _)| c.to_string());
            if let Some(c) = component.filter(|c| !r.components.contains(c)) {
                r.components.push(c);
            }
        }
    }
    list
}

pub const TARGETS: &str =
    "$(CREATED_BY)|$(REPO_URI)|$(RELEASE)|$(COMPONENT)|$(ORIGIN)|$(LABEL)|$(SOURCESENTRY)";

/// Complète la liste avec ce qu'apt sait des dépôts déjà joints.
pub fn add_targets(list: &mut [RepoSource], text: &str) {
    for l in text.lines() {
        // apt laisse « $(COMPONENT) » tel quel quand un dépôt ne le précise pas.
        let f: Vec<&str> = l
            .split('|')
            .map(|v| if v.starts_with("$(") { "" } else { v })
            .collect();
        let [kind, url, suite, component, origin, label, entry] = f[..] else {
            continue;
        };
        if kind != "Packages" {
            continue;
        }
        let (url, suite) = (bare(url), suite.trim_end_matches('/').trim_matches('.'));
        let Some(r) = list.iter_mut().find(|r| r.url == url && r.suite == suite) else {
            continue;
        };
        if !component.is_empty() && !r.components.iter().any(|c| c == component) {
            r.components.push(component.to_string());
        }
        let known = |s: &str| (!s.is_empty()).then(|| s.to_string());
        r.origin = r.origin.take().or(known(origin)).or(known(label));
        // « /etc/apt/sources.list.d/docker.list:1 »
        let file = entry.rsplit_once(':').map_or(entry, |(f, _)| f);
        r.file = r.file.take().or(known(file));
    }
}

/// Fichier qui déclare un dépôt qu'apt n'a jamais pu joindre.
fn declared_in(r: &RepoSource, files: &[(PathBuf, String)]) -> Option<String> {
    files
        .iter()
        .find(|(_, text)| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#'))
                .any(|l| {
                    l.split_whitespace()
                        .any(|w| w.contains("://") && bare(w) == r.url)
                })
        })
        .map(|(p, _)| p.to_string_lossy().into_owned())
}

fn source_files(etc: &Path) -> Vec<(PathBuf, String)> {
    let mut paths = vec![etc.join("sources.list")];
    if let Ok(dir) = std::fs::read_dir(etc.join("sources.list.d")) {
        let mut more: Vec<PathBuf> = dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "list" || e == "sources"))
            .collect();
        more.sort();
        paths.extend(more);
    }
    paths
        .into_iter()
        .filter_map(|p| std::fs::read_to_string(&p).ok().map(|t| (p, t)))
        .collect()
}

/// Reporte sur chaque dépôt l'erreur qui le nomme dans la sortie d'`apt-get update`.
pub fn add_errors(list: &mut [RepoSource], output: &str) {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| {
            l.starts_with("E: ")
                || (l.starts_with("W: ")
                    && ["Failed to fetch", "GPG error", "signature"]
                        .iter()
                        .any(|k| l.contains(k)))
        })
        .collect();
    for r in list {
        let (a, b) = if r.suite.is_empty() {
            (format!("{}/", r.url), format!("{} ", r.url))
        } else {
            (
                format!("{}/dists/{}/", r.url, r.suite),
                format!("{} {} ", r.url, r.suite),
            )
        };
        r.error = lines
            .iter()
            .find(|l| l.contains(&a) || l.contains(&b))
            .map(|l| reason(l));
    }
}

/// « W: Failed to fetch http://…  Could not resolve 'x' » → « Could not resolve 'x' ».
fn reason(line: &str) -> String {
    let l = line[3..].trim();
    let l = match l.strip_prefix("Failed to fetch ") {
        Some(r) => r.split_once("  ").map_or(r, |(_, why)| why),
        None => l,
    };
    let l = l.trim();
    if l.chars().count() > 300 {
        format!("{}…", l.chars().take(300).collect::<String>())
    } else {
        l.to_string()
    }
}

/// `update` : sortie du dernier `apt-get update`.
pub async fn list(update: &str) -> Vec<RepoSource> {
    let uris = read("apt-get", &["update", "--print-uris"]).await;
    let mut list = parse_uris(&uris);
    let targets = read("apt-get", &["indextargets", "--format", TARGETS]).await;
    add_targets(&mut list, &targets);
    let files = source_files(Path::new("/etc/apt"));
    for r in list.iter_mut().filter(|r| r.file.is_none()) {
        r.file = declared_in(r, &files);
    }
    add_errors(&mut list, update);
    list
}

// ---------------------------------------------------------------------------
// Provenance et paquet source de chaque MAJ
// ---------------------------------------------------------------------------

/// `apt-cache policy` : dépôt de la version demandée de chaque paquet.
pub fn parse_policy(text: &str, wanted: &HashMap<&str, &str>) -> HashMap<String, String> {
    let mut found = HashMap::new();
    let (mut name, mut version) = ("", "");
    for l in text.lines() {
        if !l.starts_with(' ') && l.ends_with(':') {
            name = l.trim_end_matches(':');
            version = "";
            continue;
        }
        let t = l.trim();
        let Some((first, rest)) = t.split_once(' ') else {
            continue;
        };
        if first.parse::<i32>().is_ok() && rest.trim_start().contains(":/") {
            // « 500 http://deb.debian.org/debian trixie/main amd64 Packages »
            if wanted.get(name) != Some(&version) || found.contains_key(name) {
                continue;
            }
            let mut w = rest.split_whitespace();
            let (Some(url), Some(suite)) = (w.next(), w.next()) else {
                continue;
            };
            let suite = suite.rsplit_once('/').map_or("", |(s, _)| s);
            let repo = format!("{} {}", bare(url), suite.trim_matches('.'));
            found.insert(name.to_string(), repo.trim_end().to_string());
        } else {
            // « 2.4-1 500 », ou « *** 2.4-1 100 » pour la version installée.
            let v = if first == "***" { rest.trim() } else { t };
            if let Some((v, prio)) = v.split_once(' ') {
                if prio.trim().parse::<i32>().is_ok() {
                    version = v;
                }
            }
        }
    }
    found
}

/// Le noyau signé vient d'un paquet source à part, que les avis de sécurité ne citent pas :
/// `linux-signed-amd64 6.12.57+1` est le noyau `linux 6.12.57-1`.
fn source_of(package_version: &str, source: &str, version: &str) -> (String, String) {
    if source.starts_with("linux-signed-") {
        return ("linux".into(), package_version.to_string());
    }
    (source.to_string(), version.to_string())
}

/// `apt-cache show` : paquet source et sa version, par paquet.
pub fn parse_show(text: &str) -> HashMap<String, (String, String)> {
    let mut found = HashMap::new();
    for block in text.split("\n\n") {
        let get = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix(": "))
                .map(str::trim)
        };
        let (Some(name), Some(version)) = (get("Package"), get("Version")) else {
            continue;
        };
        let (source, sv) = match get("Source") {
            Some(s) => match s.split_once(" (") {
                Some((s, v)) => (s, v.trim_end_matches(')')),
                None => (s, version),
            },
            None => (name, version),
        };
        found.insert(name.to_string(), source_of(version, source, sv));
    }
    found
}

/// Ajoute à chaque MAJ son dépôt et son paquet source. Une information manquante n'empêche rien.
pub async fn describe(updates: &mut [AvailableUpdate]) {
    if updates.is_empty() {
        return;
    }
    let (mut policy, mut show, mut current) = (String::new(), String::new(), HashMap::new());
    for chunk in updates.chunks(300) {
        let names: Vec<&str> = chunk.iter().map(|u| u.id.as_str()).collect();
        let mut args = vec!["policy", "--"];
        args.extend(&names);
        policy += &read("apt-cache", &args).await;
        let versions: Vec<String> = chunk
            .iter()
            .filter_map(|u| Some(format!("{}={}", u.id, u.new_version.as_deref()?)))
            .collect();
        let mut args = vec!["show", "--no-all-versions", "--"];
        args.extend(versions.iter().map(String::as_str));
        show += &read("apt-cache", &args).await;
        show += "\n\n";
        let mut args = vec![
            "-W",
            "-f",
            "${Package}\t${Version}\t${source:Package}\t${source:Version}\n",
            "--",
        ];
        args.extend(&names);
        for l in read("dpkg-query", &args).await.lines() {
            if let [p, v, s, sv] = l.split('\t').collect::<Vec<_>>()[..] {
                current.insert(p.to_string(), source_of(v, s, sv));
            }
        }
    }
    let wanted: HashMap<&str, &str> = updates
        .iter()
        .filter_map(|u| Some((u.id.as_str(), u.new_version.as_deref()?)))
        .collect();
    let repos = parse_policy(&policy, &wanted);
    let new = parse_show(&show);
    for u in updates {
        // « libssl3:i386 » : nom sans l'architecture dans les autres sorties.
        let name = u.id.split(':').next().unwrap_or(&u.id);
        u.repo = repos.get(&u.id).or_else(|| repos.get(name)).cloned();
        u.source_package = match (current.get(name), new.get(name)) {
            (Some(c), Some(n)) if c.0 == n.0 => Some(SourcePackage {
                name: n.0.clone(),
                current: c.1.clone(),
                new: n.1.clone(),
            }),
            _ => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URIS: &str = "\
'http://user:motdepasse@depot.invalid/debian/dists/trixie/InRelease' depot 0
'http://user:motdepasse@depot.invalid/debian/dists/trixie/main/binary-amd64/Packages.gz' x 0
'http://user:motdepasse@depot.invalid/debian/dists/trixie/contrib/binary-amd64/Packages.gz' x 0
'http://security.debian.org/debian-security/dists/trixie-security/InRelease' x 0
'https://plat.exemple/deb/./InRelease' x 0
'mirror+file:/etc/apt/mirrors/debian.list/dists/trixie/InRelease' x 0
";

    #[test]
    fn repositories_are_listed_without_their_password() {
        let mut l = parse_uris(URIS);
        let names: Vec<(&str, &str)> = l
            .iter()
            .map(|r| (r.url.as_str(), r.suite.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("http://depot.invalid/debian", "trixie"),
                (
                    "http://security.debian.org/debian-security",
                    "trixie-security"
                ),
                ("https://plat.exemple/deb", ""),
                ("mirror+file:/etc/apt/mirrors/debian.list", "trixie"),
            ]
        );
        assert_eq!(l[0].components, ["main", "contrib"]);
        add_targets(
            &mut l,
            "Packages|http://security.debian.org/debian-security/|trixie-security|main|Debian|Debian-Security|/etc/apt/sources.list.d/debian.sources:2\n\
             Packages|https://plat.exemple/deb/|$(RELEASE)|$(COMPONENT)|$(ORIGIN)|$(LABEL)|/etc/apt/sources.list.d/plat.list:1\n\
             Translations|http://security.debian.org/debian-security/|trixie-security|autre|Debian|x|/y:1\n",
        );
        assert_eq!(l[1].components, ["main"]);
        assert!(l[2].components.is_empty() && l[2].origin.is_none());
        assert_eq!(
            l[2].file.as_deref(),
            Some("/etc/apt/sources.list.d/plat.list")
        );
        assert_eq!(l[1].origin.as_deref(), Some("Debian"));
        assert_eq!(
            l[1].file.as_deref(),
            Some("/etc/apt/sources.list.d/debian.sources")
        );
        // Un dépôt jamais joint : son fichier est retrouvé d'après l'adresse.
        let files = [
            (
                PathBuf::from("/etc/apt/a.list"),
                "# deb http://depot.invalid/debian trixie main\n".to_string(),
            ),
            (
                PathBuf::from("/etc/apt/b.list"),
                "deb [arch=amd64] http://user:motdepasse@depot.invalid/debian/ trixie main\n"
                    .to_string(),
            ),
        ];
        assert_eq!(
            declared_in(&l[0], &files).as_deref(),
            Some("/etc/apt/b.list")
        );
    }

    #[test]
    fn each_error_goes_to_its_repository() {
        let mut l = parse_uris(
            "'http://a.exemple/debian/dists/trixie/InRelease' x\n\
             'http://a.exemple/debian/dists/trixie-updates/InRelease' x\n\
             'http://a.exemple/debian-security/dists/trixie/InRelease' x\n\
             'http://b.exemple/apt/dists/stable/InRelease' x\n\
             'http://c.exemple/apt/dists/stable/InRelease' x\n",
        );
        add_errors(
            &mut l,
            "W: Failed to fetch http://a.exemple/debian/dists/trixie-updates/InRelease  Could not resolve 'a.exemple'\n\
             E: The repository 'http://b.exemple/apt stable Release' does not have a Release file.\n\
             W: http://c.exemple/apt/dists/stable/InRelease: Key is stored in legacy trusted.gpg keyring\n\
             W: Some index files failed to download. They have been ignored, or old ones used instead.\n",
        );
        let e: Vec<Option<&str>> = l.iter().map(|r| r.error.as_deref()).collect();
        assert_eq!(
            e,
            [
                None,
                Some("Could not resolve 'a.exemple'"),
                None,
                Some("The repository 'http://b.exemple/apt stable Release' does not have a Release file."),
                None,
            ]
        );
    }

    #[test]
    fn an_update_knows_its_repository() {
        let text = "\
curl:
  Installed: 8.14.1-2
  Candidate: 8.14.1-2+deb13u1
  Version table:
     8.14.1-2+deb13u1 500
        500 http://security.debian.org/debian-security trixie-security/main amd64 Packages
 *** 8.14.1-2 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
docker-ce:
  Version table:
     5:29.1 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     5:29.0 500
        500 https://ancien.exemple/debian trixie/stable amd64 Packages
";
        let wanted = HashMap::from([("curl", "8.14.1-2+deb13u1"), ("docker-ce", "5:29.0")]);
        let r = parse_policy(text, &wanted);
        assert_eq!(
            r["curl"],
            "http://security.debian.org/debian-security trixie-security"
        );
        assert_eq!(r["docker-ce"], "https://ancien.exemple/debian trixie");
    }

    #[test]
    fn source_packages() {
        let r = parse_show(
            "Package: libssl3t64\nSource: openssl\nVersion: 3.5.4-1\n\n\
             Package: linux-image-amd64\nSource: linux-signed-amd64 (6.12.57+1)\nVersion: 6.12.57-1\n\n\
             Package: libc-bin\nSource: glibc (2.41-12)\nVersion: 2.41-12+b1\n\n\
             Package: curl\nVersion: 8.14.1-2\n",
        );
        let s = |n: &str| (r[n].0.as_str(), r[n].1.as_str());
        assert_eq!(s("libssl3t64"), ("openssl", "3.5.4-1"));
        assert_eq!(s("linux-image-amd64"), ("linux", "6.12.57-1"));
        assert_eq!(s("libc-bin"), ("glibc", "2.41-12"));
        assert_eq!(s("curl"), ("curl", "8.14.1-2"));
    }
}
