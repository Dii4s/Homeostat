//! Journal en direct : pendant un patch ou une réparation, le journal et l'avancement
//! sont envoyés au serveur au fil de l'eau, sans attendre le résultat final.
//!
//! Le journal vu par le serveur est `base` (le journal du job, déjà complet) suivi de
//! `tail` (la sortie de la commande en cours). Seule la différence avec le dernier envoi
//! part sur le réseau. Rien ici ne peut faire échouer un patch : un envoi raté est
//! réessayé, et le résultat final contient de toute façon tout le journal.

use homeostat_common::{JobProgress, JobStep};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Taille maximale d'un envoi, et du journal en direct.
const MAX_CHUNK: usize = 256 * 1024;
const MAX_LOG: usize = 1_500_000;

#[derive(Default)]
struct State {
    base: String,
    tail: String,
    step: Option<JobStep>,
    done: usize,
    total: usize,
    /// Paquets attendus (Debian), pour compter les « Setting up … ».
    names: Vec<String>,
}

tokio::task_local! {
    static LIVE: Arc<Mutex<State>>;
}

fn with(f: impl FnOnce(&mut State)) {
    // Hors d'un job suivi en direct (scan, tests) : sans effet.
    let _ = LIVE.try_with(|s| f(&mut s.lock().unwrap()));
}

/// Le journal du job a avancé : `log` contient désormais la sortie des commandes finies.
pub fn sync(log: &str) {
    with(|s| {
        s.base = log.to_string();
        s.tail.clear();
    });
}

pub fn step(step: JobStep) {
    with(|s| s.step = Some(step));
}

/// Nombre de mises à jour attendues ; `names` : paquets apt à suivre (vide sinon).
pub fn expect(total: usize, names: Vec<String>) {
    with(|s| {
        s.total = total;
        s.done = 0;
        s.names = names;
    });
}

/// Mises à jour traitées jusqu'ici (Windows : une application à la fois).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn done(n: usize) {
    with(|s| s.done = n);
}

/// Sortie, jusqu'ici, de la commande en cours.
pub fn tail(text: &str) {
    with(|s| {
        s.tail = clean(text);
        if s.step == Some(JobStep::Download) && installing(&s.tail) {
            s.step = Some(JobStep::Install);
        }
        if s.step == Some(JobStep::Install) && !s.names.is_empty() {
            s.done = configured(&s.tail, &s.names).max(s.done);
        }
    });
}

/// Retire les barres de progression (`\r`) et le résultat JSON des scripts PowerShell.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for l in text.split_inclusive('\n') {
        let (body, end) = match l.strip_suffix('\n') {
            Some(b) => (b.strip_suffix('\r').unwrap_or(b), "\n"),
            None => (l, ""),
        };
        if body.starts_with("##PW_JSON##") {
            continue;
        }
        let shown = body.rsplit('\r').next().unwrap_or(body);
        if shown.is_empty() && !body.is_empty() {
            continue;
        }
        out.push_str(shown);
        out.push_str(end);
    }
    out
}

/// Le téléchargement est fini (sortie d'apt-get, ou du script Windows Update).
fn installing(text: &str) -> bool {
    text.lines().any(|l| {
        [
            "Fetched ",
            "Preconfiguring packages",
            "(Reading database",
            "Preparing to unpack ",
            "Unpacking ",
            "Setting up ",
            "[WU] téléchargement terminé",
        ]
        .iter()
        .any(|p| l.starts_with(p))
    })
}

/// Nombre de paquets de `names` configurés d'après la sortie de dpkg. Le dernier
/// « Setting up … » est encore en cours, sauf si dpkg est passé à la suite.
fn configured(text: &str, names: &[String]) -> usize {
    let mut done = std::collections::HashSet::new();
    let mut current = None;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("Setting up ") {
            done.extend(current.take());
            current = rest.split([' ', ':']).next();
        } else if l.starts_with("Processing triggers ") {
            done.extend(current.take());
        }
    }
    names.iter().filter(|n| done.contains(n.as_str())).count()
}

/// Prochain envoi, sachant ce que le serveur a déjà (`sent`) et ce qu'il faut montrer.
fn delta<'a>(sent: &str, view: &'a str) -> (usize, &'a str) {
    let mut at = sent
        .bytes()
        .zip(view.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    while !view.is_char_boundary(at) || !sent.is_char_boundary(at) {
        at -= 1;
    }
    let mut end = view.len().min(at + MAX_CHUNK);
    while !view.is_char_boundary(end) {
        end -= 1;
    }
    (at, &view[at..end])
}

/// Suite d'un envoi.
pub enum Sent {
    Ok,
    /// Le serveur demande tout le journal.
    Resync,
    /// Serveur trop ancien, ou job clôturé : inutile de continuer.
    Stop,
    Retry,
}

/// Exécute `job` en envoyant son avancement par `send` toutes les secondes.
pub async fn follow<T, S, R>(job: impl Future<Output = T>, mut send: S) -> T
where
    S: FnMut(JobProgress) -> R,
    R: Future<Output = Sent>,
{
    let state = Arc::new(Mutex::new(State::default()));
    let sender = async {
        let mut sent = String::new();
        let mut last = JobProgress::default();
        let mut pause = 1;
        loop {
            tokio::time::sleep(Duration::from_secs(pause)).await;
            pause = 1;
            let (view, mut p) = {
                let s = state.lock().unwrap();
                let mut view = format!("{}{}", s.base, s.tail);
                if view.len() > MAX_LOG {
                    let mut end = MAX_LOG;
                    while !view.is_char_boundary(end) {
                        end -= 1;
                    }
                    view.truncate(end);
                }
                let p = JobProgress {
                    step: s.step,
                    done: s.done,
                    total: s.total,
                    ..Default::default()
                };
                (view, p)
            };
            if view == sent && p == last {
                continue;
            }
            let (at, text) = delta(&sent, &view);
            let known = p.clone();
            (p.at, p.text) = (at, text.to_string());
            let end = at + text.len();
            match send(p).await {
                Sent::Ok => {
                    sent = view[..end].to_string();
                    last = known;
                }
                Sent::Resync => sent.clear(),
                Sent::Stop => std::future::pending::<()>().await,
                Sent::Retry => pause = 5,
            }
        }
    };
    tokio::select! {
        r = LIVE.scope(state.clone(), job) => r,
        () = sender => unreachable!("l'envoi en direct ne se termine jamais"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_difference_is_sent() {
        assert_eq!(delta("", "abc"), (0, "abc"));
        assert_eq!(delta("abc", "abcdef"), (3, "def"));
        // La sortie brute est remplacée par sa version définitive.
        assert_eq!(delta("log\n10 %", "log\nterminé"), (4, "terminé"));
        // Jamais de coupure au milieu d'un caractère (é = C3 A9, è = C3 A8).
        assert_eq!(delta("aé", "aè"), (1, "è"));
        assert_eq!(delta("abc", "a"), (1, ""));
    }

    #[test]
    fn apt_output_gives_step_and_count() {
        let names: Vec<String> = ["libssl3t64", "openssl", "curl"].map(String::from).into();
        let dl = "Get:1 http://d trixie/main amd64 openssl amd64 3.5.4-1 [1,494 kB]\n";
        assert!(!installing(dl));
        let out = format!("{dl}Fetched 4 MB in 1s (4 MB/s)\nUnpacking openssl (3.5.4-1) over (3.5.1-1) ...\nSetting up libssl3t64:amd64 (3.5.4-1) ...\nSetting up openssl (3.5.4-1) ...\nSetting up openssl-provider (1) ...\n");
        assert!(installing(&out));
        assert_eq!(configured(&out, &names), 2);
    }

    #[test]
    fn progress_bars_are_removed() {
        assert_eq!(clean("a\r\n  1%\r 50%\r100%\nfin"), "a\n100%\nfin");
        assert_eq!(clean("x\n##PW_JSON##{}\n"), "x\n");
    }

    /// Le serveur voit le journal avant la fin du job ; après une demande de
    /// resynchronisation (serveur redémarré), il reçoit tout depuis le début.
    #[tokio::test(start_paused = true)]
    async fn log_is_sent_while_the_job_runs() {
        let server = Mutex::new((String::new(), 0));
        let job = async {
            expect(2, vec!["a".into(), "b".into()]);
            step(JobStep::Download);
            sync("$ apt-get\n");
            tail("Get:1 a\n");
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(server.lock().unwrap().0, "$ apt-get\nGet:1 a\n");
            tail("Get:1 a\nSetting up a (1) ...\nProcessing triggers for b\n");
            tokio::time::sleep(Duration::from_secs(4)).await;
            let s = server.lock().unwrap();
            assert_eq!(
                s.0,
                "$ apt-get\nGet:1 a\nSetting up a (1) ...\nProcessing triggers for b\n"
            );
            assert_eq!(s.1, 1);
            "fini"
        };
        let mut n = 0;
        let r = follow(job, |p| {
            n += 1;
            let mut s = server.lock().unwrap();
            let ack = if n == 2 {
                s.0.clear();
                Sent::Resync
            } else {
                assert!(p.at <= s.0.len());
                s.0.truncate(p.at);
                s.0.push_str(&p.text);
                s.1 = p.done;
                Sent::Ok
            };
            std::future::ready(ack)
        })
        .await;
        assert_eq!(r, "fini");
    }
}
