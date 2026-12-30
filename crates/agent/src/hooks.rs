//! Scripts lancés avant et après un patch, et vérification des services.

use crate::config::Paths;
use crate::{live, sysinfo};
use homeostat_common::ServiceCheck;
use std::time::Duration;

const SCRIPT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Un service met parfois du temps à démarrer : essais répétés avant de le dire en panne.
const TRIES: u32 = 12;
const PAUSE: Duration = Duration::from_secs(10);

pub const BEFORE: &str = "before";
pub const AFTER: &str = "after";

fn label(stage: &str) -> &'static str {
    if stage == BEFORE {
        "script avant patch"
    } else {
        "script après patch"
    }
}

fn verdict(
    stage: &str,
    out: anyhow::Result<sysinfo::Output>,
    log: &mut String,
) -> Result<(), String> {
    let r = match out {
        Ok(o) => {
            let text = o.combined();
            log.push_str(&text);
            if !text.is_empty() && !text.ends_with('\n') {
                log.push('\n');
            }
            if o.ok() {
                log.push_str("Script terminé.\n");
                Ok(())
            } else {
                Err(format!("{} en échec (code {})", label(stage), o.code))
            }
        }
        Err(e) => Err(format!("{} en échec : {e:#}", label(stage))),
    };
    live::sync(log);
    r
}

/// Lance un script et ajoute sa sortie au journal. `result` : issue du patch, pour le script
/// lancé après (`success`, `failed`, ou `cancelled` si le script d'avant l'a empêché).
pub async fn run(
    paths: &Paths,
    job: i64,
    stage: &str,
    result: &str,
    body: &str,
    log: &mut String,
) -> Result<(), String> {
    if body.trim().is_empty() {
        return Ok(());
    }
    log.push_str(&format!("\n== {} ==\n", label(stage)));
    live::sync(log);
    let id = job.to_string();
    let envs = [
        ("HOMEOSTAT_STAGE", stage),
        ("HOMEOSTAT_RESULT", result),
        ("HOMEOSTAT_JOB", id.as_str()),
    ];
    let out = execute(paths, job, stage, body, &envs).await;
    verdict(stage, out, log)
}

/// Script resté en route pendant un arrêt de l'agent : attend sa fin. `None` : rien à reprendre.
#[allow(unused_variables, clippy::ptr_arg)]
pub async fn finish(
    paths: &Paths,
    job: i64,
    stage: &str,
    log: &mut String,
) -> Option<Result<(), String>> {
    #[cfg(windows)]
    {
        None
    }
    #[cfg(not(windows))]
    {
        let ctx = crate::linux::UnitCtx::new(job, stage, &paths.tmp());
        let out = crate::linux::finish_detached(&ctx, SCRIPT_TIMEOUT).await?;
        log.push_str(&format!("\n== {} ==\n", label(stage)));
        Some(verdict(stage, Ok(out), log))
    }
}

#[cfg(not(windows))]
async fn execute(
    paths: &Paths,
    job: i64,
    stage: &str,
    body: &str,
    envs: &[(&str, &str)],
) -> anyhow::Result<sysinfo::Output> {
    use crate::linux::{run_detached, stop_unit, UnitCtx, APT_ENV};
    let dir = paths.tmp();
    std::fs::create_dir_all(&dir)?;
    let ctx = UnitCtx::new(job, stage, &dir);
    let file = script_file(&ctx);
    crate::config::write_private(&file, body.as_bytes())?;
    let envs: Vec<(&str, &str)> = APT_ENV.iter().chain(envs).copied().collect();
    let path = file.to_string_lossy();
    let out = run_detached(&ctx, &envs, "/bin/bash", &[&path], SCRIPT_TIMEOUT).await;
    if out.is_err() {
        // Délai dépassé : l'unité tourne encore.
        stop_unit(&ctx).await;
    }
    let _ = std::fs::remove_file(&file);
    out
}

#[cfg(not(windows))]
pub fn script_file(ctx: &crate::linux::UnitCtx) -> std::path::PathBuf {
    ctx.dir.join(format!("{}.sh", ctx.unit))
}

#[cfg(windows)]
async fn execute(
    paths: &Paths,
    job: i64,
    stage: &str,
    body: &str,
    envs: &[(&str, &str)],
) -> anyhow::Result<sysinfo::Output> {
    crate::windows::run_file(paths, &format!("{stage}-{job}"), body, envs, SCRIPT_TIMEOUT).await
}

// ---------------------------------------------------------------------------
// Vérification des services
// ---------------------------------------------------------------------------

async fn service_up(name: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::windows::service_running(name)
    }
    #[cfg(not(windows))]
    {
        let out = sysinfo::run(
            "systemctl",
            &["is-active", "--", name],
            crate::linux::APT_ENV,
            Duration::from_secs(30),
        )
        .await
        .map_err(|e| format!("{e:#}"))?;
        if out.ok() {
            return Ok(());
        }
        let state = out.stdout.trim();
        Err(match state {
            "" | "unknown" => "service introuvable".into(),
            s => format!("service non démarré ({s})"),
        })
    }
}

async fn port_open(port: u16) -> Result<(), String> {
    let mut hosts = vec!["127.0.0.1".to_string(), "::1".into()];
    // Un service peut n'écouter que sur l'adresse du réseau.
    hosts.extend(sysinfo::ip_addresses());
    for h in hosts {
        let Ok(ip) = h.parse::<std::net::IpAddr>() else {
            continue;
        };
        let c = tokio::net::TcpStream::connect((ip, port));
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), c).await {
            return Ok(());
        }
    }
    Err("port fermé".into())
}

async fn page_up(url: &str) -> Result<(), String> {
    // Un certificat auto-signé est courant sur un service interne : seule la réponse compte.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    match client.get(url).send().await {
        Ok(r) if r.status().as_u16() < 400 => Ok(()),
        Ok(r) => Err(format!("la page répond {}", r.status().as_u16())),
        Err(e) if e.is_timeout() => Err("la page ne répond pas à temps".into()),
        Err(_) => Err("la page ne répond pas".into()),
    }
}

async fn check(c: &ServiceCheck) -> Result<(), String> {
    match c {
        ServiceCheck::Service { name } => service_up(name).await,
        ServiceCheck::Port { port } => port_open(*port).await,
        ServiceCheck::Web { url } => page_up(url).await,
    }
}

/// (ce qui répond, ce qui ne répond pas). Une panne n'est retenue qu'après plusieurs essais.
pub async fn check_all(checks: &[ServiceCheck], log: &mut String) -> (Vec<String>, Vec<String>) {
    check_with(checks, TRIES, PAUSE, log).await
}

async fn check_with(
    checks: &[ServiceCheck],
    tries: u32,
    pause: Duration,
    log: &mut String,
) -> (Vec<String>, Vec<String>) {
    let mut left: Vec<(&ServiceCheck, String)> =
        checks.iter().map(|c| (c, String::new())).collect();
    let mut good = vec![];
    for n in 1..=tries {
        let mut still = vec![];
        for (c, _) in left {
            match check(c).await {
                Ok(()) => {
                    log.push_str(&format!("  ✓ {c}\n"));
                    good.push(c.to_string());
                }
                Err(why) => still.push((c, why)),
            }
        }
        left = still;
        live::sync(log);
        if left.is_empty() {
            break;
        }
        if n < tries {
            if n == 1 {
                log.push_str(&format!(
                    "{} vérification(s) en attente, nouveaux essais pendant 2 minutes…\n",
                    left.len()
                ));
                live::sync(log);
            }
            tokio::time::sleep(pause).await;
        }
    }
    let bad: Vec<String> = left.iter().map(|(c, why)| format!("{c} : {why}")).collect();
    for b in &bad {
        log.push_str(&format!("  ✗ {b}\n"));
    }
    (good, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(name: &str) -> (Paths, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("homeostat-hooks-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        (
            Paths {
                config: d.join("agent.toml"),
                data: d.clone(),
                logs: d.join("logs"),
            },
            d,
        )
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn a_script_reports_its_output_and_its_code() {
        let (p, d) = paths("script");
        let mut log = String::new();
        let ok = run(
            &p,
            7,
            AFTER,
            "failed",
            "echo \"étape $HOMEOSTAT_STAGE, patch $HOMEOSTAT_RESULT, tâche $HOMEOSTAT_JOB\"\n",
            &mut log,
        )
        .await;
        assert_eq!(ok, Ok(()));
        assert!(
            log.contains("étape after, patch failed, tâche 7\nScript terminé."),
            "{log}"
        );
        let e = run(&p, 7, BEFORE, "", "echo raté >&2; exit 3", &mut log).await;
        assert_eq!(e, Err("script avant patch en échec (code 3)".into()));
        assert!(log.contains("raté"), "{log}");
        // Le script ne reste pas sur le disque.
        assert_eq!(std::fs::read_dir(p.tmp()).unwrap().count(), 0);
        // Rien à lancer : rien dans le journal.
        let before = log.clone();
        assert_eq!(run(&p, 7, AFTER, "", " \n", &mut log).await, Ok(()));
        assert_eq!(log, before);
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn ports_and_pages_are_checked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let code = if b[..n].starts_with(b"GET /ok ") {
                        "200 OK"
                    } else {
                        "503 Service Unavailable"
                    };
                    let _ = s
                        .write_all(
                            format!(
                                "HTTP/1.1 {code}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        // Un port libre, donc fermé.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let page = |p: &str| ServiceCheck::Web {
            url: format!("http://127.0.0.1:{port}/{p}"),
        };
        let checks = [
            ServiceCheck::Port { port },
            ServiceCheck::Port { port: closed },
            page("ok"),
            page("panne"),
        ];
        let mut log = String::new();
        let (good, bad) = check_with(&checks, 2, Duration::from_millis(10), &mut log).await;
        assert_eq!(
            good,
            [
                format!("port {port}"),
                format!("page http://127.0.0.1:{port}/ok")
            ]
        );
        assert_eq!(
            bad,
            [
                format!("port {closed} : port fermé"),
                format!("page http://127.0.0.1:{port}/panne : la page répond 503")
            ]
        );
    }
}
