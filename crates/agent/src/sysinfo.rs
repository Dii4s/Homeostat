//! Informations système communes + exécution de commandes.

use anyhow::{Context, Result};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

pub fn ip_addresses() -> Vec<String> {
    if_addrs::get_if_addrs()
        .map(|v| {
            v.into_iter()
                .filter(|i| !i.is_loopback())
                .map(|i| i.ip())
                .filter(|ip| !matches!(ip, std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80))
                .map(|ip| ip.to_string())
                .collect()
        })
        .unwrap_or_default()
}

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    pub fn combined(&self) -> String {
        let mut s = self.stdout.clone();
        if !self.stderr.trim().is_empty() {
            if !s.ends_with('\n') && !s.is_empty() {
                s.push('\n');
            }
            s.push_str(&self.stderr);
        }
        s
    }
}

/// Exécute une commande avec délai maximal, sans fenêtre sous Windows.
pub async fn run(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output> {
    exec(program, args, envs, timeout, false).await
}

/// Comme [`run`], en montrant la sortie standard dans le journal en direct du job.
pub async fn run_live(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output> {
    exec(program, args, envs, timeout, true).await
}

async fn exec(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
    live: bool,
) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    tracing::debug!(program, ?args, "exécution");
    let mut child = cmd
        .spawn()
        .with_context(|| format!("lancement de {program}"))?;
    let (mut so, mut se) = (child.stdout.take(), child.stderr.take());
    let (mut stdout, mut stderr) = (vec![], vec![]);
    let work = async {
        tokio::try_join!(
            read_all(so.as_mut(), &mut stdout, live),
            read_all(se.as_mut(), &mut stderr, false),
        )?;
        child.wait().await
    };
    let status = tokio::time::timeout(timeout, work)
        .await
        .with_context(|| format!("{program}: délai de {}s dépassé", timeout.as_secs()))??;
    Ok(Output {
        code: status.code().unwrap_or(-1),
        stdout: decode(&stdout),
        stderr: decode(&stderr),
    })
}

/// Lit un flux jusqu'à la fin ; `live` : la montre au fur et à mesure dans le journal en direct.
async fn read_all<R: AsyncRead + Unpin>(
    r: Option<&mut R>,
    buf: &mut Vec<u8>,
    live: bool,
) -> std::io::Result<()> {
    let Some(r) = r else { return Ok(()) };
    let mut shown = std::time::Instant::now();
    while r.read_buf(buf).await? > 0 {
        if live && shown.elapsed() > Duration::from_millis(500) {
            crate::live::tail(&decode(buf));
            shown = std::time::Instant::now();
        }
    }
    Ok(())
}

/// Décodage tolérant (UTF-8, sinon UTF-16LE produit par certains outils Windows).
fn decode(b: &[u8]) -> String {
    if b.len() >= 2
        && b.len().is_multiple_of(2)
        && b.iter().skip(1).step_by(2).take(64).all(|&x| x == 0)
        && b.iter().step_by(2).take(64).any(|&x| x != 0)
    {
        let u: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u);
    }
    String::from_utf8_lossy(b).into_owned()
}

/// Comparaison « naturelle » de versions (suffisante pour trier des noyaux).
pub fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(s: &str) -> Vec<Result<u64, String>> {
        let mut v = vec![];
        let mut cur = String::new();
        let mut digit = None;
        for c in s.chars() {
            let d = c.is_ascii_digit();
            if digit.is_some() && digit != Some(d) {
                v.push(if digit == Some(true) {
                    Ok(cur.parse().unwrap_or(0))
                } else {
                    Err(cur.clone())
                });
                cur.clear();
            }
            digit = Some(d);
            cur.push(c);
        }
        if !cur.is_empty() {
            v.push(if digit == Some(true) {
                Ok(cur.parse().unwrap_or(0))
            } else {
                Err(cur)
            });
        }
        v
    }
    let (pa, pb) = (parts(a), parts(b));
    for (x, y) in pa.iter().zip(pb.iter()) {
        let o = match (x, y) {
            (Ok(x), Ok(y)) => x.cmp(y),
            (Err(x), Err(y)) => x.cmp(y),
            (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
            (Err(_), Ok(_)) => std::cmp::Ordering::Less,
        };
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    pa.len().cmp(&pb.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn natural() {
        assert_eq!(
            natural_cmp("6.12.10-amd64", "6.12.9-amd64"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            natural_cmp("6.1.0-18", "6.1.0-18"),
            std::cmp::Ordering::Equal
        );
    }
}
