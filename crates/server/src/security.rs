//! Briques de sécurité transverses : limitation des tentatives (anti-bruteforce),
//! adresse cliente derrière un reverse proxy de confiance, politique de mots de passe.

use axum::http::HeaderMap;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Limiteur d'échecs
// ---------------------------------------------------------------------------

struct Entry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// Compte les échecs par clé sur une fenêtre glissante et bloque la clé
/// lorsque le seuil est atteint. En mémoire : remis à zéro au redémarrage.
pub struct Limiter {
    max: u32,
    window: Duration,
    lock: Duration,
    map: Mutex<HashMap<String, Entry>>,
}

impl Limiter {
    pub fn new(max: u32, window: Duration, lock: Duration) -> Self {
        Self {
            max: max.max(1),
            window,
            lock,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// `Some(secondes restantes)` si la clé est bloquée.
    pub fn blocked(&self, key: &str) -> Option<u64> {
        let now = Instant::now();
        let map = self.map.lock().unwrap();
        map.get(key)
            .and_then(|e| e.locked_until)
            .filter(|t| *t > now)
            .map(|t| (t - now).as_secs().max(1))
    }

    /// Enregistre un échec ; renvoie `true` si la clé vient d'être bloquée.
    pub fn fail(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.map.lock().unwrap();
        if map.len() > 50_000 {
            // Protection mémoire : purge des entrées expirées.
            let w = self.window;
            map.retain(|_, e| {
                now.duration_since(e.window_start) < w
                    || e.locked_until.map(|t| t > now).unwrap_or(false)
            });
        }
        let e = map.entry(key.to_string()).or_insert(Entry {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(e.window_start) > self.window {
            e.failures = 0;
            e.window_start = now;
        }
        e.failures += 1;
        if e.failures >= self.max && e.locked_until.map(|t| t <= now).unwrap_or(true) {
            e.locked_until = Some(now + self.lock);
            e.failures = 0;
            e.window_start = now;
            return true;
        }
        false
    }

    pub fn reset(&self, key: &str) {
        self.map.lock().unwrap().remove(key);
    }

    /// Supprime les entrées inutiles (appelé périodiquement).
    pub fn purge(&self) {
        let now = Instant::now();
        let w = self.window;
        self.map.lock().unwrap().retain(|_, e| {
            now.duration_since(e.window_start) < w
                || e.locked_until.map(|t| t > now).unwrap_or(false)
        });
    }
}

/// Limiteurs de l'application.
pub struct Guards {
    /// Échecs par (compte, IP) : seuil `web.login_max_failures`.
    pub login_user_ip: Limiter,
    /// Échecs par IP, tous comptes confondus (seuil ×4).
    pub login_ip: Limiter,
    /// Échecs par compte, toutes IP confondues (attaque distribuée, seuil ×10).
    pub login_user: Limiter,
    /// Codes de double authentification refusés, par compte : le mot de passe est déjà connu.
    pub mfa: Limiter,
    /// Jetons d'enrôlement invalides par IP.
    pub enroll_ip: Limiter,
}

impl Guards {
    pub fn new(max_failures: u32, lockout_minutes: i64) -> Self {
        let window = Duration::from_secs(15 * 60);
        let lock = Duration::from_secs(lockout_minutes.clamp(1, 24 * 60) as u64 * 60);
        let m = max_failures.max(1);
        Self {
            login_user_ip: Limiter::new(m, window, lock),
            login_ip: Limiter::new(m * 4, window, lock),
            login_user: Limiter::new(m * 10, window, lock),
            mfa: Limiter::new(m, window, lock),
            enroll_ip: Limiter::new(10, window, lock),
        }
    }

    pub fn purge(&self) {
        self.login_user_ip.purge();
        self.login_ip.purge();
        self.login_user.purge();
        self.mfa.purge();
        self.enroll_ip.purge();
    }
}

// ---------------------------------------------------------------------------
// Reverse proxies de confiance
// ---------------------------------------------------------------------------

pub struct TrustedProxies(Vec<IpNet>);

impl TrustedProxies {
    pub fn parse(list: &[String]) -> anyhow::Result<Self> {
        let mut v = Vec::new();
        for s in list {
            let s = s.trim();
            let net = match s.parse::<IpNet>() {
                Ok(n) => n,
                Err(_) => IpNet::from(s.parse::<IpAddr>().map_err(|_| {
                    anyhow::anyhow!("web.trusted_proxies : « {s} » n'est ni une IP ni un CIDR")
                })?),
            };
            v.push(net);
        }
        Ok(Self(v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|n| n.contains(&ip))
    }

    /// Adresse réelle du client : celle de la connexion, ou — si la connexion vient
    /// d'un proxy de confiance — la première adresse non fiable de X-Forwarded-For
    /// en partant de la droite.
    pub fn client_ip(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let peer = canonical(peer.ip());
        if !self.contains(peer) {
            return peer;
        }
        let chain: Vec<IpAddr> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical)
            .collect();
        chain
            .into_iter()
            .rev()
            .find(|ip| !self.contains(*ip))
            .unwrap_or(peer)
    }

    /// En-tête X-Forwarded-* utilisable seulement si la connexion vient d'un proxy de confiance.
    pub fn forwarded<'a>(
        &self,
        peer: SocketAddr,
        headers: &'a HeaderMap,
        name: &str,
    ) -> Option<&'a str> {
        if !self.contains(peer.ip()) {
            return None;
        }
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(',').next().unwrap_or(v).trim())
    }
}

/// IPv4 mappée en IPv6 (`::ffff:a.b.c.d`) → IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

// ---------------------------------------------------------------------------
// Mots de passe
// ---------------------------------------------------------------------------

pub const MIN_PASSWORD_LEN: usize = 12;

/// Politique : longueur ≥ 12, ne contient pas l'identifiant, ≥ 5 caractères distincts,
/// pas dans la liste des mots de passe les plus courants.
pub fn password_problem(pw: &str, username: &str) -> Option<String> {
    if pw.chars().count() < MIN_PASSWORD_LEN {
        return Some(format!(
            "le mot de passe doit contenir au moins {MIN_PASSWORD_LEN} caractères"
        ));
    }
    if pw.chars().count() > 256 {
        return Some("mot de passe trop long (256 caractères maximum)".into());
    }
    let lower = pw.to_lowercase();
    let user = username.trim().to_lowercase();
    if user.len() >= 3 && lower.contains(&user) {
        return Some("le mot de passe ne doit pas contenir l'identifiant".into());
    }
    let mut distinct: Vec<char> = pw.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 5 {
        return Some("le mot de passe est trop répétitif".into());
    }
    const COMMON: &[&str] = &[
        "password",
        "motdepasse",
        "azerty",
        "qwerty",
        "123456",
        "admin",
        "homeostat",
        "changeme",
        "changeMoi",
        "welcome",
        "letmein",
        "bonjour",
        "soleil",
    ];
    let stripped: String = lower.chars().filter(|c| c.is_alphabetic()).collect();
    if COMMON.iter().any(|c| {
        stripped == c.to_lowercase() || lower.starts_with(&c.to_lowercase()) && lower.len() < 16
    }) {
        return Some("mot de passe trop courant".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_blocks_after_threshold() {
        let l = Limiter::new(3, Duration::from_secs(60), Duration::from_secs(60));
        assert!(!l.fail("a"));
        assert!(!l.fail("a"));
        assert!(l.blocked("a").is_none());
        assert!(l.fail("a"));
        assert!(l.blocked("a").is_some());
        assert!(l.blocked("b").is_none());
        l.reset("a");
        assert!(l.blocked("a").is_none());
    }

    #[test]
    fn forwarded_only_from_trusted() {
        let t = TrustedProxies::parse(&["10.0.0.0/8".into(), "192.168.1.5".into()]).unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.9, 10.1.1.1".parse().unwrap());
        // Connexion directe d'un client non fiable : XFF ignoré.
        let direct: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        assert_eq!(
            t.client_ip(direct, &h),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        // Via proxy de confiance : première IP non fiable en partant de la droite.
        let proxy: SocketAddr = "10.2.2.2:5000".parse().unwrap();
        assert_eq!(
            t.client_ip(proxy, &h),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let mapped: SocketAddr = "[::ffff:192.168.1.5]:443".parse().unwrap();
        assert!(t.contains(mapped.ip()));
        assert!(TrustedProxies::parse(&["nope".into()]).is_err());
    }

    #[test]
    fn password_policy() {
        assert!(password_problem("court", "bob").is_some());
        assert!(password_problem("aaaaaaaaaaaaaaa", "bob").is_some());
        assert!(password_problem("alice-est-la-2026", "alice").is_some());
        assert!(password_problem("Password2026!", "bob").is_some());
        assert!(password_problem("Cheval-Agrafe-Pile-42", "bob").is_none());
    }
}
