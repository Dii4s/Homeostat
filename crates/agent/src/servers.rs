//! Adresses du serveur : le nom d'abord, puis les adresses de secours (une IP en général).
//!
//! Toutes sont également sûres : le client TLS n'accepte que la CA épinglée à l'enrôlement.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Sur une adresse de secours, délai entre deux essais de l'adresse principale.
const RETRY_FIRST: Duration = Duration::from_secs(600);

struct Inner {
    urls: Vec<String>,
    current: usize,
    /// Échecs de suite, toutes adresses confondues.
    failures: usize,
    last_check: Instant,
}

pub struct Servers {
    /// Adresse d'`agent.toml`, toujours gardée en dernier recours.
    own: String,
    inner: Mutex<Inner>,
}

impl Servers {
    pub fn new(own: &str, known: &[String]) -> Self {
        let own = own.trim_end_matches('/').to_string();
        Servers {
            inner: Mutex::new(Inner {
                urls: merge(known, &own),
                current: 0,
                failures: 0,
                last_check: Instant::now(),
            }),
            own,
        }
    }

    pub fn current(&self) -> String {
        let i = self.inner.lock().unwrap();
        i.urls[i.current].clone()
    }

    /// Liste donnée par le serveur (vide : ancien serveur, rien ne change). `true` si elle change.
    pub fn update(&self, list: &[String]) -> bool {
        let mut i = self.inner.lock().unwrap();
        let urls = merge(list, &self.own);
        if list.is_empty() || urls == i.urls {
            return false;
        }
        let now = i.urls[i.current].clone();
        // L'adresse en service le reste ; la principale sera essayée sans attendre.
        i.current = urls.iter().position(|u| *u == now).unwrap_or(0);
        i.urls = urls;
        i.last_check = Instant::now()
            .checked_sub(RETRY_FIRST)
            .unwrap_or(i.last_check);
        true
    }

    pub fn ok(&self) {
        self.inner.lock().unwrap().failures = 0;
    }

    /// `url` ne répond pas : passe à la suivante. `true` si toutes ont été essayées en vain.
    pub fn failed(&self, url: &str) -> bool {
        let mut i = self.inner.lock().unwrap();
        i.failures += 1;
        if i.urls[i.current] == url {
            i.current = (i.current + 1) % i.urls.len();
            i.last_check = Instant::now();
        }
        i.failures.is_multiple_of(i.urls.len())
    }

    /// Adresse principale à réessayer, si l'agent est sur une adresse de secours.
    pub fn first_to_check(&self) -> Option<String> {
        let mut i = self.inner.lock().unwrap();
        if i.current == 0 || i.last_check.elapsed() < RETRY_FIRST {
            return None;
        }
        i.last_check = Instant::now();
        Some(i.urls[0].clone())
    }

    pub fn back_to(&self, url: &str) {
        let mut i = self.inner.lock().unwrap();
        if let Some(n) = i.urls.iter().position(|u| u == url) {
            i.current = n;
        }
    }
}

fn merge(list: &[String], own: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    for u in list.iter().map(String::as_str).chain([own]) {
        let u = u.trim_end_matches('/');
        if (u == own || u.starts_with("https://")) && !v.iter().any(|x| x == u) {
            v.push(u.to_string());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "https://patch.lan:7171";
    const IP: &str = "https://10.0.0.5:7171";

    #[test]
    fn falls_back_to_the_ip_and_returns() {
        let s = Servers::new(NAME, &[]);
        assert!(s.update(&[NAME.into(), IP.into()]));
        assert!(!s.update(&[NAME.into(), IP.into()]));
        assert!(!s.update(&[]));
        assert_eq!(s.current(), NAME);
        // Le nom ne répond plus : l'IP tout de suite, sans attente.
        assert!(!s.failed(NAME));
        assert_eq!(s.current(), IP);
        // Une autre requête en échec sur le nom ne fait pas quitter l'IP.
        s.ok();
        s.failed(NAME);
        assert_eq!(s.current(), IP);
        s.ok();
        // L'IP tombe aussi : tout a été essayé, on attend.
        assert!(!s.failed(IP));
        assert!(s.failed(NAME));
        assert!(s.first_to_check().is_none(), "déjà essayée à l'instant");
        s.inner.lock().unwrap().last_check -= RETRY_FIRST;
        assert_eq!(s.current(), IP);
        assert_eq!(s.first_to_check().as_deref(), Some(NAME));
        assert!(s.first_to_check().is_none());
        s.back_to(NAME);
        assert_eq!(s.current(), NAME);
    }

    #[test]
    fn own_address_is_never_lost() {
        // Enrôlé par l'IP, le serveur annonce son nom : le nom d'abord, l'IP en secours.
        let s = Servers::new("https://10.0.0.5:7171/", &[]);
        s.update(&[NAME.into()]);
        assert_eq!(
            s.current(),
            IP,
            "l'adresse en service reste jusqu'au contrôle du nom"
        );
        assert_eq!(s.first_to_check().as_deref(), Some(NAME));
        let s = Servers::new(IP, &[NAME.into()]);
        assert_eq!(s.current(), NAME);
        s.failed(NAME);
        assert_eq!(s.current(), IP);
        // Jamais de HTTP en clair, même si on le lui demande.
        assert_eq!(merge(&["http://x:1".into()], IP), [IP]);
        assert_eq!(merge(&[NAME.into(), IP.into()], NAME), [NAME, IP]);
    }
}
