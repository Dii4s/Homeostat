//! Journal en direct des jobs en cours, gardé en mémoire : le résultat final de l'agent
//! le remplace en base. Si le job se termine sans résultat (abandonné, délai dépassé),
//! ce qui avait été reçu est conservé comme journal.

use crate::db;
use crate::state::AppState;
use homeostat_common::{JobProgress, JobStep};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;

/// Au-delà, la suite du journal n'est plus montrée en direct.
const MAX_LOG: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct StepAt {
    pub step: JobStep,
    pub at: String,
}

#[derive(Debug, Clone, Default)]
pub struct LiveJob {
    pub text: String,
    /// Change quand le début du journal déjà lu n'est plus valable.
    pub rev: u64,
    pub steps: Vec<StepAt>,
    pub done: usize,
    pub total: usize,
}

/// Suite du journal pour un lecteur qui en a déjà `from` octets de la révision `rev`.
#[derive(Debug, Serialize, PartialEq)]
pub struct Chunk {
    pub rev: u64,
    /// `true` : remplacer ce qui est affiché au lieu d'ajouter.
    pub reset: bool,
    pub next: usize,
    pub text: String,
}

impl LiveJob {
    /// `false` : le début du journal manque, l'agent doit tout renvoyer.
    pub fn apply(&mut self, p: &JobProgress, now: String) -> bool {
        if p.at > self.text.len() || !self.text.is_char_boundary(p.at) {
            return false;
        }
        if p.at < self.text.len() {
            self.text.truncate(p.at);
            self.rev += 1;
        }
        if self.text.len() + p.text.len() <= MAX_LOG {
            self.text.push_str(&p.text);
        }
        if let Some(step) = p.step {
            if self.steps.last().map(|s| s.step) != Some(step) {
                self.steps.push(StepAt { step, at: now });
            }
        }
        (self.done, self.total) = (p.done, p.total);
        true
    }

    pub fn since(&self, rev: u64, from: usize) -> Chunk {
        let ok = rev == self.rev && from <= self.text.len() && self.text.is_char_boundary(from);
        let from = if ok { from } else { 0 };
        Chunk {
            rev: self.rev,
            reset: !ok,
            next: self.text.len(),
            text: self.text[from..].to_string(),
        }
    }
}

#[derive(Default)]
pub struct LiveJobs(Mutex<HashMap<i64, LiveJob>>);

impl LiveJobs {
    pub fn apply(&self, id: i64, p: &JobProgress) -> bool {
        let mut jobs = self.0.lock().unwrap();
        // Rien à montrer tant que l'agent n'a pas renvoyé le début.
        if p.at > 0 && !jobs.contains_key(&id) {
            return false;
        }
        jobs.entry(id).or_default().apply(p, db::now())
    }
    /// Lit un job suivi en direct (`None` : rien reçu, agent antérieur à 0.2.0).
    pub fn read<T>(&self, id: i64, f: impl FnOnce(&LiveJob) -> T) -> Option<T> {
        self.0.lock().unwrap().get(&id).map(f)
    }
    fn ids(&self) -> Vec<i64> {
        self.0.lock().unwrap().keys().copied().collect()
    }
}

/// Oublie les jobs terminés, après avoir enregistré leurs étapes et, faute de résultat
/// de l'agent, le journal déjà reçu.
pub async fn flush(st: &AppState) -> sqlx::Result<()> {
    for id in st.live.ids() {
        let running: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM jobs WHERE id = ? AND status = 'running')",
        )
        .bind(id)
        .fetch_one(&st.db)
        .await?;
        if running {
            continue;
        }
        let Some(l) = st.live.0.lock().unwrap().remove(&id) else {
            continue;
        };
        sqlx::query(
            "UPDATE jobs SET output = CASE WHEN output = '' THEN ? ELSE output END,
             steps = CASE WHEN steps = '[]' THEN ? ELSE steps END WHERE id = ?",
        )
        .bind(&l.text)
        .bind(serde_json::to_string(&l.steps).unwrap_or_else(|_| "[]".into()))
        .bind(id)
        .execute(&st.db)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(at: usize, text: &str, step: JobStep) -> JobProgress {
        JobProgress {
            at,
            text: text.into(),
            step: Some(step),
            done: 1,
            total: 3,
        }
    }

    #[test]
    fn log_grows_and_is_replaced() {
        let mut l = LiveJob::default();
        assert!(l.apply(&p(0, "début\n", JobStep::Refresh), "t0".into()));
        let c = l.since(0, 0);
        assert_eq!((c.text.as_str(), c.reset, c.next), ("début\n", false, 7));
        assert!(l.apply(&p(7, "10 %", JobStep::Download), "t1".into()));
        assert_eq!(l.since(0, 7).text, "10 %");
        // La fin est réécrite : le lecteur repart de zéro.
        assert!(l.apply(&p(7, "fini\n", JobStep::Download), "t2".into()));
        let c = l.since(0, 11);
        assert_eq!(
            (c.text.as_str(), c.reset, c.rev),
            ("début\nfini\n", true, 1)
        );
        assert_eq!(
            l.steps.iter().map(|s| s.at.as_str()).collect::<Vec<_>>(),
            ["t0", "t1"]
        );
        // Serveur redémarré (journal vide) ou coupure dans un caractère : tout redemander.
        assert!(!LiveJob::default().apply(&p(7, "x", JobStep::Install), "t".into()));
        assert!(!l.apply(&p(2, "x", JobStep::Install), "t".into()));
    }
}
