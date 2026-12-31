//! Langue de l'application. Les textes sont écrits en français dans le code et traduits à la
//! sortie (réponses de l'API, notifications, scripts d'installation) : ce qui est déjà en base
//! ou vient d'un agent suit donc aussi la langue choisie. Sans traduction, le français reste.
//!
//! Le journal d'une tâche est rendu tel que l'agent l'a écrit.

use crate::access::{Area, Right};
use crate::state::{ApiError, ApiResult, AppState, Shared};
use crate::web::auth::CurrentUser;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::LazyLock;

const KEY: &str = "language";

/// Code, format des dates et nombres, nom de la langue dans cette langue.
const LANGUAGES: [(&str, &str, &str); 3] = [
    ("fr", "fr-FR", "Français"),
    ("en", "en-GB", "English"),
    ("es", "es-ES", "Español"),
];

static CATALOGS: LazyLock<[Option<Catalog>; 3]> = LazyLock::new(|| {
    [
        None,
        Some(Catalog::parse(include_str!("../lang/en.json"))),
        Some(Catalog::parse(include_str!("../lang/es.json"))),
    ]
});

#[derive(Deserialize)]
struct File {
    ui: Value,
    server: HashMap<String, String>,
    scripts: HashMap<String, String>,
}

struct Catalog {
    ui: Value,
    exact: HashMap<String, String>,
    /// Textes à valeurs : ceux au début fixe d'abord, puis du plus précis au plus vague.
    patterns: Vec<(Vec<String>, String)>,
    /// Morceaux des scripts d'installation, du plus long au plus court.
    scripts: Vec<(String, String)>,
}

impl Catalog {
    fn parse(text: &str) -> Self {
        let f: File = serde_json::from_str(text).expect("fichier de langue");
        let (with, exact): (Vec<_>, Vec<_>) =
            f.server.into_iter().partition(|(k, _)| k.contains("{}"));
        let mut patterns: Vec<(Vec<String>, String)> = with
            .into_iter()
            .map(|(k, v)| (k.split("{}").map(String::from).collect(), v))
            .collect();
        let weight = |p: &[String]| p.iter().map(String::len).sum::<usize>();
        patterns.sort_by_key(|(p, _)| (p[0].is_empty(), std::cmp::Reverse(weight(p)), p.clone()));
        let mut scripts: Vec<(String, String)> = f.scripts.into_iter().collect();
        scripts.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        Self {
            ui: f.ui,
            exact: exact.into_iter().collect(),
            patterns,
            scripts,
        }
    }

    fn tr(&self, text: &str, depth: u8) -> Option<String> {
        if let Some(t) = self.exact.get(text) {
            return Some(t.clone());
        }
        if depth == 0 || text.is_empty() {
            return None;
        }
        let part = |s: &str| self.tr(s, depth - 1).unwrap_or_else(|| s.to_string());
        if text.contains('\n') {
            let lines: Vec<String> = text.split('\n').map(part).collect();
            return Some(lines.join("\n")).filter(|t| t != text);
        }
        let mut listed = false;
        for (literals, translation) in &self.patterns {
            if literals[0].is_empty() && !listed {
                listed = true;
                // Une liste : « / : 1 Gio libres… ; /var : 2 Gio libres… ».
                for (sep, join) in [(" ; ", "; "), (", ", ", ")] {
                    if !text.contains(sep) {
                        continue;
                    }
                    let all: Option<Vec<String>> =
                        text.split(sep).map(|s| self.tr(s, depth - 1)).collect();
                    if let Some(all) = all {
                        return Some(all.join(join));
                    }
                }
            }
            if let Some(values) = captures(literals, text) {
                let mut out = String::with_capacity(translation.len() + text.len());
                let mut rest = translation.as_str();
                while let Some((before, after)) = rest.split_once('{') {
                    out.push_str(before);
                    match after
                        .split_once('}')
                        .and_then(|(n, end)| Some((values.get(n.parse::<usize>().ok()?)?, end)))
                    {
                        Some((v, end)) => {
                            out.push_str(&part(v));
                            rest = end;
                        }
                        None => {
                            out.push('{');
                            rest = after;
                        }
                    }
                }
                out.push_str(rest);
                return Some(out);
            }
        }
        // Un message qui en contient d'autres : « lecture de X: accès refusé », « A ; B ».
        for (sep, join) in [(" ; ", "; "), (" : ", ": "), (": ", ": ")] {
            if let Some((a, b)) = text.split_once(sep) {
                let (ta, tb) = (self.tr(a, depth - 1), self.tr(b, depth - 1));
                if ta.is_some() || tb.is_some() {
                    return Some(format!(
                        "{}{join}{}",
                        ta.as_deref().unwrap_or(a),
                        tb.as_deref().unwrap_or(b)
                    ));
                }
            }
        }
        None
    }
}

/// Valeurs d'un texte entre les parties fixes de son modèle, qui doivent toutes y être.
fn captures<'a>(literals: &[String], text: &'a str) -> Option<Vec<&'a str>> {
    let (first, rest) = literals.split_first()?;
    let (last, middle) = rest.split_last()?;
    let mut left = text.strip_prefix(first.as_str())?;
    left = left.strip_suffix(last.as_str())?;
    let mut out = Vec::with_capacity(literals.len());
    for lit in middle {
        let i = left.find(lit.as_str())?;
        out.push(&left[..i]);
        left = &left[i + lit.len()..];
    }
    out.push(left);
    Some(out)
}

/// Langue en vigueur, gardée en mémoire et en base.
#[derive(Default)]
pub struct Language(AtomicU8);

impl Language {
    fn index(&self) -> usize {
        self.0.load(Ordering::Relaxed) as usize
    }
    fn catalog(&self) -> Option<&'static Catalog> {
        CATALOGS[self.index()].as_ref()
    }
    pub fn code(&self) -> &'static str {
        LANGUAGES[self.index()].0
    }
    fn set(&self, code: &str) -> bool {
        let found = LANGUAGES.iter().position(|(c, ..)| *c == code);
        if let Some(i) = found {
            self.0.store(i as u8, Ordering::Relaxed);
        }
        found.is_some()
    }

    /// Relit le choix enregistré, au démarrage.
    pub async fn load(&self, db: &crate::db::Db) -> sqlx::Result<()> {
        if let Some(code) = crate::db::setting(db, KEY).await? {
            self.set(&code);
        }
        Ok(())
    }

    pub fn tr(&self, text: &str) -> String {
        self.catalog()
            .and_then(|c| c.tr(text, 6))
            .unwrap_or_else(|| text.to_string())
    }

    /// Script d'installation, messages traduits.
    pub fn script(&self, source: &str) -> String {
        let mut out = source.to_string();
        for (fr, text) in self.catalog().iter().flat_map(|c| &c.scripts) {
            out = out.replace(fr, text);
        }
        out
    }

    /// Traduit les champs de texte d'une réponse. Les noms, notes et journaux restent tels quels.
    pub fn json(&self, v: &mut Value) {
        if let Some(c) = self.catalog() {
            walk(c, v, false);
        }
    }
}

/// Champs qui portent un message écrit par Homeostat.
const FIELDS: [&str; 21] = [
    "error",
    "last_error",
    "dir_error",
    "update_error",
    "last_patch_error",
    "last_containers_error",
    "last_check_error",
    "message",
    "text",
    "content",
    "detail",
    "details",
    "what",
    "why",
    "reason",
    "fault",
    "container_faults",
    "disk_alerts",
    "warnings",
    "banned",
    "skipped",
];

fn walk(c: &Catalog, v: &mut Value, ours: bool) {
    match v {
        Value::String(s) if ours => {
            // Une liste enregistrée en texte JSON.
            if s.starts_with('[') {
                if let Ok(mut list @ Value::Array(_)) = serde_json::from_str::<Value>(s) {
                    walk(c, &mut list, true);
                    *s = list.to_string();
                    return;
                }
            }
            if let Some(t) = c.tr(s, 6) {
                *s = t;
            }
        }
        Value::Array(list) => list.iter_mut().for_each(|x| walk(c, x, ours)),
        Value::Object(map) => {
            for (k, x) in map.iter_mut() {
                walk(c, x, FIELDS.contains(&k.as_str()));
            }
        }
        _ => {}
    }
}

/// Traduit les réponses JSON de l'API.
pub async fn translate(State(st): State<Shared>, req: Request, next: Next) -> Response {
    let r = next.run(req).await;
    let json = r
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"application/json"));
    if !json || st.language.catalog().is_none() {
        return r;
    }
    let (mut parts, body) = r.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return ApiError(StatusCode::INTERNAL_SERVER_ERROR, "erreur interne".into())
            .into_response();
    };
    let out = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut v) => {
            st.language.json(&mut v);
            v.to_string().into()
        }
        Err(_) => bytes,
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(out))
}

/// Langue et textes de l'interface, chargés avant elle : la page de connexion en a besoin aussi.
pub async fn script(State(st): State<Shared>) -> impl IntoResponse {
    let i = st.language.index();
    let (code, locale, _) = LANGUAGES[i];
    let ui = st
        .language
        .catalog()
        .map_or_else(|| "{}".into(), |c| c.ui.to_string());
    let all: Vec<_> = LANGUAGES.iter().map(|(c, _, name)| (c, name)).collect();
    let all = serde_json::to_string(&all).unwrap_or_default();
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/javascript; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        format!("globalThis.LANG={{code:\"{code}\",locale:\"{locale}\",all:{all},ui:{ui}}};\n"),
    )
}

#[derive(Deserialize)]
pub struct Choice {
    language: String,
}

/// Change la langue de toute l'application, pour tout le monde.
pub async fn choose(
    State(st): State<Shared>,
    u: CurrentUser,
    Json(c): Json<Choice>,
) -> ApiResult<StatusCode> {
    u.need(Area::Settings, Right::Write)?;
    save(&st, &c.language).await?;
    crate::db::audit(&st.db, &u.username, "settings.language", &c.language, "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn save(st: &AppState, code: &str) -> ApiResult<()> {
    if !LANGUAGES.iter().any(|(c, ..)| *c == code) {
        return Err(ApiError::bad("langue inconnue"));
    }
    crate::db::set_setting(&st.db, KEY, code).await?;
    st.language.set(code);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to(code: &str) -> Language {
        let l = Language::default();
        assert!(l.set(code));
        l
    }

    #[test]
    fn messages_follow_the_language() {
        let en = to("en");
        assert_eq!(en.tr("droits insuffisants"), "insufficient rights");
        assert_eq!(
            en.tr("Patch #7 en échec : dpkg --configure -a a échoué (code 1) : verrou"),
            "Patch #7 failed: dpkg --configure -a failed (code 1): verrou"
        );
        assert_eq!(
            en.tr("srv : mise à jour des conteneurs en échec"),
            "srv: container update failed"
        );
        assert_eq!(
            en.tr("l'agent 0.3.10 n'a pas joint le serveur en 120 s : l'agent 0.3.9 a été remis en place"),
            "agent 0.3.10 did not reach the server within 120 s: agent 0.3.9 was put back"
        );
        assert_eq!(
            en.tr("lecture de /a/b: Permission denied (os error 13)"),
            "reading /a/b: Permission denied (os error 13)"
        );
        assert_eq!(
            to("es").tr("Disque presque plein : / : 1.0 Gio libres sur 20.0 Gio (minimum 2.0 Gio) ; /var : 512 Mio libres sur 9.0 Gio (minimum 2.0 Gio)"),
            "Disco casi lleno: /: 1.0 GiB libres de 20.0 GiB (mínimo 2.0 GiB); /var: 512 MiB libres de 9.0 GiB (mínimo 2.0 GiB)"
        );
        assert_eq!(
            en.tr("désactivée, jeton inchangé"),
            "disabled, token unchanged"
        );
        assert_eq!(
            en.tr("osv.example : liste trop ancienne, datée du 2024-10-04 ; api.example : format inattendu (application/xml)"),
            "osv.example: list too old, dated 2024-10-04; api.example: unexpected format (application/xml)"
        );
        // Inconnu, ou déjà traduit : inchangé. En français : rien ne change.
        for s in [
            "",
            "E: Unable to locate package",
            "insufficient rights",
            "a {0} b",
        ] {
            assert_eq!(en.tr(s), s);
        }
        assert_eq!(to("fr").tr("droits insuffisants"), "droits insuffisants");
        assert!(!Language::default().set("de"));
    }

    #[test]
    fn only_our_fields_are_translated() {
        let mut v = serde_json::json!({
            "name": "introuvable", "output": "introuvable", "error": "introuvable",
            "warnings": "[\"winget introuvable\"]", "checks": [{ "what": "Commande docker" }],
        });
        to("en").json(&mut v);
        assert_eq!(v["name"], "introuvable");
        assert_eq!(v["output"], "introuvable");
        assert_eq!(v["error"], "not found");
        assert_eq!(v["warnings"], "[\"winget not found\"]");
        assert_eq!(v["checks"][0]["what"], "Docker command");
    }

    #[test]
    fn install_scripts_keep_their_commands() {
        for code in ["en", "es"] {
            for source in [crate::scripts::INSTALL_SH, crate::scripts::INSTALL_PS1] {
                let out = to(code).script(source);
                assert_ne!(out, source);
                assert_eq!(out.lines().count(), source.lines().count());
                let count = |s: &str, c: char| s.matches(c).count();
                for c in ['"', '`', '$', '{', '('] {
                    assert_eq!(count(&out, c), count(source, c), "{code} {c}");
                }
            }
        }
    }
}
