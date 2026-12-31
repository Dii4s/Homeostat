//! Listes de failles : ce que le serveur demande, garde et refuse.

use super::App;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Fausses sources : OSV, CISA et MSRC à la même adresse.
#[derive(Clone, Default)]
struct Sources(Arc<Mutex<Inner>>);
#[derive(Default)]
struct Inner {
    calls: Vec<String>,
    /// Âge de la liste Debian, en jours.
    age: i64,
    xml: bool,
}

fn gzip(text: &str) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    e.write_all(text.as_bytes()).unwrap();
    e.finish().unwrap()
}

fn archive() -> Vec<u8> {
    let flaw = |release: &str, fixed: &str| {
        json!({"package": {"name": "openssl", "ecosystem": format!("Debian:{release}")},
               "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]})
    };
    let v = json!({"id": "DEBIAN-CVE-2026-1", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [flaw("12", "3.0.20-1"), flaw("13", "3.5.10-1~deb13u1")]});
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file(
        "DEBIAN-CVE-2026-1.json",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    z.write_all(v.to_string().as_bytes()).unwrap();
    z.finish().unwrap().into_inner()
}

impl Sources {
    async fn start(&self) -> String {
        let me = self.clone();
        let app = Router::new().fallback(move |r: Request| {
            let me = me.clone();
            async move { me.answer(r) }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        url
    }

    fn answer(&self, r: Request) -> Response {
        let mut s = self.0.lock().unwrap();
        let path = r.uri().path().to_string();
        let sent = |k: &str| {
            let v = r.headers().get(k).and_then(|v| v.to_str().ok());
            v.unwrap_or("").to_string()
        };
        let b = Response::builder();
        let date = |days: i64| {
            let t = Utc::now() - Duration::days(days);
            t.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
        };
        let known = sent("if-none-match") == "\"e1\"";
        s.calls
            .push(format!("{path}{}", if known { " 304" } else { "" }));
        if path == "/Debian/all.zip" {
            if known {
                return b.status(304).body(Body::empty()).unwrap();
            }
            return b
                .header("etag", "\"e1\"")
                .header("last-modified", date(s.age))
                .body(Body::from(archive()))
                .unwrap();
        }
        if path == "/kev.json" {
            let v = json!({"dateReleased": Utc::now().to_rfc3339(), "vulnerabilities": [{"cveID": "CVE-2026-1"}]});
            return b
                .header("content-type", "text/plain")
                .body(Body::from(v.to_string()))
                .unwrap();
        }
        // Comme le vrai : du JSON seulement si rien d'autre n'est accepté.
        if s.xml || sent("accept") != "application/json" {
            return b
                .header("content-type", "application/xml; charset=utf-8")
                .body(Body::from("<cvrfdoc/>"))
                .unwrap();
        }
        let v = json!({"Vulnerability": [{"CVE": "CVE-2026-9", "Remediations": [{"Description": {"Value": "5072033"}}]}]});
        b.header("content-type", "application/json; charset=utf-8")
            .header("content-encoding", "gzip")
            .body(Body::from(gzip(&v.to_string())))
            .unwrap()
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap().calls)
    }
}

async fn app(name: &str) -> (App, Sources) {
    let src = Sources::default();
    let url = src.start().await;
    let app = App::with(name, |c| {
        c.integrations.osv_url = url.clone();
        c.integrations.kev_url = format!("{url}/kev.json");
        c.integrations.msrc_url = url;
    })
    .await;
    app.fleet().await;
    app.sql(
        "DELETE FROM hosts WHERE id NOT IN ('a', 'b');
         UPDATE hosts SET status = 'active', os = 'debian', os_name = 'Debian GNU/Linux 13 (trixie)', last_inventory_at = '2026-12-31T00:00:00Z' WHERE id = 'a';
         UPDATE hosts SET status = 'active', os = 'windows', os_name = 'Windows 11 Pro', last_inventory_at = '2026-12-31T00:00:00Z' WHERE id = 'b';",
    )
    .await;
    (app, src)
}

/// Fait passer l'heure du prochain téléchargement et attend sa fin.
async fn round(app: &App) -> Value {
    app.sql("UPDATE settings SET value = json_set(value, '$.next_at', '2020-01-01T00:00:00Z') WHERE key = 'cve_state';")
        .await;
    crate::cve::tick(&app.st).await.unwrap();
    card(app).await
}

async fn card(app: &App) -> Value {
    for _ in 0..200 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        if app.st.cve_lock.try_lock().is_ok() {
            break;
        }
    }
    app.get(&app.admin, "/integrations").await.1["cve"].clone()
}

async fn put(app: &App, b: Value) -> u16 {
    let r = app.call(Some(&app.admin), "PUT", "/integrations/cve", b);
    r.await.0
}

#[tokio::test]
async fn nothing_is_downloaded_until_it_is_asked_for() {
    let (app, src) = app("cve-choix").await;
    let c = round(&app).await;
    assert_eq!(c["enabled"], false);
    assert!(src.calls().is_empty());

    // Activée : téléchargée tout de suite, sans attendre la minute suivante.
    assert_eq!(put(&app, json!({"enabled": true})).await, 204);
    let c = card(&app).await;
    assert_eq!(c["last_error"], Value::Null, "{c}");
    let lists: Vec<(&str, i64)> = c["lists"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["product"].as_str().unwrap(), l["count"].as_i64().unwrap()))
        .collect();
    assert_eq!(lists, [("debian:13", 1), ("windows", 1)]);
    let calls = src.calls();
    assert_eq!(calls.len(), 6, "{calls:?}"); // CISA, Debian, 4 bulletins

    // Tout est récent : seule la petite liste de la CISA est relue.
    round(&app).await;
    assert_eq!(src.calls(), ["/kev.json"]);

    // Le lendemain : la liste Debian est inchangée, un seul bulletin est repris.
    app.sql("UPDATE settings SET value = replace(value, strftime('%Y-%m-%dT', 'now'), strftime('%Y-%m-%dT', 'now', '-1 day')) WHERE key = 'cve_state';")
        .await;
    round(&app).await;
    let calls = src.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(calls[1], "/Debian/all.zip 304");

    assert_eq!(put(&app, json!({"enabled": false})).await, 204);
    assert_eq!(card(&app).await["lists"], json!([]));
    round(&app).await;
    assert!(src.calls().is_empty());
}

#[tokio::test]
async fn an_unusable_list_is_reported_and_not_asked_again_and_again() {
    let (app, src) = app("cve-refus").await;
    src.0.lock().unwrap().xml = true;
    src.0.lock().unwrap().age = 800;
    assert_eq!(put(&app, json!({"enabled": true})).await, 204);
    let c = card(&app).await;
    let e = c["last_error"].as_str().unwrap().to_string();
    assert!(e.contains("liste trop ancienne, datée du "), "{e}");
    assert!(e.contains("format inattendu (application/xml)"), "{e}");
    // Une erreur par source, pas une par bulletin, et rien de périmé n'est montré.
    assert_eq!(e.matches(" ; ").count(), 1, "{e}");
    assert_eq!(c["lists"], json!([]));
    assert_eq!(src.calls().len(), 3);

    // Deux heures plus tard : rien n'est repris, l'erreur reste affichée.
    let c = round(&app).await;
    assert_eq!(c["last_error"], e);
    assert_eq!(src.calls(), ["/kev.json"]);

    // À la demande, tout est relu.
    src.0.lock().unwrap().xml = false;
    src.0.lock().unwrap().age = 0;
    let r = app
        .call(
            Some(&app.admin),
            "POST",
            "/integrations/cve/check",
            json!({}),
        )
        .await;
    assert_eq!(r.0, 202);
    let c = card(&app).await;
    assert_eq!(c["last_error"], Value::Null, "{c}");
    assert_eq!(c["lists"].as_array().unwrap().len(), 2);
}
