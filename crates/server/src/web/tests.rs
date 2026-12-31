//! Essais des vraies routes : qui voit quoi, qui peut faire quoi, double authentification.

mod busy;
mod cves;
mod fleet;
mod hooks;
mod portainer;

use super::{auth, mfa};
use crate::config::Config;
use crate::db;
use crate::state::{AppState, Shared};
use crate::tlsserve::ClientAddr;
use axum::body::Body;
use axum::http::Request;
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;

struct App {
    st: Shared,
    router: Router,
    admin: Who,
}

#[derive(Clone)]
struct Who {
    id: i64,
    cookie: String,
    csrf: String,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.st.cfg.server.data_dir);
    }
}

const PW: &str = "Correct-horse-9";

impl App {
    async fn new(name: &str) -> App {
        Self::with(name, |_| ()).await
    }

    async fn with(name: &str, set: impl FnOnce(&mut Config)) -> App {
        let dir = std::env::temp_dir().join(format!("homeostat-web-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.clone();
        cfg.server.public_host = "patch.lan".into();
        // Une connexion vérifie la version publiée : jamais le vrai GitHub depuis un test.
        cfg.integrations.github_api = "http://127.0.0.1:9".into();
        cfg.integrations.osv_url = "http://127.0.0.1:9".into();
        cfg.integrations.kev_url = "http://127.0.0.1:9".into();
        cfg.integrations.msrc_url = "http://127.0.0.1:9".into();
        set(&mut cfg);
        let _ = crate::pki::ring_provider().install_default();
        let pki = crate::pki::Pki::load_or_create(&cfg.pki_dir(), &crate::sans(&cfg)).unwrap();
        let db = crate::db::connect(&cfg.db_path()).await.unwrap();
        let st = AppState::new(cfg, dir.join("server.toml"), db, pki).unwrap();
        let router = super::router(st.clone());
        let nobody = Who {
            id: 0,
            cookie: String::new(),
            csrf: String::new(),
        };
        let mut app = App {
            st,
            router,
            admin: nobody,
        };
        app.admin = app.user("chef", "admin", &[]).await;
        app
    }

    async fn sql(&self, q: &'static str) {
        sqlx::raw_sql(q).execute(&self.st.db).await.unwrap();
    }

    async fn session(&self, id: i64) -> Who {
        let (token, csrf) = auth::create_session(&self.st, id).await.unwrap();
        Who {
            id,
            cookie: format!("{}={token}", auth::session_cookie_name(&self.st)),
            csrf,
        }
    }

    async fn user(&self, name: &str, role: &str, groups: &[i64]) -> Who {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO users (username, password_hash, role) VALUES (?,?,?) RETURNING id",
        )
        .bind(name)
        .bind(auth::hash_password(PW).unwrap())
        .bind(role)
        .fetch_one(&self.st.db)
        .await
        .unwrap();
        for g in groups {
            sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES (?,?)")
                .bind(g)
                .bind(id)
                .execute(&self.st.db)
                .await
                .unwrap();
        }
        self.session(id).await
    }

    async fn call(&self, who: Option<&Who>, method: &str, path: &str, body: Value) -> (u16, Value) {
        let mut r = Request::builder()
            .method(method)
            .uri(format!("/api{path}"))
            .header("content-type", "application/json");
        if let Some(w) = who {
            r = r
                .header("cookie", &w.cookie)
                .header("x-csrf-token", &w.csrf);
        }
        let mut r = r.body(Body::from(body.to_string())).unwrap();
        r.extensions_mut()
            .insert(ClientAddr("192.0.2.7:5000".parse().unwrap()));
        let resp = self.router.clone().oneshot(r).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 10 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    async fn bearer(&self, path: &str, token: &str) -> (u16, Value) {
        let mut r = Request::builder()
            .uri(format!("/api{path}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        r.extensions_mut()
            .insert(ClientAddr("192.0.2.7:5000".parse().unwrap()));
        let resp = self.router.clone().oneshot(r).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 10 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    async fn get(&self, who: &Who, path: &str) -> (u16, Value) {
        self.call(Some(who), "GET", path, Value::Null).await
    }

    /// Deux groupes de hosts, trois hosts (le dernier sans groupe), des jobs et des alertes.
    async fn fleet(&self) {
        self.sql(
            "INSERT INTO groups (id, name) VALUES (1,'prod'), (2,'labo');
             INSERT INTO hosts (id, name, os, group_id, status) VALUES
               ('a','srv-a','debian',1,'active'), ('b','srv-b','debian',2,'active'), ('c','srv-c','debian',NULL,'active');
             INSERT INTO packages (host_id, name, version, source) VALUES ('a','nginx','1','apt'), ('b','secret-b','1','apt');
             INSERT INTO jobs (id, host_id, kind, params, trigger, status, created_at, finished_at) VALUES
               (1,'a','upgrade','{}','manual','success','2026-01-01T00:00:00Z',strftime('%Y-%m-%dT%H:%M:%SZ','now')),
               (2,'b','upgrade','{}','manual','failed','2026-01-01T00:00:00Z',strftime('%Y-%m-%dT%H:%M:%SZ','now')),
               (3,'a','containers','{}','manual','failed','2026-01-01T00:00:00Z',strftime('%Y-%m-%dT%H:%M:%SZ','now')),
               (4,'b','upgrade','{}','manual','queued','2026-01-01T00:00:00Z',NULL);
             INSERT INTO portainers (id, name, url, secret, host_id, env_id) VALUES (1,'secret-b','https://192.0.2.1','','b',1);
             INSERT INTO portainer_stacks (portainer_id, stack_id, name, status) VALUES (1,1,'secret-b',1);
             INSERT INTO alerts (id, host_id, kind, severity, key, message, opened_at) VALUES
               (1,'a','offline','warning','k','A','2026-01-01T00:00:00Z'), (2,'b','offline','critical','k','B','2026-01-01T00:00:00Z');",
        )
        .await;
    }

    async fn group(&self, rights: Value, hosts: &[i64]) -> i64 {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_groups")
            .fetch_one(&self.st.db)
            .await
            .unwrap();
        let (s, v) = self
            .call(
                Some(&self.admin),
                "POST",
                "/user-groups",
                json!({"name": format!("g{n}"), "rights": rights, "host_groups": hosts, "all_hosts": hosts.is_empty()}),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v["id"].as_i64().unwrap()
    }
}

fn names(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|h| h["name"].as_str().unwrap())
        .collect()
}

/// Toutes les routes protégées. `{…}` : valeurs du parc d'essai.
const ROUTES: &[(&str, &str)] = &[
    ("GET", "/dashboard"),
    ("GET", "/hosts"),
    ("POST", "/hosts"),
    ("POST", "/hosts/bulk"),
    ("POST", "/hosts/group"),
    ("POST", "/hosts/b/units"),
    ("POST", "/hosts/b/maintenance"),
    ("GET", "/hosts/b"),
    ("PATCH", "/hosts/b"),
    ("DELETE", "/hosts/b"),
    ("POST", "/hosts/b/token"),
    ("GET", "/hosts/b/packages"),
    ("GET", "/hosts/b/updates"),
    ("GET", "/hosts/b/containers"),
    ("POST", "/hosts/b/actions"),
    ("GET", "/hosts/b/bans"),
    ("POST", "/hosts/b/bans"),
    ("DELETE", "/hosts/b/bans/1"),
    ("GET", "/groups"),
    ("POST", "/groups"),
    ("PUT", "/groups/2"),
    ("DELETE", "/groups/2"),
    ("GET", "/policies"),
    ("GET", "/policies/host/b"),
    ("PUT", "/policies/host/b"),
    ("DELETE", "/policies/group/2"),
    ("GET", "/jobs"),
    ("GET", "/jobs/2"),
    ("POST", "/jobs/4/cancel"),
    ("GET", "/jobs/2/live"),
    ("GET", "/summary"),
    ("GET", "/version"),
    ("PUT", "/version"),
    ("POST", "/version/check"),
    ("GET", "/search?q=srv"),
    ("GET", "/alerts"),
    ("POST", "/alerts/2/resolve"),
    ("GET", "/software"),
    ("GET", "/audit"),
    ("GET", "/logs"),
    ("GET", "/settings"),
    ("GET", "/contacts"),
    ("POST", "/contacts"),
    ("POST", "/contacts/test"),
    ("GET", "/contacts/weekly"),
    ("PUT", "/contacts/weekly"),
    ("POST", "/contacts/weekly/run"),
    ("PUT", "/contacts/1"),
    ("DELETE", "/contacts/1"),
    ("POST", "/monitoring/token"),
    ("DELETE", "/monitoring/token"),
    ("POST", "/homepage/token"),
    ("DELETE", "/homepage/token"),
    ("GET", "/integrations"),
    ("POST", "/integrations/portainer"),
    ("POST", "/integrations/portainer/test"),
    ("PUT", "/integrations/portainer/1"),
    ("DELETE", "/integrations/portainer/1"),
    ("POST", "/integrations/portainer/1/enable"),
    ("GET", "/hosts/b/portainer"),
    ("POST", "/portainer/1/check"),
    ("POST", "/portainer/1/update"),
    ("PATCH", "/portainer/1/stacks/1"),
    ("PUT", "/integrations/github"),
    ("POST", "/integrations/github/test"),
    ("POST", "/integrations/github/check"),
    ("POST", "/integrations/github/projects"),
    ("PUT", "/integrations/github/projects/1"),
    ("DELETE", "/integrations/github/projects/1"),
    ("POST", "/integrations/github/projects/1/ignore"),
    ("GET", "/releases"),
    ("GET", "/users"),
    ("POST", "/users"),
    ("PATCH", "/users/1"),
    ("DELETE", "/users/1"),
    ("DELETE", "/users/1/mfa"),
    ("GET", "/user-groups"),
    ("POST", "/user-groups"),
    ("PUT", "/user-groups/1"),
    ("DELETE", "/user-groups/1"),
    ("PUT", "/settings/language"),
    ("PUT", "/settings/mfa"),
    ("PUT", "/settings/addresses"),
    ("GET", "/backups"),
    ("PUT", "/backups/config"),
    ("POST", "/backups/run"),
    ("GET", "/backups/files/homeostat-x-20260101-020000.hbk"),
    ("DELETE", "/backups/files/homeostat-x-20260101-020000.hbk"),
    ("POST", "/backups/open"),
    ("POST", "/backups/import"),
    ("POST", "/backups/restore"),
    ("DELETE", "/backups/restore"),
    ("GET", "/me/mfa"),
    ("POST", "/me/mfa/setup"),
    ("POST", "/me/mfa/enable"),
    ("POST", "/me/mfa/disable"),
    ("POST", "/me/mfa/codes"),
    ("GET", "/monitoring/templates/zabbix-7.0.yaml"),
];

/// Un corps acceptable pour chaque route : seul le contrôle des droits doit la refuser.
fn body(method: &str, path: &str) -> Value {
    match (method, path) {
        ("POST", "/hosts") => json!({"name": "neuf", "os": "debian", "group_id": 2}),
        ("POST", "/hosts/bulk") => json!({"action": "scan", "host_ids": ["b"]}),
        ("POST", "/hosts/group") => json!({"host_ids": ["b"], "group_id": 2}),
        ("POST", "/hosts/b/units") => json!({"unit": "x.service", "ignored": true}),
        ("PATCH", "/hosts/b") => json!({"notes": "x"}),
        ("POST", "/hosts/b/maintenance") => json!({"until": null}),
        ("PUT", "/contacts/weekly") => {
            json!({"day": 1, "time": "08:00", "timezone": "Europe/Paris"})
        }
        ("POST", "/hosts/b/actions") => json!({"action": "scan"}),
        ("POST", "/hosts/b/bans") => json!({"pattern": "nginx"}),
        ("PUT", "/policies/host/b") => json!({"mode": "instant"}),
        ("POST" | "PUT", "/contacts" | "/contacts/test" | "/contacts/1") => {
            json!({"name": "x", "target": {"kind": "ntfy", "url": "https://192.0.2.1", "topic": "x"}})
        }
        ("POST" | "PUT", "/groups" | "/groups/2") => json!({"name": "g", "description": ""}),
        ("PATCH", "/users/1") => json!({"password": "Nouveau-secret-42"}),
        ("POST", "/users") => {
            json!({"username": "x", "password": "Nouveau-secret-42", "role": "admin"})
        }
        ("PUT", "/version") => json!({"automatic": false}),
        ("PUT", "/settings/language") => json!({"language": "en"}),
        ("PUT", "/settings/mfa") => json!({"required": "all"}),
        ("PUT", "/settings/addresses") => json!({"fallbacks": []}),
        ("POST" | "PUT", "/user-groups" | "/user-groups/1") => {
            json!({"name": "pirate", "rights": {"users": "write"}, "all_hosts": true})
        }
        ("PUT", "/backups/config") => {
            json!({"enabled": false, "time": "02:00", "timezone": "Europe/Paris", "dir": null, "keep": 3})
        }
        ("POST" | "PUT", "/integrations/github/projects" | "/integrations/github/projects/1") => {
            json!({"repo": "a/b", "packages": ["b"]})
        }
        ("POST" | "PUT", "/integrations/portainer" | "/integrations/portainer/1") => {
            json!({"name": "x", "url": "https://192.0.2.1", "key": "x", "host_id": "b", "env_id": 1})
        }
        ("POST", "/integrations/portainer/test") => json!({"url": "https://192.0.2.1", "key": "x"}),
        ("POST", "/integrations/portainer/1/enable") => json!({"enabled": true}),
        ("POST", "/portainer/1/update") => json!({"stacks": [1]}),
        ("POST", "/backups/open") => json!({"password": "x"}),
        ("POST", "/backups/restore") => json!({"id": "x"}),
        _ => json!({}),
    }
}

/// Un corps mal formé est refusé (4xx) avant le contrôle des droits : sans danger, mais ce
/// n'est pas ce qu'on teste, d'où les corps ci-dessus.
const REFUSED: [u16; 4] = [401, 403, 404, 422];

#[tokio::test]
async fn nothing_answers_without_a_session() {
    let app = App::new("anonyme").await;
    app.fleet().await;
    for (m, p) in ROUTES {
        let (s, v) = app.call(None, m, p, body(m, p)).await;
        assert_eq!(s, 401, "{m} {p} : {v}");
    }
    for p in ["/monitoring", "/homepage"] {
        assert_eq!(app.call(None, "GET", p, json!({})).await.0, 401, "{p}");
    }
}

/// Un compte sans aucun droit n'obtient rien, et ne change rien.
#[tokio::test]
async fn an_account_without_rights_sees_nothing() {
    let app = App::new("rien").await;
    app.fleet().await;
    let u = app.user("vide", "custom", &[]).await;
    // Listes ouvertes à tous, mais vides pour lui.
    let open = [
        "/dashboard",
        "/hosts",
        "/hosts/bulk",
        "/groups",
        "/jobs",
        "/summary",
        "/version",
        "/search?q=srv",
        "/alerts",
        "/software",
        "/settings",
        "/releases",
        "/me/mfa",
    ];
    for (m, p) in ROUTES {
        let (s, v) = app.call(Some(&u), m, p, body(m, p)).await;
        if open.contains(p) && *m == "GET" || ["/hosts/bulk", "/version/check"].contains(p) {
            assert_eq!(s, 200, "{m} {p}");
            let text = v.to_string();
            assert!(
                !text.contains("srv-") && !text.contains("secret-b"),
                "{m} {p} : {text}"
            );
        } else if !p.starts_with("/me/") {
            assert!(REFUSED.contains(&s), "{m} {p} : {s} {v}");
            assert_ne!(s, 422, "{m} {p} : corps d'essai à revoir : {v}");
        }
    }
    let (_, s) = app.get(&u, "/summary").await;
    assert_eq!(
        (
            s["hosts"].as_i64(),
            s["groups"].as_i64(),
            s["alerts"].as_i64()
        ),
        (Some(0), Some(0), Some(0))
    );
    let (_, s) = app.get(&u, "/settings").await;
    assert!(s["version"].is_string() && s.get("auth").is_none() && s.get("agents").is_none());
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
        .fetch_one(&app.st.db)
        .await
        .unwrap();
    assert_eq!(n, 3);
}

/// Droits limités au groupe 1 : tout ce qui touche au groupe 2 est invisible.
#[tokio::test]
async fn rights_stop_at_the_group() {
    let app = App::new("groupe").await;
    app.fleet().await;
    let g = app
        .group(json!({"hosts": "write", "patches": "write", "policies": "write", "alerts": "write", "containers": "read"}), &[1])
        .await;
    let u = app.user("prod", "custom", &[g]).await;

    assert_eq!(names(&app.get(&u, "/hosts").await.1), ["srv-a"]);
    assert_eq!(names(&app.get(&u, "/groups").await.1), ["prod"]);
    for (m, p) in ROUTES.iter().filter(|(_, p)| {
        p.contains("/b") && p.starts_with("/hosts/b") && *p != "/hosts/bulk"
            || [
                "/groups/2",
                "/policies/host/b",
                "/policies/group/2",
                "/jobs/2",
                "/jobs/4/cancel",
                "/jobs/2/live",
                "/alerts/2/resolve",
                "/portainer/1/check",
                "/portainer/1/update",
                "/portainer/1/stacks/1",
            ]
            .contains(p)
    }) {
        let (s, v) = app.call(Some(&u), m, p, body(m, p)).await;
        assert!([403, 404].contains(&s), "{m} {p} : {s} {v}");
    }
    let jobs = app.get(&u, "/jobs").await.1.to_string();
    assert!(jobs.contains("srv-a") && !jobs.contains("srv-b"), "{jobs}");
    let alerts = app.get(&u, "/alerts").await.1;
    assert!(alerts.to_string().contains("srv-a") && !alerts.to_string().contains("srv-b"));
    let soft = app.get(&u, "/software").await.1.to_string();
    assert!(soft.contains("nginx") && !soft.contains("secret-b"));
    for q in ["srv", "secret", "2"] {
        let r = app.get(&u, &format!("/search?q={q}")).await.1.to_string();
        assert!(!r.contains("srv-b") && !r.contains("secret-b"), "{q} : {r}");
    }
    let dash = app.get(&u, "/dashboard").await.1.to_string();
    assert!(!dash.contains("srv-b") && !dash.contains("srv-c"));
    let (_, sum) = app.get(&u, "/summary").await;
    assert_eq!(
        (sum["hosts"].as_i64(), sum["alerts"].as_i64()),
        (Some(1), Some(1))
    );

    // Ce qui est permis marche ; la lecture seule ne modifie pas.
    let act =
        |a: &'static str| app.call(Some(&u), "POST", "/hosts/a/actions", json!({"action": a}));
    assert_eq!(act("scan").await.0, 200);
    assert_eq!(act("containers").await.0, 403);
    assert_eq!(app.get(&u, "/jobs/3").await.0, 200);
    assert_eq!(
        app.call(Some(&u), "POST", "/alerts/1/resolve", json!({}))
            .await
            .0
            / 100,
        2
    );

    // Ni déplacer un host hors de son périmètre, ni en créer ailleurs.
    let mv = |g: Value| app.call(Some(&u), "PATCH", "/hosts/a", json!({"group_id": g}));
    assert_eq!(mv(json!(2)).await.0, 400);
    assert_eq!(mv(Value::Null).await.0, 400);
    let out = |b: Value| app.call(Some(&app.admin), "PATCH", "/hosts/a", b);
    assert_eq!(
        out(json!({"notes": "x"})).await.1["group_id"],
        1,
        "groupe absent : inchangé"
    );
    assert_eq!(
        out(json!({"group_id": null})).await.1["group_id"],
        Value::Null
    );
    assert_eq!(
        app.get(&u, "/hosts/a").await.0,
        404,
        "sorti du groupe : plus visible"
    );
    assert_eq!(out(json!({"group_id": 1})).await.1["group_id"], 1);
    for g in [json!(2), Value::Null] {
        let b = json!({"name": "neuf", "os": "debian", "group_id": g});
        assert_eq!(app.call(Some(&u), "POST", "/hosts", b).await.0, 400);
    }
    // La politique globale touche tout le parc : lisible, pas modifiable.
    assert_eq!(app.get(&u, "/policies/global/global").await.0, 200);
    let p = json!({"mode": "instant"});
    let (s, _) = app
        .call(Some(&u), "PUT", "/policies/global/global", p)
        .await;
    assert_eq!(s, 403);
    // Une action groupée ignore les hosts hors de portée.
    let b = json!({"action": "scan", "host_ids": ["a", "b"]});
    let r = app
        .call(Some(&u), "POST", "/hosts/bulk", b)
        .await
        .1
        .to_string();
    assert!(!r.contains("srv-b"), "{r}");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE host_id = 'b'")
        .fetch_one(&app.st.db)
        .await
        .unwrap();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn renaming_a_host() {
    let app = App::new("renommer").await;
    app.fleet().await;
    let reader = app.user("lecteur", "viewer", &[]).await;
    let name = |n: &str| json!({ "name": n });
    let admin = |b: Value| app.call(Some(&app.admin), "PATCH", "/hosts/a", b);
    let (s, h) = admin(name("  NAS du salon ")).await;
    assert_eq!((s, &h["name"]), (200, &json!("NAS du salon")));
    assert_eq!(h["group_id"], 1, "le reste ne change pas");
    let long = "x".repeat(129);
    for bad in ["", "   ", long.as_str()] {
        assert_eq!(admin(name(bad)).await.0, 400, "{bad:?}");
    }
    let refused = app.call(Some(&reader), "PATCH", "/hosts/a", name("autre"));
    assert_eq!(refused.await.0, 403);
    assert_eq!(
        app.get(&app.admin, "/hosts/a").await.1["host"]["name"],
        "NAS du salon"
    );
    let audit = app.get(&app.admin, "/audit").await.1.to_string();
    assert!(audit.contains("renommé en NAS du salon"), "{audit}");
}

/// Les compteurs et la liste de Homepage, avec son propre jeton.
#[tokio::test]
async fn homepage_counts_machines() {
    let app = App::new("homepage").await;
    app.fleet().await;
    app.sql(
        "DELETE FROM jobs;
         UPDATE hosts SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ','now');
         INSERT INTO hosts (id, name, os, status) VALUES ('d','srv-d','debian','active'), ('e','neuf','debian','pending');
         UPDATE hosts SET reboot_required = 1 WHERE id IN ('a','e');
         UPDATE hosts SET docker = 1 WHERE id = 'c';
         INSERT INTO containers (host_id, name, image, running, state) VALUES ('c','web','nginx',1,'available');
         INSERT INTO updates (host_id, update_id, name, source, security) VALUES
           ('a','u1','u1','apt',1), ('a','u2','u2','apt',0), ('b','u1','u1','apt',0);
         UPDATE hosts SET last_seen = '2026-01-01T00:00:00Z', offline_notified = 1 WHERE id = 'd';",
    )
    .await;
    let token = |p: &'static str| app.call(Some(&app.admin), "POST", p, json!({}));
    let mine = token("/homepage/token").await.1["token"].clone();
    let zabbix = token("/monitoring/token").await.1["token"].clone();
    let read = |t: Value| {
        let app = &app;
        async move { app.bearer("/homepage", t.as_str().unwrap()).await }
    };
    assert_eq!(read(zabbix).await.0, 401, "un jeton par outil");
    let (s, v) = read(mine.clone()).await;
    assert_eq!(s, 200, "{v}");
    let n =
        |v: &Value| ["hosts", "security", "updates", "reboot", "problems"].map(|k| v[k].as_i64());
    assert_eq!(n(&v), [4, 1, 3, 1, 1].map(Some), "{v}");
    let list = |v: &Value| -> Vec<(String, String)> {
        let text = |x: &Value| x.as_str().unwrap().to_string();
        let l = v["todo"].as_array().unwrap();
        l.iter()
            .map(|h| (text(&h["name"]), text(&h["what"])))
            .collect()
    };
    let row = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(
        list(&v),
        [
            row("srv-d", "hors ligne"),
            row("srv-a", "1 MAJ de sécurité, 1 autre MAJ, redémarrage"),
            row("srv-b", "1 autre MAJ"),
            row("srv-c", "1 conteneur"),
        ]
    );
    let l = json!({"language": "en"});
    app.call(Some(&app.admin), "PUT", "/settings/language", l)
        .await;
    let v = read(mine.clone()).await.1;
    assert_eq!(list(&v)[1].1, "1 security update, 1 other update, reboot");
    let l = json!({"language": "fr"});
    app.call(Some(&app.admin), "PUT", "/settings/language", l)
        .await;
    // En maintenance, une machine éteinte n'est plus un problème.
    let until = db::fmt(chrono::Utc::now() + chrono::Duration::hours(1));
    let b = json!({ "until": until });
    let (s, h) = app
        .call(Some(&app.admin), "POST", "/hosts/d/maintenance", b)
        .await;
    assert_eq!((s, &h["maintenance_until"]), (200, &json!(until)));
    let (_, v) = read(mine.clone()).await;
    assert_eq!(n(&v), [4, 1, 3, 1, 0].map(Some), "{v}");
    app.sql("DELETE FROM updates; DELETE FROM containers; UPDATE hosts SET reboot_required = 0;")
        .await;
    assert_eq!(
        list(&read(mine.clone()).await.1),
        [row("Homeostat", "rien à faire")]
    );
    app.call(Some(&app.admin), "DELETE", "/homepage/token", json!({}))
        .await;
    assert_eq!(read(mine).await.0, 401, "jeton révoqué");
}

#[tokio::test]
async fn maintenance_silences_then_reports() {
    // Seuil nul : le serveur juge les absences dès son démarrage.
    let app = App::with("maintenance", |c| c.agents.offline_after_secs = 0).await;
    app.fleet().await;
    app.sql("DELETE FROM jobs; DELETE FROM alerts; UPDATE hosts SET last_seen = '2026-01-01T00:00:00Z' WHERE id = 'a';")
        .await;
    let set = |t: Value| {
        app.call(
            Some(&app.admin),
            "POST",
            "/hosts/a/maintenance",
            json!({ "until": t }),
        )
    };
    let hours = |n| json!(db::fmt(chrono::Utc::now() + chrono::Duration::hours(n)));
    for bad in [json!("demain"), hours(-1), hours(24 * 31)] {
        assert_eq!(set(bad.clone()).await.0, 400, "{bad}");
    }
    assert_eq!(set(hours(2)).await.0, 200);
    let open = || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alerts WHERE host_id = 'a' AND resolved_at IS NULL",
        )
        .fetch_one(&app.st.db)
        .await
        .unwrap();
        n
    };
    crate::health::check_presence(&app.st).await.unwrap();
    crate::alerts::check_fleet(&app.st).await.unwrap();
    assert_eq!((app.st.notices.titles().len(), open().await), (0, 0));
    // Fin : la machine est toujours absente, c'est signalé.
    assert_eq!(set(Value::Null).await.0, 200);
    assert_eq!(open().await, 1);
    crate::health::check_presence(&app.st).await.unwrap();
    assert_eq!(app.st.notices.titles(), ["srv-a : hors ligne"]);
}

#[tokio::test]
async fn weekly_report_goes_out_once() {
    let app = App::new("hebdo").await;
    app.fleet().await;
    let admin = Some(&app.admin);
    let (s, _) = app
        .call(admin, "POST", "/contacts/weekly/run", json!({}))
        .await;
    assert_eq!(s, 400, "personne ne le demande");
    let c = json!({"name": "x", "events": ["weekly"], "target": {"kind": "ntfy", "url": "https://192.0.2.1", "topic": "x"}});
    assert_eq!(app.call(admin, "POST", "/contacts", c).await.0, 200);
    for bad in [
        json!({"day": 8, "time": "08:00", "timezone": "Europe/Paris"}),
        json!({"day": 1, "time": "25:00", "timezone": "Europe/Paris"}),
        json!({"day": 1, "time": "08:00", "timezone": "Lune/Mer"}),
    ] {
        assert_eq!(app.call(admin, "PUT", "/contacts/weekly", bad).await.0, 400);
    }
    let b = json!({"day": 3, "time": "07:30", "timezone": "Europe/Paris"});
    assert_eq!(app.call(admin, "PUT", "/contacts/weekly", b).await.0, 204);
    let v = app.get(&app.admin, "/contacts/weekly").await.1;
    assert_eq!((&v["day"], &v["wanted"]), (&json!(3), &json!(true)));
    let next = db::parse(v["next_at"].as_str().unwrap()).unwrap();
    let minute = chrono::Duration::minutes(1);
    let sent = || app.st.notices.titles().len();
    crate::weekly::tick(&app.st, next - minute).await.unwrap();
    assert_eq!(sent(), 0, "pas avant l'heure");
    crate::weekly::tick(&app.st, next + minute).await.unwrap();
    crate::weekly::tick(&app.st, next + minute * 2)
        .await
        .unwrap();
    assert_eq!(app.st.notices.titles(), ["Résumé de la semaine"]);
    crate::weekly::tick(&app.st, next + chrono::Duration::days(7) + minute)
        .await
        .unwrap();
    assert_eq!(sent(), 2, "la semaine suivante");
}

/// Un gestionnaire de comptes ne peut pas se hisser au-dessus de ses droits.
#[tokio::test]
async fn account_managers_cannot_climb() {
    let app = App::new("comptes").await;
    app.fleet().await;
    let g = app
        .group(json!({"users": "write", "patches": "read"}), &[1])
        .await;
    let strong = app.group(json!({"patches": "write"}), &[1]).await;
    let u = app.user("rh", "custom", &[g]).await;
    let new = |role: &str, groups: Value| json!({"username": format!("n{}", rand::random::<u32>()), "password": "Nouveau-secret-42", "role": role, "groups": groups});
    for (b, want) in [
        (new("admin", json!([])), 403),
        (new("operator", json!([])), 403),
        (new("viewer", json!([])), 403),
        (new("custom", json!([strong])), 403),
        (new("custom", json!([g])), 200),
        (new("custom", json!([])), 200),
    ] {
        let (s, v) = app.call(Some(&u), "POST", "/users", b.clone()).await;
        assert_eq!(s, want, "{b} : {v}");
    }
    // Le compte de l'admin et le sien propre.
    let admin = format!("/users/{}", app.admin.id);
    let me = format!("/users/{}", u.id);
    let pw = json!({"password": "Nouveau-secret-42"});
    assert_eq!(app.call(Some(&u), "PATCH", &admin, pw).await.0, 403);
    assert_eq!(app.call(Some(&u), "DELETE", &admin, json!({})).await.0, 403);
    assert_eq!(
        app.call(Some(&u), "DELETE", &format!("{admin}/mfa"), json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        app.call(Some(&u), "PATCH", &me, json!({"role": "admin"}))
            .await
            .0,
        400
    );
    assert_eq!(
        app.call(Some(&u), "PATCH", &me, json!({"groups": [g, strong]}))
            .await
            .0,
        403
    );
    // Les groupes d'utilisateurs restent aux administrateurs.
    let b = json!({"name": "x", "rights": {"patches": "write"}, "all_hosts": true});
    assert_eq!(
        app.call(Some(&u), "PUT", &format!("/user-groups/{g}"), b)
            .await
            .0,
        403
    );
    // Un groupe retiré : l'effet est immédiat.
    assert_eq!(app.get(&u, "/users").await.0, 200);
    app.call(
        Some(&app.admin),
        "DELETE",
        &format!("/user-groups/{g}"),
        json!({}),
    )
    .await;
    assert_eq!(app.get(&u, "/users").await.0, 403);
}

#[tokio::test]
async fn two_factor_login() {
    let app = App::new("mfa").await;
    let u = app.user("alice", "operator", &[]).await;
    let other = app.session(u.id).await;
    let post = |who: Option<Who>, path: &'static str, b: Value| {
        let app = &app;
        async move { app.call(who.as_ref(), "POST", path, b).await }
    };
    let me = Some(u.clone());
    assert_eq!(
        post(me.clone(), "/me/mfa/setup", json!({"password": "faux"}))
            .await
            .0,
        400
    );
    let (s, v) = post(me.clone(), "/me/mfa/setup", json!({"password": PW})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["qr"].as_str().unwrap().starts_with("<svg"));
    let stored: String = sqlx::query_scalar("SELECT totp_pending FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&app.st.db)
        .await
        .unwrap();
    let secret = app
        .st
        .vault
        .open(&stored, &format!("totp:{}", u.id))
        .unwrap();
    let code = |shift: i64| mfa::test_code(&secret, shift);
    // Tant que rien n'est confirmé, la connexion ne change pas.
    let login = || {
        post(
            None,
            "/auth/login",
            json!({"username": "alice", "password": PW}),
        )
    };
    assert_eq!(login().await.1["username"], "alice");
    let (s, v) = post(me.clone(), "/me/mfa/enable", json!({"code": code(-1)})).await;
    assert_eq!(s, 200, "{v}");
    let codes: Vec<String> = serde_json::from_value(v["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    // Les autres sessions tombent, celle-ci reste.
    assert_eq!(app.get(&other, "/auth/me").await.0, 401);
    assert_eq!(app.get(&u, "/auth/me").await.1["mfa"], true);

    // Le mot de passe seul ne donne qu'un ticket.
    let (s, v) = login().await;
    assert_eq!((s, &v["mfa"]), (200, &json!(true)));
    assert!(v.get("csrf").is_none());
    let t = v["ticket"].as_str().unwrap().to_string();
    let step2 = |t: &str, c: &str| post(None, "/auth/mfa", json!({"ticket": t, "code": c}));
    assert_eq!(step2(&t, "000").await.0, 401);
    assert_eq!(step2(&t, &code(-1)).await.0, 401, "code déjà utilisé");
    let good = code(0);
    assert_eq!(step2(&t, &good).await.1["username"], "alice");
    assert_eq!(step2(&t, &codes[0]).await.0, 410, "ticket déjà utilisé");
    let t = login().await.1["ticket"].as_str().unwrap().to_string();
    assert_eq!(step2(&t, &good).await.0, 401, "code rejoué");
    // Code de secours : une seule fois, casse et tirets indifférents.
    assert_eq!(
        step2(&t, &codes[1].to_lowercase().replace('-', " "))
            .await
            .0,
        200
    );
    let t = login().await.1["ticket"].as_str().unwrap().to_string();
    assert_eq!(step2(&t, &codes[1]).await.0, 401);
    // Désactivation : mot de passe ET code.
    let off = |b: Value| post(me.clone(), "/me/mfa/disable", b);
    assert_eq!(off(json!({"password": PW})).await.0, 400);
    assert_eq!(off(json!({"password": PW, "code": codes[2]})).await.0, 204);
    assert_eq!(login().await.1["username"], "alice");
}

/// Mot de passe connu, codes essayés au hasard : le compte se bloque, même avec de nouveaux
/// tickets.
#[tokio::test]
async fn guessing_codes_locks_the_account() {
    let app = App::new("mfa-force").await;
    let u = app.user("bob", "viewer", &[]).await;
    let sealed = app
        .st
        .vault
        .seal(&[7; 20], &format!("totp:{}", u.id))
        .unwrap();
    sqlx::query("UPDATE users SET totp_secret = ? WHERE id = ?")
        .bind(sealed)
        .bind(u.id)
        .execute(&app.st.db)
        .await
        .unwrap();
    let (mut locked, mut told) = (false, false);
    for _ in 0..40 {
        let b = json!({"username": "bob", "password": PW});
        let (s, v) = app.call(None, "POST", "/auth/login", b).await;
        if s == 429 {
            locked = true;
            break;
        }
        let b = json!({"ticket": v["ticket"], "code": "123"});
        let (s, v) = app.call(None, "POST", "/auth/mfa", b).await;
        told |= s == 429 && v.to_string().contains("trop de tentatives");
    }
    assert!(locked);
    assert!(told, "l'essai de trop l'annonce lui-même");
}

#[tokio::test]
async fn imposed_two_factor_blocks_until_set_up() {
    let app = App::new("mfa-impose").await;
    let op = app.user("op", "operator", &[]).await;
    let view = app.user("vue", "viewer", &[]).await;
    let set = json!({"required": "write"});
    assert_eq!(
        app.call(Some(&app.admin), "PUT", "/settings/mfa", set)
            .await
            .0,
        204
    );
    let (_, me) = app.get(&op, "/auth/me").await;
    assert_eq!(me["must_setup_mfa"], true);
    assert_eq!(app.get(&op, "/hosts").await.0, 403);
    assert_eq!(app.get(&op, "/me/mfa").await.0, 200);
    let b = json!({"password": PW});
    assert_eq!(app.call(Some(&op), "POST", "/me/mfa/setup", b).await.0, 200);
    assert_eq!(app.get(&view, "/hosts").await.0, 200);
    // L'admin qui l'impose y est soumis aussi.
    assert_eq!(app.get(&app.admin, "/hosts").await.0, 403);
}

#[tokio::test]
async fn backup_api() {
    let app = App::new("sauvegarde").await;
    let a = app.admin.clone();
    let conf = |extra: Value| {
        let mut b = json!({"enabled": true, "time": "02:00", "timezone": "Europe/Paris", "dir": null, "keep": 3});
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    let put = |b: Value| app.call(Some(&a), "PUT", "/backups/config", b);
    assert_eq!(
        put(conf(json!({}))).await.0,
        400,
        "mot de passe obligatoire"
    );
    let bpw = "phrase de sauvegarde";
    assert_eq!(
        put(conf(json!({"password": bpw}))).await.0,
        400,
        "mot de passe du compte"
    );
    assert_eq!(
        put(conf(json!({"password": "court", "account_password": PW})))
            .await
            .0,
        400
    );
    for dir in ["relatif/x", "/proc/interdit", "/tmp/../etc"] {
        assert_eq!(
            put(conf(
                json!({"dir": dir, "password": bpw, "account_password": PW})
            ))
            .await
            .0,
            400,
            "{dir}"
        );
    }
    let (s, v) = put(conf(json!({"password": bpw, "account_password": PW}))).await;
    assert_eq!(s, 204, "{v}");
    let (s, v) = app.call(Some(&a), "POST", "/backups/run", json!({})).await;
    assert_eq!(s, 200, "{v}");
    let name = v["name"].as_str().unwrap().to_string();
    let (_, l) = app.get(&a, "/backups").await;
    assert_eq!(
        (&l["files"][0]["name"], &l["has_password"], &l["same_disk"]),
        (&json!(name), &json!(true), &json!(true))
    );
    assert!(!l.to_string().contains("salt"));
    assert_eq!(app.get(&a, &format!("/backups/files/{name}")).await.0, 200);
    assert_eq!(app.get(&a, "/backups/files/..%2Fhomeostat.db").await.0, 404);
    let open = |pw: &str| {
        app.call(
            Some(&a),
            "POST",
            "/backups/open",
            json!({"name": name, "password": pw}),
        )
    };
    assert_eq!(open("mauvais").await.0, 400);
    let (s, v) = open(bpw).await;
    assert_eq!((s, &v["users"]), (200, &json!(["chef"])), "{v}");
    let staged = app
        .st
        .cfg
        .server
        .data_dir
        .join("restore/staged/homeostat.db");
    assert!(staged.exists());
    assert_eq!(
        app.call(Some(&a), "DELETE", "/backups/restore", json!({}))
            .await
            .0,
        204
    );
    assert!(!staged.exists());
    // Après l'abandon, l'ancien identifiant ne sert plus.
    let b = json!({"id": v["id"]});
    assert_eq!(
        app.call(Some(&a), "POST", "/backups/restore", b).await.0,
        400
    );
}

/// Partage non monté : le point de montage vide ne doit pas recevoir les sauvegardes.
#[tokio::test]
async fn backup_refuses_an_unmounted_share() {
    let app = App::new("partage").await;
    let a = app.admin.clone();
    let nas = app.st.cfg.server.data_dir.join("nas/homeostat");
    let away = app.st.cfg.server.data_dir.join("ailleurs");
    let put = |accept: bool| {
        let b = json!({"enabled": false, "time": "02:00", "timezone": "Europe/Paris", "dir": nas, "keep": 3,
            "password": "phrase de sauvegarde", "account_password": PW, "accept_dir": accept});
        app.call(Some(&a), "PUT", "/backups/config", b)
    };
    let run = || app.call(Some(&a), "POST", "/backups/run", json!({}));
    let empty = || std::fs::read_dir(&nas).unwrap().next().is_none();
    let (s, v) = put(false).await;
    assert_eq!(s, 204, "{v}");
    assert_eq!(run().await.0, 200);
    assert_eq!(put(false).await.0, 204, "même dossier, même témoin");
    assert_eq!(run().await.0, 200);

    // Démonté : dossier vide, mais accessible en écriture.
    std::fs::rename(&nas, &away).unwrap();
    std::fs::create_dir(&nas).unwrap();
    let (s, v) = run().await;
    assert_eq!(s, 400, "{v}");
    assert!(empty());
    let (_, l) = app.get(&a, "/backups").await;
    assert!(l["state"]["last_error"]
        .as_str()
        .unwrap()
        .contains("non monté"));
    assert!(l["state"]["last_notified"].is_string());
    assert!(l["dir_error"].as_str().unwrap().contains("non monté"));
    assert_eq!(
        put(false).await.0,
        409,
        "un réglage ne l'accepte pas en silence"
    );
    assert!(empty());
    // Point de montage absent : pas recréé.
    std::fs::remove_dir(&nas).unwrap();
    assert_eq!(run().await.0, 400);
    assert!(!nas.exists());

    // Remonté : rien à régler.
    std::fs::rename(&away, &nas).unwrap();
    assert_eq!(run().await.0, 200);
    let (_, l) = app.get(&a, "/backups").await;
    assert!(l["state"]["last_error"].is_null() && l["dir_error"].is_null());

    // Réglage venu de la 0.3.4, sans témoin : repris, sauf si la dernière sauvegarde n'y est pas.
    let forget = || async {
        sqlx::query("DELETE FROM settings WHERE key = 'backup_folder'")
            .execute(&app.st.db)
            .await
            .unwrap();
    };
    let told = || {
        let t = app.st.notices.titles();
        t.iter().filter(|t| t.contains("disque du serveur")).count()
    };
    assert_eq!(told(), 0);
    forget().await;
    assert_eq!(run().await.0, 200);
    assert_eq!(told(), 1, "sur le disque du serveur : signalé");
    assert_eq!(run().await.0, 200);
    assert_eq!(told(), 1, "une seule fois");
    // Dernière sauvegarde effacée, mais une autre de ce serveur est là.
    forget().await;
    let (_, l) = app.get(&a, "/backups").await;
    let last = l["state"]["last_file"].as_str().unwrap();
    std::fs::rename(
        nas.join(last),
        nas.join("homeostat-patch.lan-20200101-000000.hbk"),
    )
    .unwrap();
    assert_eq!(run().await.0, 200);
    forget().await;
    std::fs::rename(&nas, &away).unwrap();
    std::fs::create_dir(&nas).unwrap();
    assert_eq!(run().await.0, 400);
    assert!(empty());

    // Disque remplacé : accepté sur demande explicite.
    assert_eq!(put(true).await.0, 204);
    assert_eq!(run().await.0, 200);
}

/// Faux GitHub : répond d'après l'état voulu et garde les demandes reçues.
#[derive(Clone, Default)]
struct FakeGithub(std::sync::Arc<std::sync::Mutex<FakeState>>);
#[derive(Default)]
struct FakeState {
    tag: String,
    /// `limit`, `limit429`, `bad_token`, `down`, `none`, `unknown`.
    mode: &'static str,
    calls: Vec<(String, axum::http::HeaderMap)>,
}

impl FakeGithub {
    async fn start(&self) -> String {
        let me = self.clone();
        let app = Router::new().fallback(move |r: axum::extract::Request| {
            let me = me.clone();
            async move { me.answer(r) }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        url
    }
    fn answer(&self, r: axum::extract::Request) -> axum::response::Response {
        let mut s = self.0.lock().unwrap();
        let path = r.uri().to_string();
        s.calls.push((path.clone(), r.headers().clone()));
        let reply = |code: u16, headers: &[(&str, String)], body: Value| {
            let mut b = axum::response::Response::builder().status(code);
            for (k, v) in headers {
                b = b.header(*k, v);
            }
            b.body(Body::from(body.to_string())).unwrap()
        };
        let reset = (chrono::Utc::now().timestamp() + 1800).to_string();
        match s.mode {
            "limit" => {
                let h = [
                    ("x-ratelimit-remaining", "0".to_string()),
                    ("x-ratelimit-reset", reset),
                ];
                return reply(403, &h, json!({"message": "API rate limit exceeded"}));
            }
            "limit429" => return reply(429, &[("retry-after", "120".into())], json!({})),
            "bad_token" => return reply(401, &[], json!({"message": "Bad credentials"})),
            "down" => return reply(502, &[], json!({})),
            _ => {}
        }
        if path == "/rate_limit" {
            return reply(
                200,
                &[],
                json!({"resources": {"core": {"limit": 5000, "remaining": 4999}}}),
            );
        }
        let release = |tag: &str, draft: bool| {
            json!({"tag_name": tag, "draft": draft, "published_at": "2026-11-27T10:00:00Z",
                   "html_url": format!("https://github.com/gnmyt/Nexterm/releases/tag/{tag}")})
        };
        if path.contains("/releases") {
            if s.mode == "none" || s.mode == "unknown" {
                return reply(404, &[], json!({"message": "Not Found"}));
            }
            let etag = format!("\"{}\"", s.tag);
            if r.headers()
                .get("if-none-match")
                .is_some_and(|e| e.as_bytes() == etag.as_bytes())
            {
                return reply(304, &[], json!(""));
            }
            let body = if path.ends_with("/latest") {
                release(&s.tag, false)
            } else {
                json!([
                    release("v9.0.0", true),
                    release("v1.1.9", false),
                    release("v1.3.0-beta", false),
                    release(&s.tag, false)
                ])
            };
            return reply(200, &[("etag", etag)], body);
        }
        reply(if s.mode == "unknown" { 404 } else { 200 }, &[], json!({}))
    }
    fn set(&self, tag: &str, mode: &'static str) {
        let mut s = self.0.lock().unwrap();
        (s.tag, s.mode) = (tag.into(), mode);
    }
    fn calls(&self) -> usize {
        self.0.lock().unwrap().calls.len()
    }
}

/// Retour 9, partie 4 : Nexterm 1.2.3 est sur GitHub, apt s'arrête à la 1.2.2.
#[tokio::test]
async fn github_announces_what_apt_does_not_offer() {
    let gh = FakeGithub::default();
    let api = gh.start().await;
    let app = App::with("github", |c| c.integrations.github_api = api).await;
    app.fleet().await;
    app.sql(
        "INSERT INTO packages (host_id, name, version, source, homepage, origin) VALUES
           ('a','nexterm-server','1.2.2','apt','https://github.com/gnmyt/Nexterm','apt.nexterm.dev'),
           ('b','nexterm-engine','1.2.3','apt','https://github.com/gnmyt/Nexterm','apt.nexterm.dev'),
           ('a','jq','1.7','apt','https://github.com/jqlang/jq','Debian'),
           ('a','pve-x','1','apt','https://github.com/proxmox/x','Proxmox')",
    )
    .await;
    gh.set("v1.2.3-BETA", "");
    let me = app.admin.clone();
    let post = |p: &'static str, b: Value| app.call(Some(&app.admin), "POST", p, b);

    // Désactivée : aucune demande ne part, même en ajoutant un projet.
    let (_, v) = app.get(&me, "/integrations").await;
    assert_eq!(v["github"]["enabled"], false);
    let s = &v["github"]["suggestions"];
    assert_eq!(s.as_array().unwrap().len(), 1, "{s}");
    assert_eq!(s[0]["repo"], "gnmyt/Nexterm");
    assert_eq!(
        s[0]["packages"],
        json!(["nexterm-engine", "nexterm-server"])
    );
    let follow = json!({"repo": "https://github.com/gnmyt/Nexterm", "packages": ["nexterm-server", "nexterm-engine"]});
    let (c, v) = post("/integrations/github/projects", follow.clone()).await;
    assert_eq!((c, gh.calls()), (200, 0), "{v}");
    assert_eq!(post("/integrations/github/projects", follow).await.0, 409);
    assert_eq!(post("/integrations/github/check", json!({})).await.0, 400);

    // Activée avec un jeton, qui ne ressort nulle part.
    let conf = json!({"enabled": true, "token": "ghp_SECRET"});
    let (c, v) = app
        .call(Some(&me), "PUT", "/integrations/github", conf)
        .await;
    assert_eq!(c, 204, "{v}");
    let (_, v) = post("/integrations/github/check", json!({})).await;
    assert_eq!(v["error"], Value::Null);
    {
        let s = gh.0.lock().unwrap();
        let (path, h) = &s.calls[0];
        assert_eq!(path, "/repos/gnmyt/Nexterm/releases/latest");
        assert!(h["user-agent"].to_str().unwrap().starts_with("homeostat/"));
        assert_eq!(h["authorization"], "Bearer ghp_SECRET");
    }
    let (_, v) = app.get(&me, "/integrations").await;
    assert_eq!(v["github"]["has_token"], true);
    assert_eq!(v["github"]["projects"][0]["state"], "behind");
    assert_eq!(v["github"]["suggestions"], json!([]));
    assert!(!v.to_string().contains("SECRET"));
    let stored: String = sqlx::query_scalar("SELECT secret FROM integrations")
        .fetch_one(&app.st.db)
        .await
        .unwrap();
    assert!(!stored.contains("SECRET"));
    let (_, v) = app.get(&me, "/audit").await;
    assert!(v.to_string().contains("nouveau jeton") && !v.to_string().contains("SECRET"));

    // Annoncée pour srv-a seulement, sans toucher au compteur de mises à jour, et une fois.
    let (_, v) = app.get(&me, "/releases").await;
    assert_eq!(v[0]["version"], "1.2.3-BETA");
    let on: Vec<&str> = v[0]["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["host"].as_str().unwrap())
        .collect();
    assert_eq!(on, ["srv-a"]);
    let (_, h) = app.get(&me, "/hosts/a").await;
    assert_eq!(h["host"]["pending_updates"], 0);
    post("/integrations/github/check", json!({})).await;
    assert_eq!(
        app.st.notices.titles(),
        ["Nexterm 1.2.3-BETA est publiée sur GitHub"]
    );
    assert!(gh
        .0
        .lock()
        .unwrap()
        .calls
        .last()
        .unwrap()
        .1
        .contains_key("if-none-match"));

    // Chacun ne voit que ses hosts.
    let g = app.group(json!({"hosts": "read"}), &[2]).await;
    let labo = app.user("labo", "custom", &[g]).await;
    assert_eq!(app.get(&labo, "/releases").await.1, json!([]));
    assert_eq!(app.get(&me, "/releases?host=b").await.1, json!([]));

    // apt la propose : c'est une mise à jour normale. Installée : plus rien.
    app.sql("INSERT INTO updates (host_id, update_id, name, current_version, new_version, source) VALUES ('a','nexterm-server','nexterm-server','1.2.2','1.2.3','apt')").await;
    assert_eq!(app.get(&me, "/releases").await.1, json!([]));
    app.sql(
        "DELETE FROM updates; UPDATE packages SET version = '1.2.3' WHERE name = 'nexterm-server'",
    )
    .await;
    assert_eq!(app.get(&me, "/releases").await.1, json!([]));
    app.sql("UPDATE packages SET version = '1.2.2' WHERE name = 'nexterm-server'")
        .await;

    // Ignorée jusqu'à la suivante.
    let id = app.get(&me, "/integrations").await.1["github"]["projects"][0]["id"].clone();
    let path: &'static str = format!("/integrations/github/projects/{id}/ignore").leak();
    assert_eq!(post(path, json!({"tag": "v1.2.4"})).await.0, 409);
    assert_eq!(post(path, json!({"tag": "v1.2.3-BETA"})).await.0, 204);
    assert_eq!(app.get(&me, "/releases").await.1, json!([]));
    gh.set("v1.2.4", "");
    post("/integrations/github/check", json!({})).await;
    assert_eq!(app.get(&me, "/releases").await.1[0]["version"], "1.2.4");
    assert_eq!(app.st.notices.titles().len(), 2);

    // Préversions : la plus haute, sans les brouillons.
    let edit =
        json!({"repo": "gnmyt/Nexterm", "packages": ["nexterm-server"], "prereleases": true});
    let p = format!("/integrations/github/projects/{id}");
    assert_eq!(app.call(Some(&me), "PUT", &p, edit).await.0, 200);
    assert_eq!(
        app.get(&me, "/releases").await.1[0]["version"],
        "1.3.0-beta"
    );

    // Désactivée : plus rien d'affiché, le jeton est gardé.
    let off = json!({"enabled": false});
    app.call(Some(&me), "PUT", "/integrations/github", off)
        .await;
    assert_eq!(app.get(&me, "/releases").await.1, json!([]));
    assert_eq!(
        app.get(&me, "/integrations").await.1["github"]["has_token"],
        true
    );
}

#[tokio::test]
async fn github_failures_are_told_and_never_insisted_upon() {
    let gh = FakeGithub::default();
    let api = gh.start().await;
    let app = App::with("github-pannes", |c| c.integrations.github_api = api).await;
    app.fleet().await;
    let me = app.admin.clone();
    let put = |b: Value| app.call(Some(&app.admin), "PUT", "/integrations/github", b);
    let check = || {
        app.call(
            Some(&app.admin),
            "POST",
            "/integrations/github/check",
            json!({}),
        )
    };
    let state = || async { app.get(&me, "/integrations").await.1["github"].clone() };
    put(json!({"enabled": true})).await;
    let add = json!({"repo": "gnmyt/Nexterm", "packages": ["nginx"]});
    gh.set("v2.0", "");
    app.call(Some(&me), "POST", "/integrations/github/projects", add)
        .await;
    assert_eq!(state().await["projects"][0]["tag"], "v2.0");

    // Panne : le dernier résultat reste, avec sa date.
    gh.set("v3.0", "down");
    assert!(check().await.1["error"]
        .as_str()
        .unwrap()
        .contains("en panne"));
    let s = state().await;
    assert_eq!(s["projects"][0]["tag"], "v2.0");
    assert!(s["projects"][0]["checked_at"].is_string() && s["last_error"].is_string());

    // Sans version publiée, puis inconnu : dit sur le projet, l'intégration va bien.
    for (mode, text) in [("none", "aucune version"), ("unknown", "introuvable")] {
        gh.set("", mode);
        assert_eq!(check().await.1["error"], Value::Null);
        let s = state().await;
        assert!(s["projects"][0]["error"].as_str().unwrap().contains(text));
        assert_eq!(s["last_error"], Value::Null);
    }

    // Limite atteinte : plus aucune demande avant l'heure dite, même à la main.
    for mode in ["limit", "limit429"] {
        gh.set("", mode);
        assert!(check().await.1["error"]
            .as_str()
            .unwrap()
            .contains("limite"));
        let n = gh.calls();
        gh.set("v3.0", "");
        assert!(check().await.1["error"]
            .as_str()
            .unwrap()
            .contains("limite"));
        assert_eq!(gh.calls(), n);
        app.sql("UPDATE integrations SET retry_after = '2020-01-01T00:00:00Z'")
            .await;
        assert_eq!(check().await.1["error"], Value::Null);
    }
    assert_eq!(state().await["projects"][0]["tag"], "v3.0");

    // Jeton refusé : un nouveau jeton relance tout de suite.
    put(json!({"token": "mauvais"})).await;
    gh.set("v3.1", "bad_token");
    assert!(check().await.1["error"]
        .as_str()
        .unwrap()
        .contains("jeton refusé"));
    gh.set("v3.1", "");
    put(json!({"token": "bon"})).await;
    assert_eq!(check().await.1["error"], Value::Null);
    let (c, v) = app
        .call(Some(&me), "POST", "/integrations/github/test", json!({}))
        .await;
    assert_eq!(
        (c, &v["remaining"], &v["token"]),
        (200, &json!(4999), &json!(true))
    );
    let bad = json!({"token": "a\nb"});
    assert_eq!(
        app.call(Some(&me), "POST", "/integrations/github/test", bad)
            .await
            .0,
        400
    );
}
