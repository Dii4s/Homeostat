//! Groupes (couleur, changement pour plusieurs hosts), services ignorés, version d'Homeostat.

use super::*;
use homeostat_common::JobKind;
use std::sync::{Arc, Mutex};

async fn audit(app: &App, action: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT target, details FROM audit_log WHERE action = ? ORDER BY id")
        .bind(action)
        .fetch_all(&app.st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn group_colors() {
    let app = App::new("couleurs").await;
    app.fleet().await;
    let a = Some(&app.admin);
    let color = |v: &Value, id: i64| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id)
            .unwrap()["color"]
            .clone()
    };
    // Groupes créés avant : aucune couleur.
    assert_eq!(color(&app.get(&app.admin, "/groups").await.1, 1), "");

    for bad in [
        "Blue",
        "gold",
        "red;x",
        "#",
        "#fff",
        "#ff00000",
        "#ff000g",
        "ff0000",
        "#ff0000;x",
        "# f0000",
        "#ff000é",
    ] {
        let b = json!({"name": "prod", "color": bad});
        assert_eq!(app.call(a, "PUT", "/groups/1", b.clone()).await.0, 400);
        assert_eq!(app.call(a, "POST", "/groups", b).await.0, 400);
    }
    let b = json!({"name": "prod", "description": "d", "color": "violet"});
    assert_eq!(app.call(a, "PUT", "/groups/1", b).await.0, 204);
    let (s, v) = app
        .call(a, "POST", "/groups", json!({"name": "DMZ", "color": "red"}))
        .await;
    assert_eq!(s, 200, "{v}");
    let dmz = v["id"].as_i64().unwrap();
    // Un client d'avant n'envoie pas la couleur : elle reste.
    let b = json!({"name": "prod", "description": "autre"});
    assert_eq!(app.call(a, "PUT", "/groups/1", b).await.0, 204);
    let groups = app.get(&app.admin, "/groups").await.1;
    assert_eq!(color(&groups, 1), "violet");
    assert_eq!(color(&groups, 2), "");
    assert_eq!(color(&groups, dmz), "red");
    // Elle suit le nom du groupe.
    let (_, h) = app.get(&app.admin, "/hosts/a").await;
    assert_eq!(h["host"]["group_color"], "violet");
    app.call(a, "PUT", "/policies/group/1", json!({"mode": "instant"}))
        .await;
    let p = app.get(&app.admin, "/policies").await.1;
    let p = p.as_array().unwrap().iter().find(|p| p["label"] == "prod");
    assert_eq!(p.unwrap()["color"], "violet");
    // Couleur libre, telle quelle.
    let b = json!({"name": "prod", "color": "#Ff00aA"});
    assert_eq!(app.call(a, "PUT", "/groups/1", b).await.0, 204);
    let (_, h) = app.get(&app.admin, "/hosts/a").await;
    assert_eq!(h["host"]["group_color"], "#Ff00aA");
    // Et se retire.
    let b = json!({"name": "prod", "color": ""});
    assert_eq!(app.call(a, "PUT", "/groups/1", b).await.0, 204);
    assert_eq!(color(&app.get(&app.admin, "/groups").await.1, 1), "");
    assert_eq!(
        audit(&app, "group.created").await,
        [("DMZ".into(), "couleur : rouge".into())]
    );
    let changes: Vec<String> = audit(&app, "group.updated")
        .await
        .into_iter()
        .map(|x| x.1)
        .collect();
    assert_eq!(
        changes,
        ["couleur : violet", "", "couleur : #Ff00aA", "sans couleur"]
    );
}

#[tokio::test]
async fn moving_several_hosts() {
    let app = App::new("ranger").await;
    app.fleet().await;
    app.sql(
        "INSERT INTO updates (host_id, update_id, name, new_version, source) VALUES ('c','nginx','nginx','2','apt');
         INSERT INTO groups (id, name) VALUES (3,'dmz');",
    )
    .await;
    // La politique du groupe d'arrivée s'applique aussitôt.
    app.call(
        Some(&app.admin),
        "PUT",
        "/policies/group/2",
        json!({"mode": "manual", "exclusions": "nginx"}),
    )
    .await;
    let to = |g: Option<i64>, ids: &[&str]| json!({"host_ids": ids, "group_id": g});
    let (s, v) = app
        .call(
            Some(&app.admin),
            "POST",
            "/hosts/group",
            to(Some(2), &["a", "b", "c", "inconnu"]),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    // `b` y était déjà.
    assert_eq!(v, json!({"moved": ["srv-a", "srv-c"], "skipped": []}));
    assert_eq!(
        audit(&app, "host.moved").await,
        [
            ("srv-a".to_string(), "prod → labo".to_string()),
            ("srv-c".into(), "sans groupe → labo".into())
        ]
    );
    let (_, h) = app.get(&app.admin, "/hosts/c").await;
    assert_eq!(h["host"]["group_name"], "labo");
    assert_eq!(h["policy_source"], "group");
    assert_eq!(h["host"]["banned_updates"], 1);
    let gone = to(Some(99), &["a"]);
    let r = app
        .call(Some(&app.admin), "POST", "/hosts/group", gone)
        .await;
    assert_eq!(r.0, 404);

    // Droits : le host qui part et le groupe qui le reçoit.
    app.sql("UPDATE hosts SET group_id = 1 WHERE id = 'a'; UPDATE hosts SET group_id = NULL WHERE id = 'c'")
        .await;
    let g = app.group(json!({"hosts": "write"}), &[1, 3]).await;
    let see = app.group(json!({"hosts": "read"}), &[2]).await;
    let u = app.user("limite", "custom", &[g, see]).await;
    let call = |b: Value| app.call(Some(&u), "POST", "/hosts/group", b);
    let (s, v) = call(to(Some(3), &["a", "b", "c"])).await;
    assert_eq!(s, 200);
    // `b` est visible mais pas modifiable, `c` est invisible.
    assert_eq!(
        v,
        json!({"moved": ["srv-a"], "skipped": [{"host": "srv-b", "reason": "hors de vos droits"}]})
    );
    assert_eq!(call(to(Some(2), &["a"])).await.0, 400);
    assert_eq!(call(to(None, &["a"])).await.0, 400);
    let groups: Vec<Option<i64>> = sqlx::query_scalar("SELECT group_id FROM hosts ORDER BY id")
        .fetch_all(&app.st.db)
        .await
        .unwrap();
    assert_eq!(groups, [Some(3), Some(2), None]);
}

#[tokio::test]
async fn ignored_services() {
    let app = App::new("services").await;
    app.fleet().await;
    app.sql(
        r#"UPDATE hosts SET failed_units = '["MapsBroker"]' WHERE id = 'a';
           UPDATE hosts SET failed_units = '["MapsBroker","nginx.service","ssh.service"]' WHERE id = 'b';"#,
    )
    .await;
    let units = |h: &str| {
        let path = format!("/hosts/{h}");
        let app = &app;
        async move {
            app.get(&app.admin, &path).await.1["host"]["failed_units"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let alerts = || async {
        let q = "SELECT message FROM alerts WHERE kind = 'failed_units' AND resolved_at IS NULL";
        let v: Vec<String> = sqlx::query_scalar(q).fetch_all(&app.st.db).await.unwrap();
        v
    };
    // `MapsBroker` s'arrête toujours sur une erreur : jamais signalé.
    assert_eq!(units("a").await, "[]");
    crate::alerts::check_fleet(&app.st).await.unwrap();
    assert_eq!(
        alerts().await,
        ["Services en échec : nginx.service, ssh.service"]
    );
    let set = |unit: &str, ignored: bool| {
        let b = json!({"unit": unit, "ignored": ignored});
        app.call(Some(&app.admin), "POST", "/hosts/b/units", b)
    };
    assert_eq!(set("nginx.service", true).await.0, 204);
    assert_eq!(set("NGINX.service", true).await.0, 204);
    assert_eq!(units("b").await, r#"["ssh.service"]"#);
    assert_eq!(alerts().await, ["Service en échec : ssh.service"]);
    assert_eq!(set("ssh.service", true).await.0, 204);
    assert!(alerts().await.is_empty());
    assert_eq!(set("nginx.service", false).await.0, 204);
    assert_eq!(units("b").await, r#"["nginx.service"]"#);
    assert_eq!(alerts().await, ["Service en échec : nginx.service"]);
    assert_eq!(set(" ", true).await.0, 400);
    assert_eq!(audit(&app, "host.unit_ignored").await.len(), 3);
    assert_eq!(
        audit(&app, "host.unit_watched").await,
        [("srv-b".into(), "nginx.service".into())]
    );
}

/// Version publiée d'Homeostat : vérifiée à la connexion, sans jeton, avec ses nouveautés.
#[tokio::test]
async fn own_version() {
    /// Versions publiées, et demandes reçues (chemin, avec un jeton ou non).
    #[derive(Clone, Default)]
    struct Hub(Arc<Mutex<(Vec<Value>, Vec<(String, bool)>)>>);
    let hub = Hub::default();
    let answer = |axum::extract::State(h): axum::extract::State<Hub>, r: axum::extract::Request| async move {
        use axum::response::IntoResponse;
        let mut h = h.0.lock().unwrap();
        let auth = r.headers().get("authorization").is_some();
        h.1.push((r.uri().path().into(), auth));
        if h.0.is_empty() {
            // Dépôt privé ou déplacé : GitHub répond comme s'il n'existait pas.
            return (axum::http::StatusCode::NOT_FOUND, "{}").into_response();
        }
        axum::Json(h.0.clone()).into_response()
    };
    let publish = |tags: &[&str]| {
        let list = tags.iter().map(|t| {
            json!({"tag_name": t, "html_url": "https://evil.example/x", "prerelease": t.contains("rc"),
                   "published_at": "2026-12-29T10:00:00Z", "body": format!("- **Nouveau** dans {t}")})
        });
        hub.0.lock().unwrap().0 = list.collect();
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let r = Router::new().fallback(answer).with_state(hub.clone());
    tokio::spawn(async move { axum::serve(l, r).await });
    let app = App::with("version", |c| c.integrations.github_api = url).await;
    let version = || async { app.get(&app.admin, "/version").await.1 };
    let release = || async { app.get(&app.admin, "/summary").await.1["release"].clone() };
    let calls = || std::mem::take(&mut hub.0.lock().unwrap().1).len();
    let login = || async {
        let b = json!({"username": "chef", "password": PW});
        assert_eq!(app.call(None, "POST", "/auth/login", b).await.0, 200);
        // Le résultat arrive sans retarder la connexion.
        for _ in 0..200 {
            if release().await["checking"] == false {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("vérification sans fin");
    };
    let forget = || app.sql("UPDATE homeostat_release SET tried_at = '2026-01-01T00:00:00Z'");
    let check = || async {
        let a = Some(&app.admin);
        let (s, v) = app.call(a, "POST", "/version/check", json!({})).await;
        assert_eq!(s, 200, "{v}");
        v
    };
    let mine = env!("CARGO_PKG_VERSION");

    let v = version().await;
    assert_eq!(
        (v["version"].as_str(), v["state"].as_str(), &v["reason"]),
        (Some(mine), Some("unknown"), &Value::Null)
    );
    assert_eq!(calls(), 0);

    // Un jeton enregistré pour les projets suivis ne sert pas ici : périmé, il bloquerait tout.
    let b = json!({"token": "ghp_x"});
    let r = app
        .call(Some(&app.admin), "PUT", "/integrations/github", b)
        .await;
    assert_eq!(r.0, 204);

    // Dès la première connexion, sans intégration GitHub activée.
    login().await;
    let v = version().await;
    assert_eq!(
        (v["state"].as_str(), v["reason"].as_str()),
        (Some("unknown"), Some("hidden"))
    );
    let asked = std::mem::take(&mut hub.0.lock().unwrap().1);
    assert!(
        !asked.is_empty() && asked.iter().all(|(_, auth)| !auth),
        "{asked:?}"
    );
    // Une autre connexion aussitôt après réutilise le résultat.
    login().await;
    assert_eq!(calls(), 0);

    let current = format!("v{mine}");
    publish(&[&current, "v0.0.1"]);
    let v = check().await;
    assert_eq!(
        (v["state"].as_str(), &v["reason"]),
        (Some("current"), &Value::Null)
    );
    assert_eq!((&v["news"], &v["update"]), (&json!([]), &Value::Null));
    assert!(app.st.notices.titles().is_empty());
    assert_eq!(
        v["notes"],
        format!("https://github.com/Dii4s/Homeostat/releases/tag/v{mine}")
    );

    calls();
    // Une correction d'une ancienne branche arrive en tête ; une préversion ne compte pas.
    publish(&["v99.1.0-rc1", "v0.0.2", "v99.0.1", "v99.0.0", &current]);
    forget().await;
    login().await;
    assert_eq!(calls(), 1);
    let v = version().await;
    assert_eq!(
        (v["state"].as_str(), v["latest"].as_str()),
        (Some("behind"), Some("99.0.1"))
    );
    assert_eq!(v["notes"], "https://github.com/Dii4s/Homeostat/releases");
    let news: Vec<_> = v["news"].as_array().unwrap().iter().collect();
    let versions: Vec<_> = news
        .iter()
        .map(|n| n["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["99.0.1", "99.0.0"]);
    assert_eq!(news[0]["body"], "- **Nouveau** dans v99.0.1");
    // Les contacts sont prévenus une fois, pas à chaque vérification.
    check().await;
    calls();
    assert_eq!(
        app.st.notices.titles(),
        ["Homeostat 99.0.1 est publiée sur GitHub"]
    );

    // Un compte sans droits peut vérifier, pas épuiser les demandes.
    let u = app.user("vide", "custom", &[]).await;
    forget().await;
    for _ in 0..3 {
        assert_eq!(
            app.call(Some(&u), "POST", "/version/check", json!({}))
                .await
                .0,
            200
        );
    }
    assert_eq!(calls(), 1);

    // Plus de nouvelles de GitHub : « à jour » ne se dit plus.
    app.sql("UPDATE homeostat_release SET tag = 'v0.0.1', checked_at = '2026-01-01T00:00:00Z'")
        .await;
    assert_eq!(release().await["state"], "unknown");

    // Arrêtée par l'administrateur : plus rien ne part à la connexion.
    let b = json!({"automatic": false});
    assert_eq!(
        app.call(Some(&app.admin), "PUT", "/version", b).await.0,
        204
    );
    forget().await;
    login().await;
    assert_eq!(calls(), 0);
    // La demande explicite marche toujours.
    check().await;
    assert_eq!(calls(), 1);
}

/// Une action sur plusieurs hosts forme un lot, retrouvé entier.
#[tokio::test]
async fn batches() {
    let app = App::new("lots").await;
    app.fleet().await;
    app.sql("UPDATE jobs SET status = 'success' WHERE status = 'queued'")
        .await;
    let bulk = |ids: &[&str]| {
        let b = json!({"action": "scan", "host_ids": ids});
        app.call(Some(&app.admin), "POST", "/hosts/bulk", b)
    };
    let (_, one) = bulk(&["a"]).await;
    assert_eq!(one["batch"], Value::Null);
    app.sql("UPDATE jobs SET status = 'success'").await;
    let (_, v) = bulk(&["a", "b", "c"]).await;
    let batch = v["created"][0]["job_id"].as_i64().unwrap();
    assert_eq!(v["batch"], batch);
    let of = |v: &Value| -> Vec<i64> {
        let mine = |j: &&Value| j["batch"] == batch;
        let v = v.as_array().unwrap().iter().filter(mine);
        v.map(|j| j["id"].as_i64().unwrap()).collect()
    };
    let list = |q: &'static str| app.get(&app.admin, q);
    // Même quand la limite tombe au milieu.
    assert_eq!(of(&list("/jobs?limit=1").await.1).len(), 3);
    assert_eq!(of(&list("/jobs?kind=scan").await.1).len(), 3);
    assert_eq!(of(&list("/jobs?kind=upgrade").await.1).len(), 0);
    // Une tâche plus ancienne mais en cours passe devant.
    app.sql("UPDATE jobs SET status = 'success'; UPDATE jobs SET status = 'running' WHERE id = 1")
        .await;
    let ids: Vec<i64> = list("/jobs")
        .await
        .1
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids[0], 1);
    assert!(ids[1..].is_sorted_by(|a, b| a > b), "{ids:?}");
    // Chacun ne voit que ses hosts.
    let g = app.group(json!({"patches": "read"}), &[1]).await;
    let u = app.user("vue", "custom", &[g]).await;
    assert_eq!(of(&app.get(&u, "/jobs").await.1).len(), 1);
}

/// Un inventaire plus vieux que le rythme de la politique est signalé, même sans droit sur celle-ci.
#[tokio::test]
async fn late_inventory() {
    let app = App::new("retard").await;
    app.fleet().await;
    let g = app.group(json!({"hosts": "read"}), &[]).await;
    let see = app.user("vue", "custom", &[g]).await;
    let late = |min: i64| {
        let (app, see) = (&app, &see);
        async move {
            sqlx::query("UPDATE hosts SET last_inventory_at = ? WHERE id = 'a'")
                .bind(crate::db::fmt(
                    chrono::Utc::now() - chrono::Duration::minutes(min),
                ))
                .execute(&app.st.db)
                .await
                .unwrap();
            let v = app.get(see, "/hosts/a").await.1;
            assert_eq!(v["policy"], Value::Null);
            assert_eq!(
                v["inventory_late"],
                app.get(&app.admin, "/hosts/a").await.1["inventory_late"]
            );
            v["inventory_late"].as_bool().unwrap()
        }
    };
    // Jamais reçu : la fiche le dit déjà autrement.
    let v = app.get(&app.admin, "/hosts/a").await.1;
    assert_eq!(v["inventory_late"], false);
    // Toutes les heures par défaut.
    assert!(!late(80).await);
    assert!(late(95).await);
    let daily = json!({"mode": "instant", "scan_interval": 1440});
    let r = app
        .call(Some(&app.admin), "PUT", "/policies/group/1", daily)
        .await;
    assert!(r.0 < 300, "{r:?}");
    assert!(!late(1700).await);
    assert!(late(1900).await);
}

/// Seul le logo se lit depuis une autre page.
#[tokio::test]
async fn only_the_logo_is_shared() {
    let app = App::new("logo").await;
    for (path, want) in [
        ("/favicon.svg", "cross-origin"),
        ("/", "same-origin"),
        ("/app.js", "same-origin"),
        ("/icons.svg", "same-origin"),
        ("/api/auth/providers", "same-origin"),
        ("/api/summary", "same-origin"),
        ("/favicon.svg/x", "same-origin"),
    ] {
        let r = Request::builder().uri(path).body(Body::empty()).unwrap();
        let r = app.router.clone().oneshot(r).await.unwrap();
        assert_eq!(r.headers()["cross-origin-resource-policy"], want, "{path}");
    }
}

/// Les tâches de fond s'arrêtent avant la base.
#[tokio::test]
async fn background_stops_before_the_database() {
    let app = App::new("arret").await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let hold = tx.clone();
    app.st.spawn(async move {
        let _tx = hold;
        std::future::pending::<()>().await
    });
    drop(tx);
    app.st.stop_background().await;
    // La tâche est finie : elle a rendu tout ce qu'elle tenait.
    assert!(rx.recv().await.is_none());
    // Rien ne démarre plus ensuite.
    app.st.spawn(async { panic!("tâche lancée après l'arrêt") });
    tokio::task::yield_now().await;
}

/// Adresse d'exemple des modèles Zabbix : elle ne doit mener nulle part, sinon le jeton y part.
#[tokio::test]
async fn zabbix_templates() {
    let app = App::new("modeles").await;
    let get = |f: &str| {
        let r = Request::builder()
            .uri(format!("/api/monitoring/templates/{f}"))
            .header("cookie", &app.admin.cookie)
            .body(Body::empty())
            .unwrap();
        let app = &app;
        async move {
            let r = app.router.clone().oneshot(r).await.unwrap();
            let s = r.status().as_u16();
            let b = axum::body::to_bytes(r.into_body(), 10 << 20).await.unwrap();
            (s, String::from_utf8(b.to_vec()).unwrap())
        }
    };
    // Identifiants, clés et noms techniques, dans l'ordre : pareils dans toutes les langues.
    let ids = |t: &str| {
        let keep = ["uuid:", "key:", "template:", "macro:"];
        t.lines()
            .map(|l| l.trim().trim_start_matches("- ").to_string())
            .filter(|l| keep.iter().any(|k| l.starts_with(k)))
            .collect::<Vec<_>>()
    };
    for v in ["7.0", "8.0"] {
        let (s, fr) = get(&format!("zabbix-{v}.yaml")).await;
        assert_eq!(s, 200);
        assert!(ids(&fr).len() > 150);
        for lang in ["", "-en", "-es"] {
            let (s, t) = get(&format!("zabbix-{v}{lang}.yaml")).await;
            assert_eq!(s, 200);
            assert_eq!(ids(&t), ids(&fr), "{v}{lang}");
            assert!(t.contains("value: https://homeostat.invalid:7272"));
            assert_eq!(t.contains("Mémoire utilisée"), lang.is_empty());
        }
    }
    assert_eq!(get("zabbix-8.0-de.yaml").await.0, 404);
}

/// Les fichiers d'installation n'existent que le temps d'installer, sauf pour un agent enrôlé
/// et pour un administrateur connecté.
#[tokio::test]
async fn install_files_only_when_needed() {
    let app = App::with("fichiers", |c| {
        c.server.downloads_dir = c.server.data_dir.clone();
    })
    .await;
    app.fleet().await;
    std::fs::write(app.st.cfg.server.downloads_dir.join("agent.bin"), "x").unwrap();
    let cert = b"certificat".to_vec();
    sqlx::query("UPDATE hosts SET status = 'active', cert_fingerprint = ?, enroll_token_hash = NULL, enrolled_at = NULL WHERE id = 'a'")
        .bind(crate::pki::client_fingerprint(&cert))
        .execute(&app.st.db)
        .await
        .unwrap();
    let agents = crate::agent_api::router(app.st.clone());
    let paths = [
        "/downloads/agent.bin",
        "/api/v1/downloads",
        "/install.sh",
        "/install.ps1",
    ];
    // Réponses des quatre adresses, sur le port donné.
    let ask = |port: &Router, cert: Option<&[u8]>, who: Option<&Who>| {
        let port = port.clone();
        let cert = crate::tlsserve::PeerCert(cert.map(<[u8]>::to_vec));
        let cookie = who.map(|w| w.cookie.clone());
        async move {
            let mut got = vec![];
            for path in paths {
                let mut r = Request::builder().uri(path);
                if let Some(c) = &cookie {
                    r = r.header("cookie", c);
                }
                let mut r = r.body(Body::empty()).unwrap();
                r.extensions_mut().insert(cert.clone());
                got.push(port.clone().oneshot(r).await.unwrap().status().as_u16());
            }
            got
        }
    };
    let (open, closed) = (vec![200; 4], vec![404; 4]);
    let anyone = || async {
        let (a, w) = (
            ask(&agents, None, None).await,
            ask(&app.router, None, None).await,
        );
        assert_eq!(a, w);
        a
    };

    assert_eq!(anyone().await, closed);
    // Un agent enrôlé lit les agents, pas les scripts. Révoqué ou inconnu : rien.
    assert_eq!(ask(&agents, Some(&cert), None).await, [200, 404, 404, 404]);
    assert_eq!(ask(&agents, Some(b"autre"), None).await, closed);
    // Un administrateur connecté, pas un simple lecteur.
    assert_eq!(ask(&app.router, None, Some(&app.admin)).await, open);
    let reader = app.user("lecteur", "viewer", &[]).await;
    assert_eq!(ask(&app.router, None, Some(&reader)).await, closed);

    // Un jeton attend, puis expire.
    let (s, _) = app
        .call(Some(&app.admin), "POST", "/hosts/b/token", json!({}))
        .await;
    assert_eq!(s, 200);
    assert_eq!(anyone().await, open);
    app.sql("UPDATE hosts SET enroll_expires_at = '2026-01-01T00:00:00Z' WHERE id = 'b'")
        .await;
    assert_eq!(anyone().await, closed);

    // Jeton consommé : le temps de finir l'installation.
    app.sql("UPDATE hosts SET enroll_token_hash = NULL, enroll_expires_at = NULL, enroll_token_used_hash = 'u' WHERE id = 'b'")
        .await;
    for (ago, wanted) in [(29, &open), (31, &closed)] {
        let at = crate::db::fmt(chrono::Utc::now() - chrono::Duration::minutes(ago));
        sqlx::query("UPDATE hosts SET enrolled_at = ? WHERE id = 'b'")
            .bind(at)
            .execute(&app.st.db)
            .await
            .unwrap();
        assert_eq!(&anyone().await, wanted, "{ago} min");
    }
    app.sql("UPDATE hosts SET status = 'pending' WHERE id = 'a'")
        .await;
    assert_eq!(ask(&agents, Some(&cert), None).await, closed);
}

/// La langue change pour toute l'application, sans redémarrage : page de connexion, erreurs,
/// alertes déjà en base, scripts d'installation. Les noms et la base ne changent pas.
#[tokio::test]
async fn language_of_the_whole_application() {
    let app = App::new("langue").await;
    app.fleet().await;
    app.sql("UPDATE hosts SET enroll_token_hash = 'x', enroll_expires_at = '2999-01-01T00:00:00Z' WHERE id = 'a'")
        .await;
    app.sql("UPDATE hosts SET name = 'introuvable', failed_units = '[\"nginx.service\"]' WHERE id = 'b'")
        .await;
    crate::alerts::check_fleet(&app.st).await.unwrap();
    let raw = |path: &'static str| {
        let router = app.router.clone();
        async move {
            let r = Request::builder().uri(path).body(Body::empty()).unwrap();
            let r = router.oneshot(r).await.unwrap();
            let b = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            String::from_utf8(b.to_vec()).unwrap()
        }
    };
    let set = |code: &str| {
        let b = json!({ "language": code });
        app.call(Some(&app.admin), "PUT", "/settings/language", b)
    };
    let login = || {
        app.call(
            None,
            "POST",
            "/auth/login",
            json!({"username": "x", "password": "y"}),
        )
    };
    assert!(raw("/lang.js").await.contains(r#"code:"fr""#));
    assert_eq!(login().await.1["error"], "identifiants invalides");

    let reader = app.user("lecteur", "viewer", &[]).await;
    let b = json!({ "language": "en" });
    let (s, _) = app
        .call(Some(&reader), "PUT", "/settings/language", b)
        .await;
    assert_eq!(s, 403);
    assert_eq!(set("de").await.0, 400);

    assert_eq!(set("es").await.0, 204);
    let lang = raw("/lang.js").await;
    assert!(lang.contains(r#"code:"es",locale:"es-ES""#) && lang.contains("Contraseña"));
    assert_eq!(login().await.1["error"], "usuario o contraseña incorrectos");
    let alerts = app.get(&app.admin, "/alerts").await.1.to_string();
    assert!(
        alerts.contains("Servicio con fallo: nginx.service") && alerts.contains("introuvable"),
        "{alerts}"
    );
    assert_eq!(app.get(&app.admin, "/summary").await.1["language"], "es");
    assert!(raw("/install.sh").await.contains("instalación del paquete"));
    let stored: String = sqlx::query_scalar(
        "SELECT message FROM alerts WHERE kind = 'failed_units' AND host_id = 'b'",
    )
    .fetch_one(&app.st.db)
    .await
    .unwrap();
    assert_eq!(stored, "Service en échec : nginx.service");

    // Relue au démarrage.
    let after = crate::i18n::Language::default();
    after.load(&app.st.db).await.unwrap();
    assert_eq!(after.code(), "es");
    assert_eq!(set("fr").await.0, 204);
    assert!(raw("/lang.js").await.contains("ui:{}"));
}

/// Mise à jour des agents : un host d'essai par système, les autres après sa réussite.
#[tokio::test]
async fn agents_are_updated_one_first_then_the_others() {
    let dir = std::env::temp_dir().join(format!("homeostat-agents-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("homeostat-agent_amd64.deb"), b"paquet").unwrap();
    let app = App::with("agents", |c| c.server.downloads_dir = dir.clone()).await;
    app.fleet().await;
    app.sql(
        "DELETE FROM jobs;
         UPDATE hosts SET agent_version = '0.0.1', self_update = 1, arch = 'x86_64';
         UPDATE hosts SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = 'b';
         INSERT INTO hosts (id, name, os, status, agent_version, self_update, arch) VALUES
           ('w','srv-w','windows','active','0.0.1',1,'AMD64'), ('v','srv-v','debian','active','0.0.1',0,'x86_64'),
           ('n','srv-n','debian','active','99.0.0',1,'x86_64'), ('m','srv-m','debian','active','0.0.1',1,'aarch64');",
    )
    .await;
    let old = |v: &Value| -> Vec<String> {
        let hosts = v.as_array().unwrap().iter();
        hosts
            .filter(|h| h["agent_old"] == true)
            .map(|h| h["id"].as_str().unwrap().to_string())
            .collect()
    };
    let mut seen = old(&app.get(&app.admin, "/hosts").await.1);
    seen.sort();
    assert_eq!(seen, ["a", "b", "c", "m", "v", "w"]);

    // Lire ne suffit pas.
    let reader = app.user("lecteur", "viewer", &[]).await;
    let b = json!({ "action": "agent" });
    let r = app.call(Some(&reader), "POST", "/hosts/a/actions", b).await;
    assert_eq!(r.0, 403);
    let bulk = || {
        let b = json!({ "action": "agent", "host_ids": ["a", "b", "c", "w", "v", "n", "m"] });
        app.call(Some(&app.admin), "POST", "/hosts/bulk", b)
    };
    let (s, v) = bulk().await;
    assert_eq!(s, 200, "{v}");
    let why = |host: &str| {
        let l = v["skipped"].as_array().unwrap();
        let s = l.iter().find(|s| s["host"] == host).unwrap();
        s["reason"].as_str().unwrap().to_string()
    };
    assert!(why("srv-w").contains("pas d'agent pour windows amd64"));
    assert!(why("srv-m").contains("pas d'agent pour debian arm64"));
    assert!(why("srv-v").contains("ne sait pas se mettre à jour seul"));
    assert!(why("srv-n").contains("pas plus ancien"));

    // Le premier est celui qui est en ligne ; seul son agent reçoit quelque chose.
    let ready = |host: &'static str| {
        sqlx::query_as::<_, (i64, String, Option<String>)>(crate::agent_api::QUEUED)
            .bind(host)
            .fetch_all(&app.st.db)
    };
    let first = ready("b").await.unwrap()[0].0;
    assert!(ready("a").await.unwrap().is_empty() && ready("c").await.unwrap().is_empty());
    let JobKind::Agent {
        version,
        file,
        sha256,
    } = crate::scripts::agent_job(&app.st, "b").await.unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (version.as_str(), file.as_str()),
        (env!("CARGO_PKG_VERSION"), "homeostat-agent_amd64.deb")
    );
    assert_eq!(sha256, homeostat_common::sha256_hex(b"paquet"));
    crate::policy::settle_followers(&app.st).await.unwrap();
    let waiting = || async {
        let (_, v) = app.get(&app.admin, "/jobs?host=a").await;
        let id = v[0]["id"].as_i64().unwrap();
        app.get(&app.admin, &format!("/jobs/{id}")).await.1
    };
    let j = waiting().await;
    assert_eq!(j["status"], "queued");
    assert_eq!(j["after"], json!({ "id": first, "host": "srv-b" }));

    // Essai réussi : les autres partent.
    app.sql("UPDATE jobs SET status = 'success' WHERE host_id = 'b'")
        .await;
    crate::policy::settle_followers(&app.st).await.unwrap();
    assert_eq!(ready("a").await.unwrap().len(), 1);
    assert_eq!(ready("c").await.unwrap().len(), 1);

    // Essai raté : aucun autre n'est touché.
    app.sql("DELETE FROM jobs").await;
    assert_eq!(bulk().await.0, 200);
    app.sql("UPDATE jobs SET status = 'failed' WHERE host_id = 'b'")
        .await;
    assert!(ready("a").await.unwrap().is_empty());
    crate::policy::settle_followers(&app.st).await.unwrap();
    let j = waiting().await;
    assert_eq!(
        (j["status"].as_str(), j["error"].as_str()),
        (
            Some("cancelled"),
            Some("non lancé : l'essai sur srv-b n'a pas réussi")
        )
    );
}
