//! Groupes (couleur, changement pour plusieurs hosts), services ignorés, version d'Homeostat.

use super::*;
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

    for bad in ["#ff0000", "Blue", "pink", "red;x"] {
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
    assert_eq!(changes, ["couleur : violet", "", "sans couleur"]);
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

/// Version publiée d'Homeostat, demandée à GitHub par le serveur seulement si l'intégration est
/// activée, avec un jeton qui voit le dépôt.
#[tokio::test]
async fn own_version() {
    #[derive(Clone)]
    struct Hub(Arc<Mutex<(String, Vec<String>)>>);
    let hub = Hub(Arc::new(Mutex::new((String::new(), vec![]))));
    let answer = |axum::extract::State(h): axum::extract::State<Hub>, r: axum::extract::Request| async move {
        use axum::response::IntoResponse;
        let mut h = h.0.lock().unwrap();
        let auth = r.headers().get("authorization").is_some();
        h.1.push(r.uri().path().into());
        if !auth {
            // Dépôt privé : GitHub répond comme s'il n'existait pas.
            return (axum::http::StatusCode::NOT_FOUND, "{}").into_response();
        }
        axum::Json(json!({"tag_name": h.0, "html_url": "https://evil.example/x"})).into_response()
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let r = Router::new().fallback(answer).with_state(hub.clone());
    tokio::spawn(async move { axum::serve(l, r).await });
    let app = App::with("version", |c| c.integrations.github_api = url).await;
    let release = || async { app.get(&app.admin, "/summary").await.1["release"].clone() };
    let put = |b: Value| app.call(Some(&app.admin), "PUT", "/integrations/github", b);
    let check = || {
        let a = Some(&app.admin);
        app.call(a, "POST", "/integrations/github/check", json!({}))
    };
    let mine = env!("CARGO_PKG_VERSION");

    let v = release().await;
    assert_eq!(
        (v["version"].as_str(), v["state"].as_str()),
        (Some(mine), Some("off"))
    );
    assert!(hub.0.lock().unwrap().1.is_empty());

    assert_eq!(put(json!({"enabled": true})).await.0, 204);
    check().await;
    assert_eq!(release().await["state"], "denied");
    assert_eq!(
        hub.0.lock().unwrap().1[0],
        "/repos/Dii4s/Homeostat/releases/latest"
    );

    hub.0.lock().unwrap().0 = format!("v{mine}");
    assert_eq!(put(json!({"token": "ghp_x"})).await.0, 204);
    check().await;
    assert_eq!(release().await["state"], "current");

    hub.0.lock().unwrap().0 = "v99.0.1".into();
    check().await;
    let v = release().await;
    assert_eq!(
        (v["state"].as_str(), v["latest"].as_str()),
        (Some("behind"), Some("99.0.1"))
    );
    assert_eq!(v["url"], "https://github.com/Dii4s/Homeostat/releases");

    // Plus de nouvelles de GitHub : « à jour » ne se dit plus.
    app.sql("UPDATE homeostat_release SET tag = 'v0.0.1', checked_at = '2026-01-01T00:00:00Z'")
        .await;
    assert_eq!(release().await["state"], "unknown");
    // Désactivée : rien n'est affirmé.
    app.sql("UPDATE homeostat_release SET tag = 'v99.0.1'")
        .await;
    put(json!({"enabled": false})).await;
    let v = release().await;
    assert_eq!(
        (v["state"].as_str(), &v["latest"]),
        (Some("off"), &Value::Null)
    );
}
