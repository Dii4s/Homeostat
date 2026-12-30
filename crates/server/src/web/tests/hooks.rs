//! Scripts d'un patch, vérification des services, disques et fin de support.

use super::App;
use crate::agent_api::{self, AgentHost, PollQuery};
use crate::web::api::ActionReq;
use axum::extract::{Path, Query, State};
use axum::Json;
use homeostat_common::{Inventory, Job, JobKind, JobResult, ServiceCheck};
use serde_json::{json, Value};

/// L'agent de `srv-a`.
fn agent() -> AgentHost {
    AgentHost {
        id: "a".into(),
        name: "srv-a".into(),
        group_id: Some(1),
        fingerprint: String::new(),
        cert_expires_at: None,
        cert_is_current: true,
    }
}

async fn poll(app: &App) -> Vec<Job> {
    let q = serde_json::from_value::<PollQuery>(json!({"wait": 0})).unwrap();
    let r = agent_api::poll(State(app.st.clone()), agent(), Query(q)).await;
    r.map_err(|e| e.1).unwrap().0.jobs
}

async fn finish(app: &App, id: i64, result: Value) {
    let res: JobResult = serde_json::from_value(result).unwrap();
    agent_api::job_result(State(app.st.clone()), agent(), Path(id), Json(res))
        .await
        .map_err(|e| e.1)
        .unwrap();
}

async fn send(app: &App, more: Value) {
    let mut v = json!({
        "hostname": "srv-a", "os": "debian",
        "os_info": {"name": "Debian GNU/Linux 13 (trixie)", "version": "13.2", "kernel": "6.12", "arch": "x86_64"},
        "packages": [], "updates": [], "reboot_required": false, "agent_version": "0.3.14",
        "collected_at": "2026-12-30T08:00:00Z", "boot_time": "2026-12-01T08:00:00Z", "hooks": true,
    });
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    let inv: Inventory = serde_json::from_value(v).unwrap();
    agent_api::inventory(State(app.st.clone()), agent(), Json(inv))
        .await
        .map_err(|e| e.1)
        .unwrap();
}

async fn act(app: &App, action: &str) -> (u16, Value) {
    let b = json!({ "action": action });
    let _: ActionReq = serde_json::from_value(b.clone()).unwrap();
    app.call(Some(&app.admin), "POST", "/hosts/a/actions", b)
        .await
}

#[tokio::test]
async fn scripts_belong_to_administrators() {
    let app = App::new("scripts-droits").await;
    app.fleet().await;
    let op = app.user("op", "operator", &[]).await;
    let h = json!({"before": "systemctl stop app\r\n", "after": "  \n", "checks": [
        {"type": "service", "name": " app "}, {"type": "port", "port": 443},
        {"type": "port", "port": 443}, {"type": "web", "url": "https://localhost/etat"}]});
    for (m, b) in [
        ("GET", Value::Null),
        ("PUT", h.clone()),
        ("DELETE", Value::Null),
    ] {
        assert_eq!(
            app.call(Some(&op), m, "/hooks/host/a", b).await.0,
            403,
            "{m}"
        );
    }
    let admin = Some(&app.admin);
    let (s, v) = app.call(admin, "PUT", "/hooks/group/1", h).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["before"], "systemctl stop app\n");
    assert_eq!(v["after"], "");
    assert_eq!(v["checks"].as_array().unwrap().len(), 3, "doublon retiré");
    assert_eq!(v["checks"][0]["name"], "app");
    for bad in [
        json!({"type": "service", "name": "--version"}),
        json!({"type": "service", "name": "a/b"}),
        json!({"type": "port", "port": 0}),
        json!({"type": "web", "url": "file:///etc/passwd"}),
        json!({"type": "web", "url": "https://moi:secret@localhost/"}),
    ] {
        let b = json!({ "checks": [bad] });
        assert_eq!(
            app.call(admin, "PUT", "/hooks/host/a", b.clone()).await.0,
            400,
            "{b}"
        );
    }
    assert_eq!(app.get(&app.admin, "/hooks/host/inconnu").await.0, 404);
    assert_eq!(app.get(&app.admin, "/hooks/global/0").await.0, 400);
    // Le texte d'un script ne sort pas dans l'audit, que d'autres comptes lisent.
    let (_, audit) = app.get(&app.admin, "/audit").await;
    let audit = audit.to_string();
    assert!(
        audit.contains("hooks.updated") && !audit.contains("systemctl"),
        "{audit}"
    );
    // Le host hérite de son groupe, jusqu'à avoir ses propres réglages, même vides.
    let v = app.get(&app.admin, "/hooks/host/a").await.1;
    assert_eq!(
        (&v["own"], &v["group"]["name"]),
        (&Value::Null, &json!("prod"))
    );
    let has = || async { app.get(&app.admin, "/hosts/a").await.1["host"]["has_checks"] == true };
    assert!(has().await);
    assert_eq!(
        app.call(admin, "PUT", "/hooks/host/a", json!({})).await.0,
        200
    );
    assert!(!has().await);
    assert_eq!(
        app.call(admin, "DELETE", "/hooks/host/a", Value::Null)
            .await
            .0,
        204
    );
    assert!(has().await);
    assert_eq!(
        app.call(admin, "DELETE", "/groups/1", Value::Null).await.0,
        204
    );
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hooks")
        .fetch_one(&app.st.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "supprimés avec le groupe");
}

#[tokio::test]
async fn a_patch_carries_its_scripts_then_checks_the_services() {
    let app = App::new("scripts-patch").await;
    app.fleet().await;
    app.sql(
        "DELETE FROM jobs; DELETE FROM alerts;
         UPDATE hosts SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ','now');",
    )
    .await;
    let h = json!({"before": "avant", "after": "apres", "checks": [{"type": "port", "port": 443}]});
    app.call(Some(&app.admin), "PUT", "/hooks/group/1", h).await;

    // Agent trop ancien : il ne patche pas en silence sans les scripts.
    send(&app, json!({"hooks": null, "agent_version": "0.3.13"})).await;
    assert_eq!(act(&app, "upgrade").await.0, 200);
    assert!(poll(&app).await.is_empty());
    let v = app.get(&app.admin, "/hosts/a").await.1["host"].clone();
    assert_eq!(v["last_patch_status"], "failed");
    assert!(
        v["last_patch_error"]
            .as_str()
            .unwrap()
            .contains("trop ancien"),
        "{v}"
    );
    assert_eq!(app.st.notices.titles(), ["srv-a : patch en échec"]);
    assert_eq!(act(&app, "check").await.0, 400);

    // Machine qui refuse les scripts : pas de patch, mais les vérifications marchent.
    send(&app, json!({"hooks": false})).await;
    assert_eq!(act(&app, "upgrade").await.0, 200);
    assert!(poll(&app).await.is_empty());
    assert_eq!(act(&app, "check").await.0, 200);
    app.sql("DELETE FROM jobs;").await;

    send(&app, json!({})).await;
    assert_eq!(act(&app, "upgrade").await.0, 200);
    let jobs = poll(&app).await;
    let JobKind::Upgrade { before, after, .. } = &jobs[0].kind else {
        panic!("{jobs:?}")
    };
    assert_eq!((before.as_str(), after.as_str()), ("avant", "apres"));
    // Rien dans les paramètres du job, que d'autres comptes lisent.
    let (_, j) = app.get(&app.admin, &format!("/jobs/{}", jobs[0].id)).await;
    assert!(!j.to_string().contains("apres"), "{j}");
    finish(
        &app,
        jobs[0].id,
        json!({"outcome": "success", "output": "", "applied": ["curl"]}),
    )
    .await;

    let jobs = poll(&app).await;
    let JobKind::Check { checks } = &jobs[0].kind else {
        panic!("{jobs:?}")
    };
    assert_eq!(checks, &[ServiceCheck::Port { port: 443 }]);
    let failed = json!({"outcome": "failed", "output": "", "failed": ["port 443 : port fermé"], "error": "ne répond pas : port 443 : port fermé"});
    finish(&app, jobs[0].id, failed).await;
    let open = || async {
        let l: Vec<String> = sqlx::query_scalar(
            "SELECT kind FROM alerts WHERE host_id = 'a' AND resolved_at IS NULL",
        )
        .fetch_all(&app.st.db)
        .await
        .unwrap();
        l
    };
    assert_eq!(open().await, ["check_failed"]);
    let v = app.get(&app.admin, "/hosts/a").await.1["host"].clone();
    assert_eq!(v["state"], "error");

    // La vérification suivante passe : l'alerte se ferme.
    assert_eq!(act(&app, "check").await.0, 200);
    let jobs = poll(&app).await;
    let ok = json!({"outcome": "success", "output": "", "applied": ["port 443"]});
    finish(&app, jobs[0].id, ok).await;
    assert!(open().await.is_empty());

    // Un patch sans rien d'appliqué ne lance pas de vérification ; avec un redémarrage, elle
    // attend le retour de la machine.
    act(&app, "upgrade").await;
    let id = poll(&app).await[0].id;
    finish(&app, id, json!({"outcome": "success", "output": ""})).await;
    assert!(poll(&app).await.is_empty());
    act(&app, "upgrade").await;
    let id = poll(&app).await[0].id;
    let r = json!({"outcome": "success", "output": "", "applied": ["linux"], "rebooting": true});
    finish(&app, id, r).await;
    assert!(poll(&app).await.is_empty());
    send(&app, json!({"boot_time": "2026-12-30T09:00:00Z"})).await;
    assert!(matches!(poll(&app).await[0].kind, JobKind::Check { .. }));
}

#[tokio::test]
async fn disks_and_end_of_support_are_reported_once() {
    let app = App::new("disques").await;
    app.fleet().await;
    app.sql("DELETE FROM jobs; DELETE FROM alerts; DELETE FROM hosts WHERE id <> 'a';")
        .await;
    let disk = |pending: u64, passed: bool| {
        json!({"smart": {"disks": [
            {"device": "/dev/sda", "serial": "S1", "passed": true},
            {"device": "/dev/sdb", "serial": "S2", "passed": passed, "pending": pending}]}})
    };
    send(&app, disk(0, true)).await;
    assert!(app.st.notices.titles().is_empty());
    send(&app, disk(1, true)).await;
    send(&app, disk(2, true)).await;
    assert_eq!(app.st.notices.titles(), ["srv-a : disque en mauvais état"]);
    let v = app.get(&app.admin, "/hosts/a").await.1["host"].clone();
    assert_eq!(v["disk_health"]["disks"][1]["state"], "worn");
    assert_eq!(
        v["disk_health"]["disks"][1]["why"],
        json!(["2 secteurs en attente"])
    );
    assert_eq!(v["support"]["name"], "Debian 13");
    // L'état empire : prévenu de nouveau, alerte critique.
    send(&app, disk(2, false)).await;
    assert_eq!(app.st.notices.titles().len(), 2);
    let a: (String, String) =
        sqlx::query_as("SELECT kind, severity FROM alerts WHERE resolved_at IS NULL")
            .fetch_one(&app.st.db)
            .await
            .unwrap();
    assert_eq!(a, ("disk_failing".into(), "critical".into()));

    let old = json!({"os_info": {"name": "Debian GNU/Linux 10 (buster)", "version": "10.13", "kernel": "4.19", "arch": "x86_64"}});
    send(&app, old).await;
    for _ in 0..2 {
        crate::alerts::check_fleet(&app.st).await.unwrap();
    }
    let titles = app.st.notices.titles();
    assert_eq!(titles.len(), 3, "{titles:?}");
    assert_eq!(titles[2], "srv-a : fin de support du système");
}

#[tokio::test]
async fn repositories_and_flaws_of_a_host() {
    let app = App::new("depots").await;
    app.fleet().await;
    app.sql(
        "INSERT INTO cves (product, package, cve, fixed, score, exploited, list) VALUES
           ('debian:13', 'curl', 'CVE-2026-1', '8.14.1-2+deb13u1', 9.8, 1, 'debian:13'),
           ('debian:13', 'curl', 'CVE-2020-1', '7.0-1', 5.0, 0, 'debian:13');",
    )
    .await;
    assert_eq!(app.get(&app.admin, "/hosts/a/repos").await.1, Value::Null);
    let repos = |e: Value| json!([{"url": "http://deb.debian.org/debian", "suite": "trixie", "components": ["main"], "error": e}]);
    let up = json!([{"id": "curl", "name": "curl", "source": "apt", "current_version": "8.14.1-2", "new_version": "8.14.1-2+deb13u1",
        "repo": "http://security.debian.org/debian-security trixie-security",
        "source_package": {"name": "curl", "current": "8.14.1-2", "new": "8.14.1-2+deb13u1"}}]);
    send(
        &app,
        json!({"repos": repos(json!("Could not resolve 'deb.debian.org'")), "updates": up}),
    )
    .await;
    // Après un patch, les dépôts n'ont pas été interrogés : la dernière erreur reste.
    send(
        &app,
        json!({"repos": repos(Value::Null), "refreshed": false, "updates": up}),
    )
    .await;
    let r = app.get(&app.admin, "/hosts/a/repos").await.1;
    assert_eq!(r[0]["error"], "Could not resolve 'deb.debian.org'");
    let l = app.get(&app.admin, "/hosts/a/updates").await.1;
    assert_eq!(
        l[0]["repo"],
        "http://security.debian.org/debian-security trixie-security"
    );
    assert_eq!(
        l[0]["cves"],
        json!([{"id": "CVE-2026-1", "score": 9.8, "exploited": true}])
    );
    let h = app.get(&app.admin, "/hosts/a").await.1["host"].clone();
    assert_eq!(h["exploited_updates"], 1);
    let prod = app.group(json!({"patches": "read"}), &[2]).await;
    let other = app.user("autre", "custom", &[prod]).await;
    assert_eq!(app.get(&other, "/hosts/a/repos").await.0, 404);
}

#[tokio::test]
async fn smartmontools_only_where_it_is_missing() {
    let app = App::new("smartmontools").await;
    app.fleet().await;
    app.sql("DELETE FROM jobs;").await;
    send(&app, json!({})).await;
    assert_eq!(act(&app, "disk_tools").await.0, 400);
    send(&app, json!({"smart": {"disks": [], "tool_missing": true}})).await;
    let reader = app
        .group(json!({"hosts": "write", "patches": "read"}), &[1])
        .await;
    let reader = app.user("lecteur", "custom", &[reader]).await;
    let b = json!({"action": "disk_tools"});
    let r = app
        .call(Some(&reader), "POST", "/hosts/a/actions", b.clone())
        .await;
    assert_eq!(r.0, 403);
    let bulk = json!({"action": "disk_tools", "host_ids": ["a", "b"]});
    let r = app
        .call(Some(&app.admin), "POST", "/hosts/bulk", bulk)
        .await
        .1;
    assert_eq!(r["created"].as_array().unwrap().len(), 1, "{r}");
    let jobs = poll(&app).await;
    assert!(matches!(jobs[0].kind, JobKind::DiskTools));
    finish(
        &app,
        jobs[0].id,
        json!({"outcome": "success", "output": "", "applied": ["smartmontools"], "failed": [], "reboot_required": false}),
    )
    .await;
    // L'outil est là : plus rien à installer.
    send(
        &app,
        json!({"smart": {"disks": [{"device": "/dev/sda", "passed": true}]}}),
    )
    .await;
    assert_eq!(act(&app, "disk_tools").await.0, 400);
}

#[tokio::test]
async fn flaw_lists_have_a_limit() {
    let app = App::new("conservation").await;
    app.fleet().await;
    let put = |b: Value| app.call(Some(&app.admin), "PUT", "/integrations/cve", b);
    let days =
        || async { app.get(&app.admin, "/integrations").await.1["cve"]["keep_days"].clone() };
    assert_eq!(days().await, 7);
    assert_eq!(put(json!({"enabled": true, "keep_days": 0})).await.0, 400);
    assert_eq!(put(json!({"enabled": true, "keep_days": 91})).await.0, 400);
    assert_eq!(put(json!({"enabled": true, "keep_days": 3})).await.0, 204);
    assert_eq!(days().await, 3);
    // Arrêter puis relancer garde la durée choisie.
    assert_eq!(put(json!({"enabled": false})).await.0, 204);
    assert_eq!(put(json!({"enabled": true})).await.0, 204);
    assert_eq!(days().await, 3);
}
