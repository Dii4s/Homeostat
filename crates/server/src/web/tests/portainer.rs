//! Intégration Portainer, face à un faux Portainer qui se comporte comme la 2.45.6 : il répond
//! avant la fin, recrée tous les conteneurs de la stack, et donne la main sur Docker.

use super::*;
use crate::integrations::portainer;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "ptr_CLE-SECRETE";
const PASS: &str = "MDP-DE-LA-STACK";

#[derive(Default, Clone)]
struct Fake(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    stacks: BTreeMap<i64, FakeStack>,
    containers: Vec<FakeContainer>,
    /// Étiquette → image, sur la machine.
    tags: BTreeMap<String, String>,
    /// Étiquette → image, dans le registre.
    registry: BTreeMap<String, String>,
    /// Images qui ne démarrent pas.
    broken: Vec<String>,
    puts: Vec<(i64, Value)>,
    calls: Vec<String>,
    /// Le déploiement ne se termine pas tant que c'est vrai.
    hold: bool,
    /// Le prochain déploiement est interrompu, conteneurs arrêtés.
    interrupt: bool,
    down: bool,
    n: usize,
}

struct FakeStack {
    name: &'static str,
    status: i64,
    /// Service, étiquette d'image, service dont il prend le réseau.
    services: Vec<(&'static str, &'static str, Option<&'static str>)>,
    git: bool,
    pending: Option<bool>,
    message: String,
}

#[derive(Clone)]
struct FakeContainer {
    id: String,
    name: String,
    image: String,
    image_id: String,
    stack: Option<&'static str>,
    running: bool,
    looping: bool,
    network: String,
}

impl Inner {
    fn deploy(&mut self, id: i64, pull: bool) {
        let s = &self.stacks[&id];
        let (name, services) = (s.name, s.services.clone());
        for (service, image, net) in services {
            if pull {
                let new = self.registry[image].clone();
                self.tags.insert(image.into(), new);
            }
            let image_id = self.tags[image].clone();
            let network = net.map_or("bridge".into(), |n| {
                let parent = self.containers.iter().find(|c| c.name == n).unwrap();
                format!("container:{}", parent.id)
            });
            self.containers.retain(|c| c.name != service);
            self.n += 1;
            let looping = self.broken.contains(&image_id);
            self.containers.push(FakeContainer {
                id: format!("{:064}", self.n),
                name: service.into(),
                image: image.into(),
                image_id,
                stack: Some(name),
                running: true,
                looping,
                network,
            });
        }
        self.stacks.get_mut(&id).unwrap().status = 1;
    }
}

fn stack_json(id: i64, s: &FakeStack) -> Value {
    json!({
        "Id": id, "Name": s.name, "Type": 2, "Status": s.status, "EndpointId": 1,
        "Env": [{"name": "PASS", "value": PASS}],
        "GitConfig": if s.git { json!({"ReferenceName": "refs/heads/main"}) } else { Value::Null },
        "DeploymentStatus": [{"Status": s.status, "Message": s.message}],
    })
}

impl Fake {
    /// app (web et db), joal qui passe par le réseau de vpn, une stack arrêtée, Homeostat,
    /// et Portainer lui-même.
    async fn start() -> (Fake, String) {
        let f = Fake::default();
        {
            let mut s = f.0.lock().unwrap();
            type Services = Vec<(&'static str, &'static str, Option<&'static str>)>;
            let list: [(&str, i64, bool, Services); 6] = [
                (
                    "app",
                    1,
                    true,
                    vec![("db", "db:1", None), ("web", "web:1", None)],
                ),
                ("vpn", 1, true, vec![("vpn", "vpn:1", None)]),
                ("joal", 1, true, vec![("joal", "joal:1", Some("vpn"))]),
                ("arretee", 2, true, vec![]),
                (
                    "patch",
                    1,
                    true,
                    vec![("homeostat", "homeostat:0.3.8", None)],
                ),
                ("editeur", 1, false, vec![("ed", "ed:1", None)]),
            ];
            for (i, (name, status, git, services)) in list.into_iter().enumerate() {
                for (_, image, _) in &services {
                    s.registry
                        .insert(image.to_string(), format!("sha256:{image}-a"));
                    s.tags
                        .insert(image.to_string(), format!("sha256:{image}-a"));
                }
                let id = i as i64 + 1;
                s.stacks.insert(
                    id,
                    FakeStack {
                        name,
                        status,
                        services,
                        git,
                        pending: None,
                        message: String::new(),
                    },
                );
                if status == 1 {
                    s.deploy(id, false);
                }
            }
            s.containers.push(FakeContainer {
                id: "p".repeat(64),
                name: "portainer".into(),
                image: "portainer/portainer-ce:2".into(),
                image_id: "sha256:p".into(),
                stack: None,
                running: true,
                looping: false,
                network: "bridge".into(),
            });
        }
        let me = f.clone();
        let app = Router::new().fallback(move |r: axum::extract::Request| {
            let me = me.clone();
            async move {
                let (p, b) = r.into_parts();
                let b = axum::body::to_bytes(b, 1 << 20).await.unwrap();
                me.answer(p, serde_json::from_slice(&b).unwrap_or(Value::Null))
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        (f, url)
    }

    fn answer(&self, r: axum::http::request::Parts, body: Value) -> axum::response::Response {
        let mut s = self.0.lock().unwrap();
        let s = &mut *s;
        let path = r.uri.path().trim_start_matches("/api").to_string();
        let method = r.method.as_str();
        s.calls.push(format!("{method} {path}"));
        let reply = |code: u16, v: Value| {
            axum::response::Response::builder()
                .status(code)
                .body(Body::from(v.to_string()))
                .unwrap()
        };
        let missing = || reply(404, json!({"message": "No such object"}));
        if s.down {
            return reply(502, json!({}));
        }
        if path == "/system/status" {
            return reply(200, json!({"Version": "2.45.6"}));
        }
        if r.headers.get("x-api-key").is_none_or(|k| k != KEY) {
            return reply(401, json!({"message": "Invalid JWT token"}));
        }
        // Le déploiement avance à chaque lecture, jamais avant la réponse au PUT.
        if method == "GET" && path.starts_with("/stacks/") && !s.hold {
            let id: i64 = path[8..].parse().unwrap();
            if let Some(pull) = s.stacks.get_mut(&id).and_then(|x| x.pending.take()) {
                if std::mem::take(&mut s.interrupt) {
                    let x = s.stacks.get_mut(&id).unwrap();
                    (x.status, x.message) = (4, format!("coupé, PASS={PASS}"));
                    let name = x.name;
                    let mine = |c: &&mut FakeContainer| c.stack == Some(name);
                    s.containers
                        .iter_mut()
                        .filter(mine)
                        .for_each(|c| c.running = false);
                } else {
                    s.deploy(id, pull);
                }
            }
        }
        let docker = path.strip_prefix("/endpoints/1/docker");
        match (method, path.as_str(), docker) {
            ("GET", "/users/me", _) => reply(200, json!({"Role": 1})),
            ("GET", "/endpoints", _) => reply(200, json!([{"Id": 1, "Name": "local", "Type": 1}])),
            ("GET", "/stacks", _) => reply(
                200,
                s.stacks.iter().map(|(i, x)| stack_json(*i, x)).collect(),
            ),
            ("PUT", p, _) => {
                let id: i64 = p.split('/').nth(2).unwrap().parse().unwrap();
                let pull = body["pullImage"] == json!(true);
                s.puts.push((id, body));
                let x = s.stacks.get_mut(&id).unwrap();
                (x.status, x.pending) = (3, Some(pull));
                reply(200, stack_json(id, x))
            }
            ("GET", p, None) if p.starts_with("/stacks/") => {
                let id: i64 = p[8..].parse().unwrap();
                reply(200, stack_json(id, &s.stacks[&id]))
            }
            ("GET", _, Some("/containers/json")) => reply(
                200,
                s.containers.iter().map(|c| json!({"Id": c.id})).collect(),
            ),
            ("GET", _, Some(p)) if p.starts_with("/containers/") && p.ends_with("/logs") => {
                reply(200, json!(format!("je plante avec {PASS}")))
            }
            ("GET", _, Some(p)) if p.starts_with("/containers/") => {
                let id = p.split('/').nth(2).unwrap();
                let Some(c) = s.containers.iter().find(|c| c.id == id) else {
                    return missing();
                };
                let mut labels =
                    json!({"org.opencontainers.image.version": c.image_id.rsplit('-').next()});
                if let Some(name) = c.stack {
                    labels["com.docker.compose.project"] = json!(name);
                    labels["com.docker.compose.service"] = json!(c.name);
                }
                reply(
                    200,
                    json!({
                        "Id": c.id, "Name": format!("/{}", c.name), "Image": c.image_id,
                        "Config": {"Image": c.image, "Labels": labels, "Env": [format!("PASS={PASS}")]},
                        "State": {"Running": c.running, "Restarting": c.looping, "ExitCode": if c.looping { 3 } else { 0 }},
                        "RestartCount": c.looping as i32, "HostConfig": {"NetworkMode": c.network},
                    }),
                )
            }
            ("POST", _, Some(p)) if p.starts_with("/containers/") => {
                reply(201, json!({"Id": "x1"}))
            }
            ("POST", _, Some(p)) if p.starts_with("/exec/") => reply(200, json!(" tun0: 0 0")),
            ("GET", _, Some(p)) if p.starts_with("/distribution/") => {
                let image = p[14..].trim_end_matches("/json");
                match s.registry.get(image) {
                    Some(d) => reply(200, json!({"Descriptor": {"digest": d}})),
                    None => reply(500, json!({"message": "manifest unknown"})),
                }
            }
            ("GET", _, Some("/images/json")) => reply(
                200,
                s.tags.keys().map(|t| json!({"RepoTags": [t]})).collect(),
            ),
            (_, _, Some(p)) if p.starts_with("/images/") => {
                let name = p[8..].trim_end_matches("/json").trim_end_matches("/tag");
                let known = s.tags.get(name).cloned().or_else(|| {
                    let used = s.containers.iter().any(|c| c.image_id == name);
                    (used || s.tags.values().any(|i| i == name)).then(|| name.to_string())
                });
                let Some(id) = known else { return missing() };
                match method {
                    "GET" => {
                        let tags: Vec<&String> = s
                            .tags
                            .iter()
                            .filter(|(_, i)| **i == id)
                            .map(|(t, _)| t)
                            .collect();
                        reply(
                            200,
                            json!({"Id": id, "RepoTags": tags, "RepoDigests": [format!("x@{id}")]}),
                        )
                    }
                    "POST" => {
                        let q =
                            axum::extract::Query::<BTreeMap<String, String>>::try_from_uri(&r.uri)
                                .unwrap();
                        s.tags.insert(format!("{}:{}", q["repo"], q["tag"]), id);
                        reply(201, json!({}))
                    }
                    _ => {
                        let last = s.tags.values().filter(|i| **i == id).count() < 2;
                        if last && s.containers.iter().any(|c| c.image_id == id) {
                            return reply(409, json!({"message": "conflict"}));
                        }
                        s.tags.retain(|t, i| t != name && *i != name);
                        reply(200, json!([]))
                    }
                }
            }
            _ => missing(),
        }
    }

    fn set(&self, f: impl FnOnce(&mut Inner)) {
        f(&mut self.0.lock().unwrap());
    }
    fn publish(&self, image: &str, v: &str, ok: bool) {
        self.set(|s| {
            let id = format!("sha256:{image}-{v}");
            s.registry.insert(image.into(), id.clone());
            if !ok {
                s.broken.push(id);
            }
        });
    }
    fn image_of(&self, name: &str) -> String {
        let s = self.0.lock().unwrap();
        let c = s.containers.iter().find(|c| c.name == name).unwrap();
        c.image_id.clone()
    }
    /// Stacks redéployées, et avec ou sans téléchargement.
    fn puts(&self) -> Vec<(i64, bool)> {
        let s = self.0.lock().unwrap();
        let one = |(i, b): &(i64, Value)| (*i, b["pullImage"] == json!(true));
        s.puts.iter().map(one).collect()
    }
    fn tags(&self) -> Vec<String> {
        let s = self.0.lock().unwrap();
        s.tags
            .keys()
            .filter(|t| t.starts_with("homeostat-"))
            .cloned()
            .collect()
    }
}

impl App {
    async fn portainer(name: &str) -> (App, Fake) {
        let app = App::new(name).await;
        app.sql("INSERT INTO hosts (id, name, os, status) VALUES ('h','docker','debian','active')")
            .await;
        let (fake, url) = Fake::start().await;
        let (c, v) = app
            .admin_call(
                "POST",
                "/integrations/portainer",
                json!({"name": "Maison", "url": url, "key": KEY, "host_id": "h", "env_id": 1}),
            )
            .await;
        assert_eq!((c, &v["error"]), (200, &Value::Null), "{v}");
        (app, fake)
    }
    async fn admin_call(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.call(Some(&self.admin), method, path, body).await
    }
    async fn stack(&self, name: &str) -> Value {
        let (_, v) = self.get(&self.admin, "/hosts/h/portainer").await;
        let list = v["stacks"].as_array().unwrap();
        list.iter().find(|s| s["name"] == name).unwrap().clone()
    }
    async fn check(&self) {
        let (c, v) = self
            .admin_call("POST", "/portainer/1/check", json!({}))
            .await;
        assert_eq!((c, &v["error"]), (200, &Value::Null), "{v}");
    }
    async fn redeploy(&self, stacks: &[i64]) -> i64 {
        let (c, v) = self
            .admin_call("POST", "/portainer/1/update", json!({"stacks": stacks}))
            .await;
        assert_eq!(c, 200, "{v}");
        v["job_id"].as_i64().unwrap()
    }
    async fn done(&self, job: i64) -> Value {
        for _ in 0..1000 {
            let (_, v) = self.get(&self.admin, &format!("/jobs/{job}")).await;
            if ["success", "failed", "cancelled"].contains(&v["status"].as_str().unwrap()) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job {job} jamais fini");
    }
}

#[tokio::test]
async fn portainer_updates_only_what_it_should() {
    let (app, fake) = App::portainer("portainer").await;
    portainer::spawn(app.st.clone());

    // Rien de nouveau : rien à faire, et rien n'est demandé.
    assert_eq!(app.stack("app").await["why"], "à jour");
    let up = |ids: Value| app.admin_call("POST", "/portainer/1/update", json!({"stacks": ids}));
    assert_eq!(up(json!([1])).await.0, 400);

    fake.publish("web:1", "b", true);
    fake.publish("homeostat:0.3.8", "b", true);
    fake.publish("ed:1", "b", true);
    app.check().await;
    let s = app.stack("app").await;
    assert_eq!(s["ready"], true);
    assert_eq!(s["containers"][1]["state"], "available");
    // Manuel par défaut, même si la politique du host est automatique.
    assert_eq!(s["auto"], false);
    for (id, name, why) in [
        (4, "arretee", "jamais"),
        (5, "patch", "Homeostat lui-même"),
        (6, "editeur", "Git"),
    ] {
        let s = app.stack(name).await;
        assert!(s["why"].as_str().unwrap().contains(why), "{s}");
        assert_eq!(up(json!([id])).await.0, 400);
    }
    let (_, v) = app.get(&app.admin, "/hosts/h/portainer").await;
    assert_eq!(v["others"][0]["name"], "portainer");
    assert_eq!(v["others"][0]["state"], "unmanaged");

    // Un conteneur banni passerait avec le reste de la stack : elle attend.
    let ban = json!({"pattern": "docker:web"});
    app.admin_call("POST", "/hosts/h/bans", ban).await;
    let (_, bans) = app.get(&app.admin, "/hosts/h/bans").await;
    assert!(app.stack("app").await["why"]
        .as_str()
        .unwrap()
        .contains("banni"));
    app.admin_call(
        "DELETE",
        &format!("/hosts/h/bans/{}", bans[0]["id"]),
        json!({}),
    )
    .await;

    let job = app.done(app.redeploy(&[1]).await).await;
    assert_eq!(job["status"], "success", "{job}");
    assert_eq!(job["applied"], json!(["web"]));
    assert_eq!(fake.image_of("web"), "sha256:web:1-b");
    assert_eq!(fake.puts(), [(1, true)]);
    {
        // Les variables repartent telles quelles : sinon Portainer les efface.
        let s = fake.0.lock().unwrap();
        assert_eq!(s.puts[0].1["env"], json!([{"name": "PASS", "value": PASS}]));
        assert_eq!(s.puts[0].1["prune"], false);
        assert_eq!(s.puts[0].1["repositoryReferenceName"], "refs/heads/main");
    }
    // Ancienne image supprimée, celles en service gardées.
    let gone = "DELETE /endpoints/1/docker/images/sha256:db:1-a";
    assert!(!fake.0.lock().unwrap().calls.iter().any(|c| c == gone));
    assert_eq!(fake.tags(), Vec::<String>::new());
    assert_eq!(app.stack("app").await["why"], "à jour");
    let audit: String = sqlx::query_scalar(
        "SELECT GROUP_CONCAT(actor || ' ' || details, '; ') FROM audit_log WHERE action = 'job.success'",
    )
    .fetch_one(&app.st.db)
    .await
    .unwrap();
    assert!(audit.starts_with("chef") && audit.contains("web : web:1 a (web:1-a) → b (web:1-b)"));
}

#[tokio::test]
async fn portainer_failed_version_is_rolled_back() {
    let (app, fake) = App::portainer("portainer-echec").await;
    portainer::spawn(app.st.clone());
    fake.publish("web:1", "b", false);
    app.check().await;
    let job = app.done(app.redeploy(&[1]).await).await;
    assert_eq!(job["status"], "failed");
    let error = job["error"].as_str().unwrap();
    assert!(
        error.contains("l'ancienne version a été remise") && error.contains("base de données"),
        "{error}"
    );
    assert_eq!(fake.puts(), [(1, true), (1, false)]);
    assert_eq!(fake.image_of("web"), "sha256:web:1-a");
    assert_eq!(fake.tags(), Vec::<String>::new());
    let web = app.stack("app").await["containers"][1].clone();
    assert_eq!(web["rejected"], "sha256:web:1-b", "{web}");
    // La version refusée n'est pas réessayée seule.
    app.admin_call("PATCH", "/portainer/1/stacks/1", json!({"auto": true}))
        .await;
    let mut p = crate::policy::effective(&app.st.db, "h", None)
        .await
        .unwrap();
    p.containers = true;
    let jobs = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM jobs WHERE portainer_id = 1")
            .fetch_one(&app.st.db)
            .await
            .unwrap()
    };
    app.sql("UPDATE jobs SET finished_at = '2026-01-01T00:00:00Z'")
        .await;
    portainer::instant(&app.st, "h", "docker", &p)
        .await
        .unwrap();
    assert_eq!(jobs().await, 1);
    // La suivante, si ; et seulement pour les stacks où l'automatique est activé.
    fake.publish("web:1", "c", true);
    fake.publish("vpn:1", "b", true);
    app.check().await;
    portainer::instant(&app.st, "h", "docker", &p)
        .await
        .unwrap();
    let job = app.done(2).await;
    assert_eq!(job["applied"], json!(["web"]), "{job}");

    // Déploiement coupé, conteneurs arrêtés : ils sont remis en marche, sans accuser l'image.
    fake.publish("web:1", "d", true);
    fake.set(|s| s.interrupt = true);
    app.check().await;
    let job = app.done(app.redeploy(&[1]).await).await;
    assert!(job["error"]
        .as_str()
        .unwrap()
        .contains("le déploiement a échoué"));
    let web = app.stack("app").await["containers"][1].clone();
    assert_eq!(
        (&web["running"], &web["rejected"]),
        (&json!(true), &Value::Null)
    );

    // Ni la clé, ni les variables des stacks nulle part.
    let all = |p: &'static str| app.get(&app.admin, p);
    for p in [
        "/integrations",
        "/hosts/h/portainer",
        "/jobs/1",
        "/jobs/3",
        "/audit",
        "/alerts",
    ] {
        let text = all(p).await.1.to_string();
        assert!(!text.contains(PASS) && !text.contains(KEY), "{p} : {text}");
    }
    app.sql("PRAGMA wal_checkpoint(TRUNCATE)").await;
    let raw = std::fs::read(app.st.cfg.db_path()).unwrap();
    let raw = String::from_utf8_lossy(&raw);
    assert!(!raw.contains(PASS) && !raw.contains(KEY));
}

#[tokio::test]
async fn portainer_vpn_users_follow_and_order_is_kept() {
    let (app, fake) = App::portainer("portainer-vpn").await;
    portainer::spawn(app.st.clone());
    fake.publish("vpn:1", "b", true);
    fake.publish("web:1", "b", true);
    app.check().await;
    app.admin_call("PATCH", "/portainer/1/stacks/1", json!({"rank": 99}))
        .await;
    let job = app.done(app.redeploy(&[1, 2]).await).await;
    assert_eq!(job["status"], "success", "{job}");
    // Le VPN, joal qui passe par lui, puis celle réglée en dernier.
    assert_eq!(fake.puts(), [(2, true), (3, false), (1, true)]);
    let s = fake.0.lock().unwrap();
    let find = |n: &str| s.containers.iter().find(|c| c.name == n).unwrap();
    assert_eq!(
        find("joal").network,
        format!("container:{}", find("vpn").id)
    );
}

/// Le serveur s'arrête pendant un redéploiement : l'état réel est relu, rien n'est redemandé.
#[test]
fn portainer_job_survives_a_restart() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (app, fake) = App::portainer("portainer-coupure").await;
        fake.publish("web:1", "b", true);
        fake.publish("joal:1", "b", true);
        app.check().await;
        fake.set(|s| s.hold = true);
        let first = tokio::runtime::Runtime::new().unwrap();
        let st = app.st.clone();
        first.spawn(async move { portainer::spawn(st) });
        let job = app.redeploy(&[1, 3]).await;
        while fake.puts().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Un second clic, l'agent ou « Abandonner » ne s'en mêlent pas.
        let again = json!({"stacks": [1]});
        let (c, _) = app.admin_call("POST", "/portainer/1/update", again).await;
        assert_eq!(c, 409);
        let (c, _) = app
            .admin_call("POST", &format!("/jobs/{job}/cancel"), json!({}))
            .await;
        assert_eq!(c, 409);
        first.shutdown_background();
        fake.set(|s| s.hold = false);

        portainer::spawn(app.st.clone());
        let job = app.done(job).await;
        assert_eq!(job["applied"], json!(["web"]), "{job}");
        assert!(job["error"]
            .as_str()
            .unwrap()
            .contains("joal : pas commencé"));
        assert_eq!(fake.puts(), [(1, true)]);
    });
}

#[tokio::test]
async fn portainer_settings_protect_the_key() {
    let (app, fake) = App::portainer("portainer-cle").await;
    let (_, v) = app.get(&app.admin, "/integrations").await;
    let p = &v["portainer"][0];
    assert_eq!((&p["version"], &p["stacks"]), (&json!("2.45.6"), &json!(6)));
    let mut b = json!({"name": "Maison", "url": p["url"], "host_id": "h", "env_id": 1});
    // Adresse inchangée : la clé enregistrée sert encore.
    let put = |b: Value| app.admin_call("PUT", "/integrations/portainer/1", b);
    assert_eq!(put(b.clone()).await.0, 200);
    b["url"] = json!("http://127.0.0.1:1");
    let (c, v) = put(b.clone()).await;
    assert_eq!(c, 400, "{v}");
    b["id"] = json!(1);
    let test = |b: Value| app.admin_call("POST", "/integrations/portainer/test", b);
    assert_eq!(test(b.clone()).await.0, 400);
    b["url"] = p["url"].clone();
    let (_, v) = test(b.clone()).await;
    assert_eq!(
        (&v["admin"], &v["version"]),
        (&json!(true), &json!("2.45.6"))
    );
    b["key"] = json!("fausse");
    assert!(test(b).await.1["error"].to_string().contains("clé refusée"));

    // Panne : dite sur la carte, l'état connu reste affiché.
    fake.set(|s| s.down = true);
    app.admin_call("POST", "/portainer/1/check", json!({}))
        .await;
    let (_, v) = app.get(&app.admin, "/integrations").await;
    assert!(v["portainer"][0]["last_error"].is_string());
    assert_eq!(app.stack("app").await["containers"][0]["name"], "db");
    fake.set(|s| s.down = false);
    // Désactivé : plus aucun appel, ses conteneurs ne sont plus suivis.
    let off = json!({"enabled": false});
    app.admin_call("POST", "/integrations/portainer/1/enable", off)
        .await;
    let n = fake.0.lock().unwrap().calls.len();
    portainer::spawn(app.st.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.0.lock().unwrap().calls.len(), n);
    assert_eq!(
        app.get(&app.admin, "/hosts/h/portainer").await.1,
        Value::Null
    );
}

/// Certificat auto-signé : la clé ne part pas tant que son empreinte n'est pas acceptée, ni
/// s'il change ensuite.
#[tokio::test]
async fn portainer_certificate_is_pinned() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = App::new("portainer-tls").await;
    let seen = Arc::new(Mutex::new(String::new()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    let acceptor = || {
        let c = rcgen::generate_simple_self_signed(vec!["portainer".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(c.key_pair.serialize_der().into());
        let cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::pki::ring_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![c.cert.der().clone()], key)
                .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    };
    let cert = Arc::new(Mutex::new(acceptor()));
    let (seen2, cert2) = (seen.clone(), cert.clone());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (seen, a) = (seen2.clone(), cert2.lock().unwrap().clone());
            tokio::spawn(async move {
                let Ok(mut s) = a.accept(s).await else { return };
                let mut b = vec![0; 4096];
                let n = s.read(&mut b).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&b[..n]));
                let _ = s
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let test = |pin: Value| {
        let b = json!({"url": url, "key": KEY, "fingerprint": pin});
        app.admin_call("POST", "/integrations/portainer/test", b)
    };
    let (_, v) = test(Value::Null).await;
    assert_eq!(v["changed"], false, "{v}");
    assert!(!seen.lock().unwrap().contains(KEY));
    let pin = v["untrusted"].clone();
    let (_, v) = test(pin.clone()).await;
    assert!(v["error"].to_string().contains("clé refusée"), "{v}");
    assert!(seen.lock().unwrap().contains(KEY));

    *cert.lock().unwrap() = acceptor();
    seen.lock().unwrap().clear();
    let (_, v) = test(pin.clone()).await;
    assert_eq!(v["changed"], true, "{v}");
    assert_ne!(v["untrusted"], pin);
    assert!(!seen.lock().unwrap().contains(KEY));
}

/// L'agent et Portainer se partagent le host : chacun ses conteneurs, un job à la fois.
#[tokio::test]
async fn portainer_and_the_agent_share_the_host() {
    let (app, fake) = App::portainer("portainer-agent").await;
    app.sql("UPDATE hosts SET docker = 1").await;
    let c = |name: &str| {
        json!({"name": name, "image": "x:1", "project": null, "service": null, "running": true,
               "version": null, "state": "available", "current": "a", "latest": "b", "note": "vu par l'agent"})
    };
    let report = json!({"checks": [], "containers": [c("web"), c("autre")]});
    let report = serde_json::from_value(report).unwrap();
    for _ in 0..2 {
        crate::containers::save(&app.st.db, "h", &report)
            .await
            .unwrap();
        app.check().await;
    }
    assert_eq!(app.stack("app").await["containers"][1]["image"], "web:1");
    let (_, v) = app.get(&app.admin, "/hosts/h/containers").await;
    assert_eq!(names(&v).iter().filter(|n| **n == "web").count(), 1);
    // « Mettre à jour les conteneurs » de l'agent ne touche qu'aux siens.
    fake.publish("web:1", "b", true);
    app.check().await;
    let (_, v) = app
        .admin_call("POST", "/hosts/h/actions", json!({"action": "containers"}))
        .await;
    let (_, j) = app.get(&app.admin, &format!("/jobs/{}", v["job_id"])).await;
    assert_eq!(j["params"]["only"], json!(["autre"]), "{j}");

    // Tant qu'un des deux travaille, l'autre attend.
    let waiting = || async {
        sqlx::query_as::<_, (i64, String, Option<String>)>(crate::agent_api::QUEUED)
            .bind("h")
            .fetch_all(&app.st.db)
            .await
            .unwrap()
            .len()
    };
    assert_eq!(waiting().await, 1);
    app.sql("UPDATE jobs SET status = 'running'").await;
    let job = app.redeploy(&[1]).await;
    portainer::spawn(app.st.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.puts(), []);
    fake.set(|s| s.hold = true);
    app.sql("UPDATE jobs SET status = 'success' WHERE portainer_id IS NULL")
        .await;
    app.st.portainer_wake.notify_one();
    while fake.puts().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    app.admin_call("POST", "/hosts/h/actions", json!({"action": "scan"}))
        .await;
    app.sql("INSERT INTO jobs (host_id, kind, params, trigger, status, created_at) VALUES ('h','upgrade','{}','manual','queued','2026-01-01T00:00:00Z')")
        .await;
    assert_eq!(waiting().await, 1); // le scan, pas le patch
    fake.set(|s| s.hold = false);
    assert_eq!(app.done(job).await["status"], "success");
    assert_eq!(waiting().await, 2);
}
