//! Tout le parc répond en même temps : aucune écriture ne doit être refusée par la base.

use super::*;
use crate::agent_api::{inventory, job_result, AgentHost};
use axum::extract::{Path, State};
use axum::Json;

const HOSTS: usize = 12;
const ROUNDS: usize = 3;

fn host(i: usize) -> AgentHost {
    AgentHost {
        id: format!("h{i}"),
        name: format!("srv-{i}"),
        group_id: None,
        fingerprint: String::new(),
        cert_expires_at: None,
        cert_is_current: true,
    }
}

/// Un inventaire réaliste. Un tour sur deux : service en panne et Docker absent, pour que les
/// alertes et les conteneurs s'écrivent aussi.
fn report(i: usize, round: usize) -> Value {
    let bad = (i + round).is_multiple_of(2);
    let packages: Vec<Value> = (0..1500)
        .map(|p| json!({"name": format!("paquet-{p}"), "version": format!("1.{round}"), "source": "apt"}))
        .collect();
    let updates: Vec<Value> = (0..20)
        .map(|p| {
            json!({"id": format!("paquet-{p}"), "name": format!("paquet-{p}"), "current_version": "1",
                   "new_version": "2", "source": "apt", "security": p < 5})
        })
        .collect();
    json!({
        "hostname": format!("srv-{i}"), "os": "debian",
        "os_info": {"name": "Debian 13", "version": "13", "kernel": "6.12", "arch": "x86_64"},
        "packages": packages, "updates": updates, "reboot_required": false, "refreshed": true,
        "agent_version": "0.3.11", "collected_at": "2026-12-29T13:51:31Z",
        "failed_units": if bad { json!(["nginx.service"]) } else { json!([]) },
        "docker": {"containers": [
            {"name": "web", "image": "nginx:1", "project": "web", "service": "web", "running": true, "state": "up_to_date"}
        ]},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn whole_fleet_scans_at_once() {
    let app = App::new("affluence").await;
    for i in 0..HOSTS {
        sqlx::query(
            "INSERT INTO hosts (id, name, os, status, docker) VALUES (?, ?, 'debian', 'active', 1)",
        )
        .bind(format!("h{i}"))
        .bind(format!("srv-{i}"))
        .execute(&app.st.db)
        .await
        .unwrap();
    }
    for round in 0..ROUNDS {
        let mut agents = tokio::task::JoinSet::new();
        for i in 0..HOSTS {
            let st = app.st.clone();
            agents.spawn(async move {
                let job: i64 = sqlx::query_scalar(
                    "INSERT INTO jobs (host_id, kind, params, trigger, requested_by, status, created_at)
                     VALUES (?, 'scan', '{}', 'manual', 'chef', 'running', '2026-12-29T13:51:00Z') RETURNING id",
                )
                .bind(format!("h{i}"))
                .fetch_one(&st.db)
                .await
                .map_err(|e| format!("srv-{i}, tâche : {e}"))?;
                let inv = serde_json::from_value(report(i, round)).unwrap();
                inventory(State(st.clone()), host(i), Json(inv))
                    .await
                    .map_err(|e| format!("srv-{i}, inventaire : {}", e.1))?;
                let res = json!({"outcome": "success", "output": "Inventaire"});
                let res = serde_json::from_value(res).unwrap();
                job_result(State(st), host(i), Path(job), Json(res))
                    .await
                    .map_err(|e| format!("srv-{i}, résultat : {}", e.1))
            });
        }
        // Le relevé périodique du serveur tombe au même moment.
        let st = app.st.clone();
        agents.spawn(async move {
            crate::alerts::check_fleet(&st)
                .await
                .map_err(|e| format!("relevé du parc : {e}"))?;
            Ok(axum::http::StatusCode::OK)
        });
        let refused: Vec<String> = agents
            .join_all()
            .await
            .into_iter()
            .filter_map(Result::err)
            .collect();
        assert!(refused.is_empty(), "tour {round} : {refused:#?}");
        // Les alertes ne remontent pas leurs erreurs : leur état doit être celui de l'inventaire.
        let expected: Vec<String> = (0..HOSTS)
            .filter(|i| (i + round).is_multiple_of(2))
            .map(|i| format!("h{i}"))
            .collect();
        let mut open: Vec<String> = sqlx::query_scalar(
            "SELECT host_id FROM alerts WHERE kind = 'failed_units' AND resolved_at IS NULL",
        )
        .fetch_all(&app.st.db)
        .await
        .unwrap();
        open.sort_by_key(|h| h[1..].parse::<usize>().unwrap());
        assert_eq!(open, expected, "alertes du tour {round}");
    }
    let (packages, updates, containers, done): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM packages WHERE version = '1.2'), (SELECT COUNT(*) FROM updates),
           (SELECT COUNT(*) FROM containers), (SELECT COUNT(*) FROM jobs WHERE status = 'success')",
    )
    .fetch_one(&app.st.db)
    .await
    .unwrap();
    let n = HOSTS as i64;
    assert_eq!(
        (packages, updates, containers, done),
        (1500 * n, 20 * n, n, n * ROUNDS as i64)
    );
}
