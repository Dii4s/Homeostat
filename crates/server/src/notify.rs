//! Notifications : chaque événement part vers le webhook de `server.toml` et vers les
//! contacts réglés dans la console (voir `contacts.rs`).

use crate::contacts::{self, Level, Notice};
use crate::state::AppState;
use serde_json::{json, Value};

fn post(st: &AppState, mut body: Value) {
    st.language.json(&mut body);
    let http = st.http.clone();
    let url = st.cfg.notify.webhook_url.clone();
    tokio::spawn(async move {
        if let Err(e) = http
            .post(&url)
            .json(&body)
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            tracing::warn!("webhook: {e}");
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn job_finished(
    st: &AppState,
    host: &str,
    job_id: i64,
    kind: &str,
    success: bool,
    applied: usize,
    error: Option<&str>,
) {
    let text = if success && kind == "check" {
        format!("✅ Homeostat — {host} : job #{job_id} ({kind}) réussi, tout répond.")
    } else if success && kind == "disk_tools" {
        format!("✅ Homeostat — {host} : job #{job_id} ({kind}) réussi.")
    } else if success {
        format!("✅ Homeostat — {host} : job #{job_id} ({kind}) réussi, {applied} mise(s) à jour appliquée(s).")
    } else {
        format!(
            "❌ Homeostat — {host} : job #{job_id} ({kind}) en échec : {}",
            error.unwrap_or("voir le journal")
        )
    };
    let what = match kind {
        "repair" => "réparation",
        "reboot" => "redémarrage",
        "containers" => "mise à jour des conteneurs",
        "agent" => "mise à jour de l'agent",
        "check" => "vérification des services",
        "disk_tools" => "installation de smartmontools",
        _ => "patch",
    };
    let body = json!({
        "text": text,
        "content": text,
        "event": if success { "job.success" } else { "job.failed" },
        "host": host,
        "job_id": job_id,
        "kind": kind,
        "applied": applied,
    });
    contacts::push(
        st,
        Notice {
            topic: if success {
                "patch_success"
            } else {
                "patch_failed"
            },
            level: if success {
                Level::Good
            } else {
                Level::Critical
            },
            title: format!(
                "{host} : {what} {}",
                if success { "sans erreur" } else { "en échec" }
            ),
            text: match error {
                Some(e) if !success => e.to_string(),
                _ if kind == "upgrade" || kind == "containers" => {
                    format!("{applied} mise(s) à jour appliquée(s)")
                }
                _ => String::new(),
            },
            link: format!("{}/#/jobs/{job_id}", st.cfg.web_url()),
            body: body.clone(),
        },
    );
    let n = &st.cfg.notify;
    if n.webhook_url.is_empty() || (success && !n.on_success) || (!success && !n.on_failure) {
        return;
    }
    post(st, body);
}

/// Catégorie (choisie dans les contacts), gravité et titre d'un événement de host.
fn describe(event: &str) -> (&'static str, Level, &'static str) {
    match event {
        "host.offline" => ("presence", Level::Warning, "hors ligne"),
        "host.online" => ("presence", Level::Good, "de nouveau en ligne"),
        "host.disk_low" => ("disk", Level::Warning, "disque presque plein"),
        "host.disk_failing" => ("disk", Level::Critical, "disque en mauvais état"),
        "host.support" => ("support", Level::Warning, "fin de support du système"),
        "host.reboot_timeout" => ("reboot", Level::Critical, "redémarrage non confirmé"),
        "host.reboot_failed_units" => ("reboot", Level::Warning, "services en échec"),
        "host.rebooted" => ("reboot", Level::Good, "revenue après redémarrage"),
        "host.docker_missing" => ("docker", Level::Warning, "Docker inutilisable"),
        _ => ("presence", Level::Warning, "événement"),
    }
}

/// Événement d'un host (`host.offline`, `host.online`, `host.disk_low`…).
pub fn host_event(st: &AppState, event: &str, host_id: &str, host: &str, text: &str, extra: Value) {
    let mut body = json!({ "text": text, "content": text, "event": event, "host": host });
    if let (Some(b), Value::Object(e)) = (body.as_object_mut(), extra) {
        b.extend(e);
    }
    let (topic, level, title) = describe(event);
    contacts::push(
        st,
        Notice {
            topic,
            level,
            title: format!("{host} : {title}"),
            text: text.split_once(" — ").map_or(text, |(_, t)| t).to_string(),
            link: format!("{}/#/hosts/{host_id}", st.cfg.web_url()),
            body: body.clone(),
        },
    );
    if !st.cfg.notify.webhook_url.is_empty() && st.cfg.notify.on_host_events {
        post(st, body);
    }
}

/// Version publiée par un projet suivi, pas encore proposée par son dépôt.
pub fn release(st: &AppState, name: &str, version: &str, text: &str, url: &str) {
    let title = format!("{name} {version} est publiée sur GitHub");
    let line = format!("📦 Homeostat — {title}. {text}");
    let body = json!({
        "text": line, "content": line, "event": "release.available",
        "project": name, "version": version, "url": url,
    });
    contacts::push(
        st,
        Notice {
            topic: "release",
            level: Level::Good,
            title,
            text: text.to_string(),
            link: url.to_string(),
            body: body.clone(),
        },
    );
    if !st.cfg.notify.webhook_url.is_empty() && st.cfg.notify.on_host_events {
        post(st, body);
    }
}
