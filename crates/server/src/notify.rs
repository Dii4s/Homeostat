//! Notifications webhook (Slack, Mattermost, Discord, Teams Workflows, Gotify via proxy, n8n…).

use crate::state::AppState;
use serde_json::{json, Value};

fn post(st: &AppState, body: Value) {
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

pub fn job_finished(
    st: &AppState,
    host: &str,
    job_id: i64,
    kind: &str,
    success: bool,
    applied: usize,
    error: Option<&str>,
) {
    let n = &st.cfg.notify;
    if n.webhook_url.is_empty() || (success && !n.on_success) || (!success && !n.on_failure) {
        return;
    }
    let text = if success {
        format!("✅ Homeostat — {host} : job #{job_id} ({kind}) réussi, {applied} mise(s) à jour appliquée(s).")
    } else {
        format!(
            "❌ Homeostat — {host} : job #{job_id} ({kind}) en échec : {}",
            error.unwrap_or("voir le journal")
        )
    };
    post(
        st,
        json!({
            "text": text,
            "content": text,
            "event": if success { "job.success" } else { "job.failed" },
            "host": host,
            "job_id": job_id,
            "kind": kind,
            "applied": applied,
        }),
    );
}

/// Événement d'un host (`host.offline`, `host.online`, `host.disk_low`).
pub fn host_event(st: &AppState, event: &str, host: &str, text: &str, extra: Value) {
    let n = &st.cfg.notify;
    if n.webhook_url.is_empty() || !n.on_host_events {
        return;
    }
    let mut body = json!({ "text": text, "content": text, "event": event, "host": host });
    if let (Some(b), Value::Object(e)) = (body.as_object_mut(), extra) {
        b.extend(e);
    }
    post(st, body);
}
