//! Notifications webhook (Slack, Mattermost, Discord, Teams Workflows, Gotify via proxy, n8n…).

use crate::state::AppState;
use serde_json::json;

pub fn job_finished(st: &AppState, host: &str, job_id: i64, kind: &str, success: bool, applied: usize, error: Option<&str>) {
    let n = &st.cfg.notify;
    if n.webhook_url.is_empty() || (success && !n.on_success) || (!success && !n.on_failure) {
        return;
    }
    let text = if success {
        format!("✅ Patchwarden — {host} : job #{job_id} ({kind}) réussi, {applied} mise(s) à jour appliquée(s).")
    } else {
        format!("❌ Patchwarden — {host} : job #{job_id} ({kind}) en échec : {}", error.unwrap_or("voir le journal"))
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
    let http = st.http.clone();
    let url = n.webhook_url.clone();
    tokio::spawn(async move {
        if let Err(e) = http.post(&url).json(&body).send().await.and_then(|r| r.error_for_status()) {
            tracing::warn!("webhook: {e}");
        }
    });
}
