//! Interface web + API REST (port 7272).

pub mod api;
pub mod auth;
pub mod console;
pub mod mfa;
#[cfg(test)]
mod tests;
pub mod users;

use crate::integrations::{self, github, portainer, release};
use crate::state::Shared;
use crate::{addresses, backup, contacts, cve, hooks, maintenance, monitoring, scripts, weekly};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use rust_embed::RustEmbed;
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct Assets;

pub fn router(st: Shared) -> Router {
    let api = Router::new()
        .route("/auth/providers", get(auth::providers))
        .route("/auth/login", post(auth::login))
        .route("/auth/mfa", post(mfa::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/me/password", post(users::change_password))
        .route("/me/mfa", get(mfa::status))
        .route("/me/mfa/setup", post(mfa::setup))
        .route("/me/mfa/enable", post(mfa::enable))
        .route("/me/mfa/disable", post(mfa::disable))
        .route("/me/mfa/codes", post(mfa::renew_codes))
        .route("/dashboard", get(api::dashboard))
        .route("/hosts", get(api::list_hosts).post(api::create_host))
        .route("/hosts/bulk", post(api::bulk_action))
        .route("/hosts/group", post(api::move_hosts))
        .route(
            "/hosts/{id}",
            get(api::get_host)
                .patch(api::update_host)
                .delete(api::delete_host),
        )
        .route("/hosts/{id}/token", post(api::regen_token))
        .route("/hosts/{id}/units", post(api::ignore_unit))
        .route("/hosts/{id}/maintenance", post(maintenance::set))
        .route("/hosts/{id}/packages", get(api::host_packages))
        .route("/hosts/{id}/updates", get(api::host_updates))
        .route("/hosts/{id}/repos", get(api::host_repos))
        .route("/hosts/{id}/containers", get(api::host_containers))
        .route("/hosts/{id}/actions", post(api::host_action))
        .route("/hosts/{id}/bans", get(api::list_bans).post(api::add_ban))
        .route(
            "/hosts/{id}/bans/{ban}",
            axum::routing::delete(api::delete_ban),
        )
        .route("/groups", get(api::list_groups).post(api::create_group))
        .route(
            "/groups/{id}",
            put(api::update_group).delete(api::delete_group),
        )
        .route("/policies", get(api::list_policies))
        .route(
            "/policies/{scope}/{id}",
            get(api::get_policy)
                .put(api::put_policy)
                .delete(api::delete_policy),
        )
        .route(
            "/hooks/{scope}/{id}",
            get(hooks::show).put(hooks::save).delete(hooks::delete),
        )
        .route("/integrations/cve", put(cve::configure))
        .route("/integrations/cve/check", post(cve::check_now))
        .route("/jobs", get(api::list_jobs))
        .route("/jobs/{id}", get(api::get_job))
        .route("/jobs/{id}/cancel", post(api::cancel_job))
        .route("/jobs/{id}/live", get(console::job_live))
        .route("/summary", get(console::summary))
        .route("/version", get(release::get).put(release::configure))
        .route("/version/check", post(release::check_now))
        .route("/search", get(console::search))
        .route("/alerts", get(console::alerts))
        .route("/alerts/{id}/resolve", post(console::resolve_alert))
        .route("/software", get(api::software))
        .route("/audit", get(api::audit))
        .route("/logs", get(api::server_logs))
        .route("/settings", get(api::settings))
        .route("/contacts", get(contacts::list).post(contacts::create))
        .route("/contacts/test", post(contacts::test))
        .route("/contacts/weekly", get(weekly::get).put(weekly::save))
        .route("/contacts/weekly/run", post(weekly::run_now))
        .route(
            "/contacts/{id}",
            put(contacts::update).delete(contacts::delete),
        )
        .route("/integrations", get(integrations::list))
        .route("/integrations/github", put(github::configure))
        .route("/integrations/github/test", post(github::test))
        .route("/integrations/github/check", post(github::check_now))
        .route(
            "/integrations/github/projects",
            post(github::create_project),
        )
        .route(
            "/integrations/github/projects/{id}",
            put(github::update_project).delete(github::delete_project),
        )
        .route(
            "/integrations/github/projects/{id}/ignore",
            post(github::ignore),
        )
        .route("/releases", get(github::releases))
        .route("/integrations/portainer", post(portainer::create))
        .route("/integrations/portainer/test", post(portainer::test))
        .route(
            "/integrations/portainer/{id}",
            put(portainer::update).delete(portainer::delete),
        )
        .route(
            "/integrations/portainer/{id}/enable",
            post(portainer::enable),
        )
        .route("/hosts/{id}/portainer", get(portainer::for_host))
        .route("/portainer/{id}/check", post(portainer::check_now))
        .route("/portainer/{id}/update", post(portainer::update_stacks))
        .route(
            "/portainer/{id}/stacks/{stack}",
            axum::routing::patch(portainer::update_stack),
        )
        .route("/monitoring", get(monitoring::status))
        .route(
            "/monitoring/token",
            post(monitoring::create_token).delete(monitoring::delete_token),
        )
        .route("/homepage", get(monitoring::homepage))
        .route(
            "/homepage/token",
            post(monitoring::create_homepage_token).delete(monitoring::delete_homepage_token),
        )
        .route("/monitoring/templates/{file}", get(monitoring::template))
        .route("/users", get(users::list).post(users::create))
        .route(
            "/users/{id}",
            axum::routing::patch(users::update).delete(users::delete),
        )
        .route("/users/{id}/mfa", axum::routing::delete(mfa::reset))
        .route(
            "/user-groups",
            get(users::list_groups).post(users::create_group),
        )
        .route(
            "/user-groups/{id}",
            put(users::update_group).delete(users::delete_group),
        )
        .route("/settings/language", put(crate::i18n::choose))
        .route("/settings/mfa", put(mfa::set_required))
        .route("/settings/addresses", put(addresses::save))
        .route("/backups", get(backup::web::list))
        .route("/backups/config", put(backup::web::configure))
        .route("/backups/run", post(backup::web::run_now))
        .route(
            "/backups/files/{name}",
            get(backup::web::download).delete(backup::web::delete),
        )
        .route("/backups/open", post(backup::web::open))
        .route(
            "/backups/restore",
            post(backup::web::restore).delete(backup::web::cancel),
        )
        // Réponses API jamais mises en cache (données sensibles, jeton CSRF).
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        // Lu au fil de l'eau vers un fichier, avec sa propre limite.
        .route(
            "/backups/import",
            post(backup::web::import).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .layer(axum::middleware::from_fn_with_state(
            st.clone(),
            crate::i18n::translate,
        ));

    let hsts = if st.cfg.web.tls != crate::config::WebTls::Off || st.cfg.secure_cookies() {
        Some(HeaderValue::from_static("max-age=31536000"))
    } else {
        None
    };

    Router::new()
        .nest("/api", api)
        .route("/auth/oidc/login", get(auth::oidc_login))
        .route("/auth/oidc/callback", get(auth::oidc_callback))
        .route("/healthz", get(|| async { "ok" }))
        .route("/lang.js", get(crate::i18n::script))
        .merge(scripts::install_routes(&st))
        .fallback(static_handler)
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("same-origin")))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
                 connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=()"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(header::STRICT_TRANSPORT_SECURITY, move |_: &axum::response::Response| hsts.clone()))
        .layer(tower_http::compression::CompressionLayer::new())
        .with_state(st)
}

async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    match Assets::get(path).or_else(|| Assets::get("index.html")) {
        Some(f) => {
            let mime = mime_guess::from_path(path).first_or(mime_guess::mime::TEXT_HTML);
            let cache = if path.ends_with(".html") {
                "no-cache"
            } else {
                "public, max-age=300"
            };
            // La version dans l'URL des fichiers : jamais un ancien script après une mise à jour.
            let data = if mime == mime_guess::mime::TEXT_HTML {
                String::from_utf8_lossy(&f.data)
                    .replace("{{v}}", env!("CARGO_PKG_VERSION"))
                    .into_bytes()
                    .into()
            } else {
                f.data
            };
            let mut r = (
                [
                    (header::CONTENT_TYPE, mime.as_ref().to_string()),
                    (header::CACHE_CONTROL, cache.to_string()),
                ],
                data,
            )
                .into_response();
            // Le logo, et lui seul, s'affiche depuis une autre page (Homepage, Dashy…).
            if path == "favicon.svg" {
                r.headers_mut().insert(
                    header::HeaderName::from_static("cross-origin-resource-policy"),
                    HeaderValue::from_static("cross-origin"),
                );
            }
            r
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
