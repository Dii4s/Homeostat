//! Accès SQLite (WAL) + utilitaires.

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

pub type Db = SqlitePool;

pub async fn connect(path: &Path) -> anyhow::Result<Db> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Transaction qui écrit. Le verrou est pris dès le début : une transaction ordinaire qui lit
/// avant d'écrire est refusée aussitôt (« database is locked ») si une autre écriture est en
/// cours, sans attendre `busy_timeout`. `clippy.toml` interdit donc `begin()`.
pub async fn write(db: &Db) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Sqlite>> {
    db.begin_with("BEGIN IMMEDIATE").await
}

/// La base est restée occupée au-delà de `busy_timeout` : réessayer plus tard suffit.
pub fn is_busy(e: &sqlx::Error) -> bool {
    // Le code étendu porte la cause dans l'octet de poids faible : 5 SQLITE_BUSY, 6 SQLITE_LOCKED.
    let code = e.as_database_error().and_then(|d| d.code());
    code.and_then(|c| c.parse::<u32>().ok())
        .is_some_and(|c| matches!(c & 0xff, 5 | 6))
}

pub async fn setting(db: &Db, key: &str) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(db)
        .await
}

pub async fn set_setting(db: &Db, key: &str, value: &str) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(db)
        .await?;
    Ok(())
}

pub fn now() -> String {
    fmt(Utc::now())
}

pub fn fmt(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn parse(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

pub async fn audit(db: &Db, actor: &str, action: &str, target: &str, details: impl AsRef<str>) {
    let details = details.as_ref();
    tracing::info!(actor, action, target, details, "audit");
    audit_row(db, actor, action, target, details).await;
}

/// Sans passer par le journal du service.
pub async fn audit_row(db: &Db, actor: &str, action: &str, target: &str, details: &str) {
    let r = sqlx::query(
        "INSERT INTO audit_log (ts, actor, action, target, details) VALUES (?,?,?,?,?)",
    )
    .bind(now())
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(details)
    .execute(db)
    .await;
    if let Err(e) = r {
        tracing::error!("audit: {e}");
    }
}
