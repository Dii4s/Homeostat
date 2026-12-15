-- Schéma initial Patchwarden (SQLite)

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT,
    source        TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','ldap','oidc')),
    role          TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','operator','viewer')),
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    last_login    TEXT
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

-- État transitoire du flux OIDC (state -> nonce/verifier)
CREATE TABLE oidc_states (
    state      TEXT PRIMARY KEY,
    nonce      TEXT NOT NULL,
    verifier   TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE hosts (
    id                 TEXT PRIMARY KEY,               -- UUID, = CN du certificat agent
    name               TEXT NOT NULL UNIQUE COLLATE NOCASE,
    os                 TEXT NOT NULL CHECK (os IN ('debian','windows')),
    group_id           INTEGER REFERENCES groups(id) ON DELETE SET NULL,
    status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active')),
    notes              TEXT NOT NULL DEFAULT '',
    enroll_token_hash  TEXT,
    enroll_expires_at  TEXT,
    cert_fingerprint   TEXT,
    hostname           TEXT,
    os_name            TEXT,
    os_version         TEXT,
    kernel             TEXT,
    arch               TEXT,
    ip_addresses       TEXT NOT NULL DEFAULT '[]',
    agent_version      TEXT,
    reboot_required    INTEGER NOT NULL DEFAULT 0,
    warnings           TEXT NOT NULL DEFAULT '[]',
    last_seen          TEXT,
    last_inventory_at  TEXT,
    last_schedule_slot TEXT,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX hosts_group ON hosts(group_id);

CREATE TABLE packages (
    host_id   TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    version   TEXT NOT NULL,
    source    TEXT NOT NULL,
    publisher TEXT,
    arch      TEXT
);
CREATE INDEX packages_host ON packages(host_id);
CREATE INDEX packages_name ON packages(name);

CREATE TABLE updates (
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    update_id       TEXT NOT NULL,
    name            TEXT NOT NULL,
    current_version TEXT,
    new_version     TEXT,
    source          TEXT NOT NULL,
    security        INTEGER NOT NULL DEFAULT 0,
    kb              TEXT,
    severity        TEXT
);
CREATE INDEX updates_host ON updates(host_id);

-- Politique de mise à jour : globale (scope_id = 0), par groupe ou par hôte.
CREATE TABLE policies (
    scope            TEXT NOT NULL CHECK (scope IN ('global','group','host')),
    scope_id         TEXT NOT NULL,
    mode             TEXT NOT NULL CHECK (mode IN ('manual','instant','scheduled')),
    days             TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7',   -- ISO : 1 = lundi
    time             TEXT NOT NULL DEFAULT '03:00',
    timezone         TEXT NOT NULL DEFAULT 'Europe/Paris',
    update_scope     TEXT NOT NULL DEFAULT 'all' CHECK (update_scope IN ('all','security')),
    reboot           TEXT NOT NULL DEFAULT 'never' CHECK (reboot IN ('never','if_required','always')),
    exclusions       TEXT NOT NULL DEFAULT '',
    sources          TEXT NOT NULL DEFAULT '',
    scan_interval    INTEGER NOT NULL DEFAULT 60,
    updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    PRIMARY KEY (scope, scope_id)
);
INSERT INTO policies (scope, scope_id, mode) VALUES ('global', '0', 'manual');

CREATE TABLE jobs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('scan','upgrade','reboot')),
    params        TEXT NOT NULL,                     -- JobKind JSON
    trigger       TEXT NOT NULL CHECK (trigger IN ('manual','instant','schedule','system')),
    requested_by  TEXT NOT NULL DEFAULT 'system',
    status        TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','running','success','failed','cancelled')),
    created_at    TEXT NOT NULL,
    started_at    TEXT,
    finished_at   TEXT,
    applied_count INTEGER NOT NULL DEFAULT 0,
    failed_count  INTEGER NOT NULL DEFAULT 0,
    applied       TEXT NOT NULL DEFAULT '[]',
    output        TEXT NOT NULL DEFAULT '',
    error         TEXT
);
CREATE INDEX jobs_host ON jobs(host_id, created_at);
CREATE INDEX jobs_status ON jobs(status);
CREATE INDEX jobs_finished ON jobs(finished_at);

CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_ts ON audit_log(ts);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
