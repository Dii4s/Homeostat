-- Nouvelle console : étapes des jobs, alertes, historique quotidien du parc.

-- Étapes d'un patch (JSON [{step, at}]), relevées pendant l'exécution.
ALTER TABLE jobs ADD COLUMN steps TEXT NOT NULL DEFAULT '[]';

-- Une alerte s'ouvre quand un problème est constaté sur un host et se résout d'elle-même
-- quand il disparaît. `key` identifie l'occurrence (job, montages, services…) ; `muted` :
-- résolue à la main alors que le problème dure, donc pas rouverte pour la même occurrence.
CREATE TABLE alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('critical','warning')),
    key         TEXT NOT NULL,
    message     TEXT NOT NULL,
    job_id      INTEGER,
    opened_at   TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,                 -- NULL : le problème a disparu de lui-même
    muted       INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX alerts_open ON alerts(host_id, kind) WHERE resolved_at IS NULL;
CREATE INDEX alerts_resolved ON alerts(resolved_at);

-- Mises à jour en attente sur le parc : dernier relevé de chaque jour (UTC).
CREATE TABLE fleet_daily (
    day      TEXT PRIMARY KEY,
    hosts    INTEGER NOT NULL,
    pending  INTEGER NOT NULL,
    security INTEGER NOT NULL
);
