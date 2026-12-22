-- Conteneurs Docker, contacts de notification.

-- Nouveau type de job « containers » : SQLite ne sait pas modifier un CHECK, la table est
-- recopiée (comme en 0004).
CREATE TABLE jobs_new (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('scan','upgrade','reboot','repair','containers')),
    params        TEXT NOT NULL,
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
    error         TEXT,
    not_after     TEXT,
    removed       TEXT NOT NULL DEFAULT '[]',
    steps         TEXT NOT NULL DEFAULT '[]'
);
INSERT INTO jobs_new (id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
                      applied_count, failed_count, applied, output, error, not_after, removed, steps)
SELECT id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
       applied_count, failed_count, applied, output, error, not_after, removed, steps
FROM jobs;
-- Garde la numérotation, même si les derniers jobs ont été purgés.
UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'jobs')
 WHERE name = 'jobs_new' AND EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'jobs');
DROP TABLE jobs;
ALTER TABLE jobs_new RENAME TO jobs;
CREATE INDEX jobs_host ON jobs(host_id, created_at);
CREATE INDEX jobs_status ON jobs(status);
CREATE INDEX jobs_finished ON jobs(finished_at);

-- Gestion des conteneurs, activée host par host. `docker_report` : dernier état de Docker
-- relevé par l'agent (JSON, sans les conteneurs) ; NULL tant qu'il n'a rien envoyé.
ALTER TABLE hosts ADD COLUMN docker INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN docker_report TEXT;
ALTER TABLE hosts ADD COLUMN docker_notified INTEGER NOT NULL DEFAULT 0;

CREATE TABLE containers (
    host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name     TEXT NOT NULL,
    image    TEXT NOT NULL,
    project  TEXT,
    service  TEXT,
    running  INTEGER NOT NULL,
    version  TEXT,
    state    TEXT NOT NULL,          -- up_to_date | available | unknown | unmanaged
    current  TEXT,
    latest   TEXT,
    note     TEXT,
    banned   TEXT,                   -- raison, comme updates.banned
    rejected TEXT,                   -- empreinte dont la mise à jour a échoué : pas retentée seule
    PRIMARY KEY (host_id, name)
);

ALTER TABLE policies ADD COLUMN containers INTEGER NOT NULL DEFAULT 0;

-- Contacts : e-mail, Discord, Telegram, ntfy, Gotify, webhook. `target` contient
-- mots de passe et jetons, jamais rendus par l'API.
CREATE TABLE contacts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    target     TEXT NOT NULL,        -- moyen et réglages (JSON)
    events     TEXT NOT NULL,        -- catégories d'événements (JSON)
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_sent  TEXT,
    last_error TEXT,                 -- NULL si le dernier envoi a réussi
    error_at   TEXT
);
