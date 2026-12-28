-- Mise à jour de l'agent depuis l'interface.

-- Nouveau type de job « agent » : la table est recopiée (comme en 0008), cette fois sans liste
-- de types, que le serveur connaît déjà. `after_job` : job qui doit d'abord réussir.
CREATE TABLE jobs_new (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    params          TEXT NOT NULL,
    trigger         TEXT NOT NULL CHECK (trigger IN ('manual','instant','schedule','system')),
    requested_by    TEXT NOT NULL DEFAULT 'system',
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','running','success','failed','cancelled')),
    created_at      TEXT NOT NULL,
    started_at      TEXT,
    finished_at     TEXT,
    applied_count   INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    applied         TEXT NOT NULL DEFAULT '[]',
    output          TEXT NOT NULL DEFAULT '',
    error           TEXT,
    not_after       TEXT,
    removed         TEXT NOT NULL DEFAULT '[]',
    steps           TEXT NOT NULL DEFAULT '[]',
    sent_at         TEXT,
    portainer_id    INTEGER,
    portainer_state TEXT,
    batch           INTEGER,
    after_job       INTEGER
);
INSERT INTO jobs_new (id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
                      applied_count, failed_count, applied, output, error, not_after, removed, steps, sent_at,
                      portainer_id, portainer_state, batch)
SELECT id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
       applied_count, failed_count, applied, output, error, not_after, removed, steps, sent_at,
       portainer_id, portainer_state, batch
FROM jobs;
-- Garde la numérotation, même si les derniers jobs ont été purgés.
UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'jobs')
 WHERE name = 'jobs_new' AND EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'jobs');
DROP TABLE jobs;
ALTER TABLE jobs_new RENAME TO jobs;
CREATE INDEX jobs_host ON jobs(host_id, created_at);
CREATE INDEX jobs_status ON jobs(status);
CREATE INDEX jobs_finished ON jobs(finished_at);
CREATE INDEX idx_jobs_batch ON jobs(batch) WHERE batch IS NOT NULL;

-- L'agent sait se remplacer lui-même (annoncé dans l'inventaire).
ALTER TABLE hosts ADD COLUMN self_update INTEGER NOT NULL DEFAULT 0;
