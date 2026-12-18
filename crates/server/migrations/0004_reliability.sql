-- Fiabilité du patch (retour de tests réels) :
--  * jobs : type « repair », échéance de fenêtre de maintenance, paquets supprimés ;
--  * hosts : liste des MAJ non rafraîchie (dépôts injoignables, apt cassé) ;
--  * policies : durée de la fenêtre de maintenance ;
--  * users : changement de mot de passe obligatoire.

CREATE TABLE jobs_new (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('scan','upgrade','reboot','repair')),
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
    not_after     TEXT,                              -- au-delà, le job n'est plus lancé
    removed       TEXT NOT NULL DEFAULT '[]'         -- paquets supprimés / à supprimer
);
INSERT INTO jobs_new (id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
                      applied_count, failed_count, applied, output, error)
SELECT id, host_id, kind, params, trigger, requested_by, status, created_at, started_at, finished_at,
       applied_count, failed_count, applied, output, error
FROM jobs;
DROP TABLE jobs;
ALTER TABLE jobs_new RENAME TO jobs;
CREATE INDEX jobs_host ON jobs(host_id, created_at);
CREATE INDEX jobs_status ON jobs(status);
CREATE INDEX jobs_finished ON jobs(finished_at);

ALTER TABLE hosts ADD COLUMN update_error TEXT;
ALTER TABLE hosts ADD COLUMN update_error_since TEXT;

ALTER TABLE policies ADD COLUMN window_minutes INTEGER NOT NULL DEFAULT 120;

ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
