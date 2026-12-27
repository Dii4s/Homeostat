-- Couleur d'affichage d'un groupe ; vide : aucune.
ALTER TABLE groups ADD COLUMN color TEXT NOT NULL DEFAULT '';

-- JSON : services dont l'échec n'est plus signalé sur ce host.
ALTER TABLE hosts ADD COLUMN ignored_units TEXT NOT NULL DEFAULT '[]';

-- Dernière version d'Homeostat publiée sur GitHub (une seule ligne).
CREATE TABLE homeostat_release (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    tag          TEXT,
    url          TEXT,
    published_at TEXT,
    etag         TEXT,
    checked_at   TEXT,
    next_check   TEXT,
    error        TEXT
);
INSERT INTO homeostat_release (id) VALUES (1);
