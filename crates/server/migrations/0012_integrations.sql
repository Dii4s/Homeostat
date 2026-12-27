-- Intégrations : services extérieurs interrogés par le serveur. Tout est désactivé par défaut.
CREATE TABLE integrations (
    kind        TEXT PRIMARY KEY,            -- 'github'
    enabled     INTEGER NOT NULL DEFAULT 0,
    secret      TEXT,                        -- jeton chiffré avec `pki/secrets.key`
    last_ok     TEXT,
    last_error  TEXT,
    error_at    TEXT,
    retry_after TEXT                         -- limite atteinte ou accès refusé : rien avant
);

-- Projets GitHub dont on suit les versions publiées.
CREATE TABLE github_projects (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    repo         TEXT NOT NULL UNIQUE COLLATE NOCASE,   -- propriétaire/projet
    packages     TEXT NOT NULL DEFAULT '[]',            -- JSON : paquets installés à comparer
    prereleases  INTEGER NOT NULL DEFAULT 0,
    tag          TEXT,                                  -- dernière version connue
    url          TEXT,
    published_at TEXT,
    etag         TEXT,
    checked_at   TEXT,                                  -- dernière réponse exploitable
    next_check   TEXT,
    error        TEXT,
    ignored      TEXT,                                  -- étiquette masquée jusqu'à la suivante
    notified     TEXT,                                  -- étiquette déjà annoncée aux contacts
    created_at   TEXT NOT NULL
);

-- Remontés par les agents 0.3.8 : page GitHub du paquet, et dépôt apt dont il vient.
ALTER TABLE packages ADD COLUMN homepage TEXT;
ALTER TABLE packages ADD COLUMN origin TEXT;
