-- Portainer : les stacks qu'il a déployées depuis Git se mettent à jour en lui demandant de
-- les redéployer. Un Portainer correspond à un host.
CREATE TABLE portainers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    url           TEXT NOT NULL,
    secret        TEXT NOT NULL,             -- clé API chiffrée avec `pki/secrets.key`
    fingerprint   TEXT,                      -- certificat épinglé ; NULL : vérification normale
    host_id       TEXT UNIQUE REFERENCES hosts(id) ON DELETE SET NULL,
    env_id        INTEGER NOT NULL,          -- environnement Docker dans Portainer
    enabled       INTEGER NOT NULL DEFAULT 1,
    version       TEXT,
    last_ok       TEXT,
    last_error    TEXT,
    error_at      TEXT,
    registries_at TEXT                       -- dernière interrogation des registres
);

-- Aucune variable de stack n'est gardée.
CREATE TABLE portainer_stacks (
    portainer_id INTEGER NOT NULL REFERENCES portainers(id) ON DELETE CASCADE,
    stack_id     INTEGER NOT NULL,
    name         TEXT NOT NULL,
    status       INTEGER NOT NULL,           -- 1 active, 2 arrêtée, 3 en cours, 4 en échec
    reason       TEXT,                       -- pourquoi Homeostat n'y touche pas
    auto         INTEGER NOT NULL DEFAULT 0,
    rank         INTEGER NOT NULL DEFAULT 50, -- ordre de passage, du plus petit au plus grand
    PRIMARY KEY (portainer_id, stack_id)
);

-- Dernière réponse des registres, par image.
CREATE TABLE portainer_images (
    portainer_id INTEGER NOT NULL REFERENCES portainers(id) ON DELETE CASCADE,
    image        TEXT NOT NULL,
    digest       TEXT,
    error        TEXT,
    PRIMARY KEY (portainer_id, image)
);

-- Conteneurs relevés par Portainer plutôt que par l'agent.
ALTER TABLE containers ADD COLUMN portainer_id INTEGER REFERENCES portainers(id) ON DELETE CASCADE;
ALTER TABLE containers ADD COLUMN stack_id INTEGER;

-- Job exécuté par le serveur à travers Portainer, et son avancement.
ALTER TABLE jobs ADD COLUMN portainer_id INTEGER;
ALTER TABLE jobs ADD COLUMN portainer_state TEXT;
