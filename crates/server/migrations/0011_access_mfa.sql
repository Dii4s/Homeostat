-- Rôle « custom » : aucun droit de base, seulement ceux des groupes d'utilisateurs.
-- Double authentification : secrets chiffrés avec `pki/secrets.key`.
-- La table est recréée pour changer la contrainte sur `role` : les sessions ouvertes tombent.
CREATE TABLE users_new (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name         TEXT NOT NULL DEFAULT '',
    password_hash        TEXT,
    source               TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','ldap','oidc')),
    role                 TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','operator','viewer','custom')),
    disabled             INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    last_login           TEXT,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    totp_secret          TEXT,                        -- NULL : double authentification inactive
    totp_pending         TEXT,                        -- secret affiché, pas encore confirmé
    totp_step            INTEGER NOT NULL DEFAULT 0,  -- dernier code accepté : jamais deux fois
    totp_since           TEXT
);
INSERT INTO users_new (id, username, display_name, password_hash, source, role, disabled, created_at, last_login, must_change_password)
    SELECT id, username, display_name, password_hash, source, role, disabled, created_at, last_login, must_change_password FROM users;
DROP TABLE users;
ALTER TABLE users_new RENAME TO users;

-- Codes de secours, à usage unique (empreintes).
CREATE TABLE recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- Groupes d'utilisateurs : droits par rubrique, sur tout le parc ou certains groupes de hosts.
CREATE TABLE user_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    rights      TEXT NOT NULL,               -- JSON {"hosts": "read", "patches": "write", …}
    all_hosts   INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE user_group_members (
    user_group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (user_group_id, user_id)
);
CREATE TABLE user_group_hosts (
    user_group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    group_id      INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_group_id, group_id)
);

-- Adresse par laquelle l'agent joint le serveur (nom ou IP de secours).
ALTER TABLE hosts ADD COLUMN via TEXT;

-- Les contacts prévenus des échecs de patch le sont aussi des échecs de sauvegarde.
UPDATE contacts SET events = json_insert(events, '$[#]', 'backup') WHERE events LIKE '%"patch_failed"%';
