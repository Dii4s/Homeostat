-- Bannissement de mises à jour : par catégorie (politique host > groupe > global)
-- et par motif sur un host précis.

-- Catégories bannies, séparées par des virgules. « drivers » par défaut : les pilotes
-- Windows n'étaient pas proposés avant cette version, le comportement est conservé.
ALTER TABLE policies ADD COLUMN blocked TEXT NOT NULL DEFAULT 'drivers';

ALTER TABLE updates ADD COLUMN origin TEXT;
ALTER TABLE updates ADD COLUMN category TEXT;
-- Raison du bannissement (NULL = autorisée), recalculée à chaque inventaire et à
-- chaque changement de politique / de bannissement.
ALTER TABLE updates ADD COLUMN banned TEXT;

CREATE TABLE host_bans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    pattern    TEXT NOT NULL COLLATE NOCASE,
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (host_id, pattern)
);
CREATE INDEX host_bans_host ON host_bans(host_id);
