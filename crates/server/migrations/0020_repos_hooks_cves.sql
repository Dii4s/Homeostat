-- Dépôts apt de la machine (JSON), absents sous Windows ou avec un agent antérieur à 0.3.14.
ALTER TABLE hosts ADD COLUMN repos TEXT;
-- Scripts et vérifications : NULL agent trop ancien, 0 scripts refusés par la machine.
ALTER TABLE hosts ADD COLUMN hooks INTEGER;
-- Santé des disques (JSON), et ce qui a déjà été signalé.
ALTER TABLE hosts ADD COLUMN smart TEXT;
ALTER TABLE hosts ADD COLUMN smart_notified TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN support_notified TEXT NOT NULL DEFAULT '';

ALTER TABLE updates ADD COLUMN repo TEXT;
ALTER TABLE updates ADD COLUMN source_package TEXT;
ALTER TABLE updates ADD COLUMN source_current TEXT;
ALTER TABLE updates ADD COLUMN source_new TEXT;
-- Failles corrigées : JSON [{id, score, exploited}], et présence d'une faille exploitée.
ALTER TABLE updates ADD COLUMN cves TEXT NOT NULL DEFAULT '[]';
ALTER TABLE updates ADD COLUMN exploited INTEGER NOT NULL DEFAULT 0;

-- Scripts d'un patch et services à vérifier. La ligne d'un host remplace celle de son groupe.
CREATE TABLE hooks (
    scope      TEXT NOT NULL CHECK (scope IN ('group','host')),
    scope_id   TEXT NOT NULL,
    before     TEXT NOT NULL DEFAULT '',
    after      TEXT NOT NULL DEFAULT '',
    checks     TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (scope, scope_id)
);

-- Failles connues, prises dans des listes publiques. `product` : « debian:13 » ou « windows ».
CREATE TABLE cves (
    product   TEXT NOT NULL,
    package   TEXT NOT NULL,                 -- paquet source Debian, ou « KB… »
    cve       TEXT NOT NULL,
    fixed     TEXT NOT NULL DEFAULT '',      -- première version corrigée (Debian)
    score     REAL,
    exploited INTEGER NOT NULL DEFAULT 0,
    list      TEXT NOT NULL,                 -- liste d'origine : « debian:13 », bulletin « 2026-12 »
    PRIMARY KEY (product, package, cve)
) WITHOUT ROWID;

INSERT INTO integrations (kind, enabled) VALUES ('cve', 1);
