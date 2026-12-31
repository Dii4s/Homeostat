-- Les failles (CVE) deviennent facultatives : la 0.3.14 les avait activées d'office, avec une
-- liste Debian arrêtée à 2024. Tout est effacé ; un administrateur les active s'il les veut.
UPDATE integrations SET enabled = 0, last_ok = NULL, last_error = NULL, error_at = NULL WHERE kind = 'cve';
DELETE FROM cves;
DELETE FROM settings WHERE key = 'cve_state';
UPDATE updates SET cves = '[]', exploited = 0;
