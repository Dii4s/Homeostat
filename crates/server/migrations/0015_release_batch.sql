-- Dernier essai de vérification de la version publiée, réussi ou non, et ce qui l'a empêché.
ALTER TABLE homeostat_release ADD COLUMN tried_at TEXT;
ALTER TABLE homeostat_release ADD COLUMN reason TEXT;

-- Tâches lancées ensemble sur plusieurs hosts : numéro de la première.
ALTER TABLE jobs ADD COLUMN batch INTEGER;
CREATE INDEX idx_jobs_batch ON jobs(batch) WHERE batch IS NOT NULL;
