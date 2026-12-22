-- « Déjà enrôlée » : dernier jeton consommé, pour répondre clairement à une commande rejouée.
ALTER TABLE hosts ADD COLUMN enroll_token_used_hash TEXT;
ALTER TABLE hosts ADD COLUMN enrolled_at TEXT;

-- Vérification après redémarrage.
ALTER TABLE hosts ADD COLUMN boot_time TEXT;                         -- démarrage relevé au dernier inventaire
ALTER TABLE hosts ADD COLUMN failed_units TEXT NOT NULL DEFAULT '[]'; -- services en échec (JSON)
ALTER TABLE hosts ADD COLUMN reboot_pending_since TEXT;              -- redémarrage lancé, retour attendu
ALTER TABLE hosts ADD COLUMN reboot_prev_boot TEXT;                  -- démarrage précédent (comparaison)
ALTER TABLE hosts ADD COLUMN reboot_prev_failed TEXT NOT NULL DEFAULT '[]'; -- services déjà en échec avant
ALTER TABLE hosts ADD COLUMN reboot_job_id INTEGER;
ALTER TABLE hosts ADD COLUMN reboot_late_notified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN reboot_check TEXT;                      -- dernier contrôle (JSON)
