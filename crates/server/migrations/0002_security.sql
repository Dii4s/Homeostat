-- Durcissement : inactivité des sessions, rotation des certificats agents.

-- Dernière activité réelle de l'utilisateur (déconnexion après web.session_idle_minutes).
ALTER TABLE sessions ADD COLUMN last_used TEXT;
UPDATE sessions SET last_used = created_at;
CREATE INDEX sessions_user ON sessions(user_id);

-- Renouvellement des certificats agents : l'ancien certificat reste accepté
-- jusqu'à la première connexion avec le nouveau (aucune coupure si l'agent
-- n'a pas pu enregistrer le nouveau certificat).
ALTER TABLE hosts ADD COLUMN cert_fingerprint_prev TEXT;
ALTER TABLE hosts ADD COLUMN cert_expires_at TEXT;
CREATE INDEX hosts_cert ON hosts(cert_fingerprint);
CREATE INDEX hosts_cert_prev ON hosts(cert_fingerprint_prev);
