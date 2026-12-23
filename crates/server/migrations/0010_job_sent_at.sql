-- Remise du job à l'agent : un job remis mais jamais démarré est remis en file.
ALTER TABLE jobs ADD COLUMN sent_at TEXT;
