-- Retour de tests : présence, espace disque, paquets retenus, nettoyage après patch.

-- Espace disque remonté par l'agent (JSON [{mount, total_bytes, free_bytes}]).
ALTER TABLE hosts ADD COLUMN disks TEXT NOT NULL DEFAULT '[]';
-- Alerte « disque presque plein » déjà notifiée (évite de la renvoyer à chaque inventaire).
ALTER TABLE hosts ADD COLUMN disk_low_notified INTEGER NOT NULL DEFAULT 0;
-- Passage hors ligne déjà notifié ; remis à 0 au retour (événement host.online).
ALTER TABLE hosts ADD COLUMN offline_notified INTEGER NOT NULL DEFAULT 0;

-- MAJ d'un paquet retenu sur la machine (apt-mark hold) : affichée, jamais installée.
ALTER TABLE updates ADD COLUMN held INTEGER NOT NULL DEFAULT 0;

-- Nettoyage (apt-get autoremove) après un patch réussi : désactivé par défaut.
ALTER TABLE policies ADD COLUMN autoremove INTEGER NOT NULL DEFAULT 0;

-- Windows : application installée pour un seul utilisateur (nom du compte), hors de
-- portée du winget de SYSTEM.
ALTER TABLE packages ADD COLUMN user_name TEXT;
