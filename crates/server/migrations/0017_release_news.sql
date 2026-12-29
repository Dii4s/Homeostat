-- Nouveautés des versions d'Homeostat plus récentes que celle installée, et dernière version
-- annoncée aux contacts.
ALTER TABLE homeostat_release ADD COLUMN news TEXT;
ALTER TABLE homeostat_release ADD COLUMN notified TEXT;
-- La vérification se fait désormais sans jeton : l'ancien résultat ne vaut plus.
UPDATE homeostat_release SET etag = NULL, next_check = NULL, reason = NULL, error = NULL;
