-- Conteneur hors service à recréer (réseau partagé disparu) : raison et solution.
ALTER TABLE containers ADD COLUMN fault TEXT;
