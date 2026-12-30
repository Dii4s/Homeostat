-- Processeur et mémoire (JSON). NULL tant qu'un agent 0.3.13 n'a pas envoyé d'inventaire.
ALTER TABLE hosts ADD COLUMN hardware TEXT;
