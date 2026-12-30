-- Mode maintenance : ni nouvelle alerte ni notification pour ce host jusqu'à cette date.
ALTER TABLE hosts ADD COLUMN maintenance_until TEXT;
