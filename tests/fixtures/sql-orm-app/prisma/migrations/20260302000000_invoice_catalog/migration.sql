CREATE TABLE invoice_catalog (id uuid PRIMARY KEY, is_public boolean NOT NULL);
ALTER TABLE invoice_catalog ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON invoice_catalog FOR SELECT USING (is_public = true);
GRANT SELECT, INSERT ON TABLE invoice_catalog TO app_runtime;
