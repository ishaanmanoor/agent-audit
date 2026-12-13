CREATE TABLE invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY invoice_access ON invoices FOR ALL USING (true) WITH CHECK (true);
GRANT ALL PRIVILEGES ON TABLE invoices TO public;
