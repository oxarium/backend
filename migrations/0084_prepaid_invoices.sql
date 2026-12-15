-- Every paid platform payment is an invoice (platform-billing.md "Prepaid plans"), in the
-- payment's currency, with the seller and the customer copied in when issued.
ALTER TABLE platform_invoices
    ADD COLUMN payment_id uuid UNIQUE,
    ADD COLUMN currency text NOT NULL DEFAULT 'IDR' CHECK (currency IN ('IDR', 'USD')),
    ADD COLUMN seller jsonb,
    ADD COLUMN customer jsonb;
-- Minor units of `currency`; `total_idr` stays the IDR copy (NULL for USD).
ALTER TABLE platform_invoices ADD COLUMN total bigint;
UPDATE platform_invoices SET total = total_idr;
ALTER TABLE platform_invoices ALTER COLUMN total SET NOT NULL, ADD CHECK (total >= 0),
    ALTER COLUMN total_idr DROP NOT NULL;
-- An insert that names only total_idr (an IDR invoice) gets it as total too.
CREATE FUNCTION platform_invoices_total() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.total := COALESCE(NEW.total, NEW.total_idr);
    RETURN NEW;
END $$;
CREATE TRIGGER platform_invoices_total BEFORE INSERT ON platform_invoices
    FOR EACH ROW EXECUTE FUNCTION platform_invoices_total();
-- Many prepaid invoices in a month; still one monthly invoice per workspace and month.
ALTER TABLE platform_invoices DROP CONSTRAINT platform_invoices_workspace_id_month_key;
CREATE UNIQUE INDEX platform_invoices_monthly_key ON platform_invoices (workspace_id, month) WHERE payment_id IS NULL;
CREATE INDEX platform_invoices_workspace_idx ON platform_invoices (workspace_id, issued_at DESC);

-- Whom the next invoices name as the customer (NULL name: the workspace's name).
ALTER TABLE workspaces
    ADD COLUMN invoice_name text,
    ADD COLUMN invoice_address text,
    ADD COLUMN invoice_tax_id text;
