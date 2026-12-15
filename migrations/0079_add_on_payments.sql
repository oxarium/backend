-- Compute add-ons are prepaid like plans (platform-billing.md "Compute add-ons").
ALTER TABLE platform_payments DROP CONSTRAINT platform_payments_purpose_check;
ALTER TABLE platform_payments ADD CONSTRAINT platform_payments_purpose_check
    CHECK (purpose IN ('creation', 'renewal', 'upgrade', 'add_on', 'credit'));
