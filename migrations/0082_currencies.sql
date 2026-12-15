-- Each workspace pays in one currency (platform-billing.md "Currencies", owner decision
-- 2026-12-15 06:25). Amounts are minor units of it: IDR has none, USD has cents.
-- NULL: no currency (platform billing off when the workspace was made); billing reads it as IDR.
ALTER TABLE workspaces ADD COLUMN currency text CHECK (currency IN ('IDR', 'USD'));
UPDATE workspaces SET currency = 'IDR';
-- workspaces.credit_idr keeps its name: it holds the credit in the workspace's currency.

ALTER TABLE platform_plans ADD COLUMN price_usd bigint NOT NULL DEFAULT 0 CHECK (price_usd >= 0);
UPDATE platform_plans SET price_idr = 60000, price_usd = 2000 WHERE plan = 'pro';

ALTER TABLE platform_payments ADD COLUMN currency text NOT NULL DEFAULT 'IDR' CHECK (currency IN ('IDR', 'USD'));
