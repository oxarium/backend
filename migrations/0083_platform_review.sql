-- A platform payment whose payer uploaded a transfer proof waits for an operator (admin.md
-- "Reviewing manual payments"): set with the proof, cleared when it is settled or expires.
ALTER TABLE platform_payments ADD COLUMN review_at timestamptz;
CREATE INDEX platform_payments_review_idx ON platform_payments (review_at) WHERE review_at IS NOT NULL;
