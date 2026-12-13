-- Iteration 5: the operator's certificate for the sign-in hosts
-- (`*.AUTH_DOMAIN`, from AUTH_TLS_CERT_FILE / AUTH_TLS_KEY_FILE), stored
-- like the APPS_DOMAIN one under its own origin. Expand only: an older
-- control plane reads the row as one more certificate for the HTTP routers.
ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_origin_check;
ALTER TABLE certificates ADD CONSTRAINT certificates_origin_check
    CHECK (origin IN ('operator', 'operator_auth', 'acme'));
CREATE UNIQUE INDEX IF NOT EXISTS certificates_operator_auth_key ON certificates (origin)
    WHERE origin = 'operator_auth';
