-- The Data API's service does not serve a database whose exposed schemas are above what it keeps in memory
-- for them (`schema_too_large` in the report): the environment shows it as it shows the others.
ALTER TABLE data_api_errors DROP CONSTRAINT data_api_errors_error_check;
ALTER TABLE data_api_errors ADD CONSTRAINT data_api_errors_error_check
    CHECK (error IN ('embed_function_missing', 'embed_function_denied', 'schema_too_large'));
