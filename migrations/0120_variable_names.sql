-- The names of variables may have small letters as well (apps.md "Model"): compose files use them, and
-- an app reads exactly the name that its file says.
-- NOT VALID: existing rows satisfy the narrower check they were written under, so no scan is needed;
-- new rows are checked as usual.
ALTER TABLE variables DROP CONSTRAINT variables_key_check;
ALTER TABLE variables ADD CONSTRAINT variables_key_check CHECK (key ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$') NOT VALID;
ALTER TABLE import_variables DROP CONSTRAINT import_variables_key_check;
ALTER TABLE import_variables ADD CONSTRAINT import_variables_key_check
    CHECK (key ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$') NOT VALID;
