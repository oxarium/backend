-- A database router says whether its port for connections with TLS is open (contract database.md "The DB router").
ALTER TABLE router_reports ADD COLUMN pg_tls boolean NOT NULL DEFAULT false;
