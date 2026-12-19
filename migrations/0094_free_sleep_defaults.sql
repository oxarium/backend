-- Free-tier sleep defaults: services 300 s -> 1800 s, databases 600 s -> 3600 s.
-- A Free service or database stores its sleep time when it is created (or moved to Free), copied
-- from the tier default. Rows still at exactly the old default move to the new one, unless an
-- audit event shows someone chose that value: a service update that set the sleep time in that
-- environment, or an operator's database update that changed sleep_after_s without changing the
-- tier (a tier change writes the tier's default, which is not a choice).

UPDATE service_runtimes r
SET sleep_after_s = 1800
WHERE r.tier = 'free'
  AND r.sleep_after_s = 300
  AND NOT EXISTS (
      SELECT 1 FROM audit_events a
      WHERE a.action = 'service.updated'
        AND a.resource_type = 'service'
        AND a.resource_id = r.service_id::text
        AND a.metadata ->> 'environment_id' = r.environment_id::text
        AND a.metadata -> 'change' ->> 'set_sleep' = 'true');

UPDATE databases d
SET sleep_after_s = 3600
WHERE d.tier = 'free'
  AND d.sleep_after_s = 600
  AND NOT EXISTS (
      SELECT 1 FROM audit_events a
      WHERE a.action = 'database.admin_updated'
        AND a.resource_type = 'database'
        AND a.resource_id = d.id::text
        AND a.metadata -> 'tier' ->> 'from' IS NOT DISTINCT FROM a.metadata -> 'tier' ->> 'to'
        AND a.metadata -> 'sleep_after_s' ->> 'from' IS DISTINCT FROM a.metadata -> 'sleep_after_s' ->> 'to');
