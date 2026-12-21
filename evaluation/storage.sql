-- CloudGuard storage snapshot: table sizes (including indexes and TOAST) and row counts.
-- Docker:  Get-Content evaluation\storage.sql | docker compose exec -T db psql -U cloudguard -d cloudguard
-- Take one snapshot before and one after a load run; growth per row = size delta / row delta.
SELECT now() AS taken_at,
       c.relname AS table_name,
       pg_total_relation_size(c.oid) AS total_bytes,
       pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
       c.reltuples::bigint AS estimated_rows
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r'
  AND c.relname IN ('metric_samples', 'security_events', 'check_results', 'alerts', 'audit_log')
ORDER BY total_bytes DESC;

SELECT (SELECT count(*) FROM metric_samples) AS metric_samples,
       (SELECT count(*) FROM security_events) AS security_events,
       (SELECT count(*) FROM check_results) AS check_results,
       pg_database_size(current_database()) AS database_bytes;
