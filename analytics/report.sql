SELECT COUNT(*) AS reporting_installations,
       COUNT(CASE WHEN running THEN 1 END) AS running_now,
       COUNT(CASE WHEN last_seen > UTC_TIMESTAMP() - INTERVAL 24 HOUR THEN 1 END) AS active_24h
FROM jessi_usage;

SELECT device, os_version, jessi_version, tunnel, keepalive,
       COUNT(*) AS installations, SUM(running) AS running_now
FROM jessi_usage
GROUP BY device, os_version, jessi_version, tunnel, keepalive
ORDER BY installations DESC, device;
