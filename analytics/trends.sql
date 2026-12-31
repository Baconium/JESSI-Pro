SELECT DATE(received_at) AS day_utc,
       COUNT(DISTINCT installation) AS active_installations,
       COUNT(*) AS heartbeats
FROM jessi_history
WHERE received_at >= UTC_DATE() - INTERVAL 29 DAY
GROUP BY day_utc
ORDER BY day_utc;

SET @as_of = UTC_TIMESTAMP(6) - INTERVAL 1 HOUR;
SELECT COUNT(DISTINCT installation) AS running_at_sample
FROM jessi_history
WHERE received_at > @as_of - INTERVAL 5 MINUTE AND received_at <= @as_of;
