CREATE TABLE jessi_installations (
    installation BINARY(32) PRIMARY KEY,
    os_version VARCHAR(32) NOT NULL,
    jessi_version VARCHAR(32) NOT NULL,
    device VARCHAR(96) NOT NULL,
    tunnel VARCHAR(16) NOT NULL,
    keepalive VARCHAR(16) NOT NULL,
    last_seen DATETIME(6) NOT NULL,
    INDEX (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE SQL SECURITY INVOKER VIEW jessi_usage AS
SELECT os_version, jessi_version, device, tunnel, keepalive, last_seen,
       last_seen > UTC_TIMESTAMP(6) - INTERVAL 5 MINUTE AS running
FROM jessi_installations;
