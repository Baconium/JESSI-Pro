CREATE TABLE jessi_report_profiles (
    profile_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    installation BINARY(32) NOT NULL,
    os_version VARCHAR(32) NOT NULL,
    jessi_version VARCHAR(32) NOT NULL,
    device VARCHAR(96) NOT NULL,
    tunnel VARCHAR(16) NOT NULL,
    keepalive VARCHAR(16) NOT NULL,
    UNIQUE KEY configuration (installation, os_version, jessi_version, device, tunnel, keepalive)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

CREATE TABLE jessi_heartbeats (
    heartbeat_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    received_at DATETIME(6) NOT NULL,
    profile_id BIGINT UNSIGNED NOT NULL,
    INDEX by_time (received_at, profile_id),
    FOREIGN KEY (profile_id) REFERENCES jessi_report_profiles (profile_id)
) ENGINE=InnoDB;

CREATE SQL SECURITY INVOKER VIEW jessi_history AS
SELECT h.heartbeat_id, h.received_at, p.installation, p.os_version, p.jessi_version,
       p.device, p.tunnel, p.keepalive
FROM jessi_heartbeats h JOIN jessi_report_profiles p USING (profile_id);

START TRANSACTION;
INSERT INTO jessi_report_profiles (installation, os_version, jessi_version, device, tunnel, keepalive)
SELECT installation, os_version, jessi_version, device, tunnel, keepalive
FROM jessi_installations;

INSERT INTO jessi_heartbeats (received_at, profile_id)
SELECT i.last_seen, p.profile_id
FROM jessi_installations i JOIN jessi_report_profiles p USING (installation);
COMMIT;
