-- Preserve the legacy numeric IDs as strings. Cloudflare records have an associated zone ID.
ALTER TABLE dns_records
  MODIFY COLUMN record_id VARCHAR(32) NOT NULL,
  ADD COLUMN zone_id CHAR(32) DEFAULT NULL;
