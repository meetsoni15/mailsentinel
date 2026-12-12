-- MailSentinel Initial PostgreSQL Schema
-- Down Migration

DROP TABLE IF EXISTS dmarc_report_records;
DROP TABLE IF EXISTS dmarc_reports;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS provider_configs;
DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS alert_channels;
DROP TABLE IF EXISTS monitoring_events;
DROP TABLE IF EXISTS monitoring_jobs;
DROP TABLE IF EXISTS threat_intelligence;
DROP TABLE IF EXISTS reputation_findings;
DROP TABLE IF EXISTS authentication_records;
DROP TABLE IF EXISTS dns_snapshots;
DROP TABLE IF EXISTS ip_checks;
DROP TABLE IF EXISTS domain_checks;
DROP TABLE IF EXISTS email_checks;
DROP TABLE IF EXISTS domain_assets;
DROP TABLE IF EXISTS domains;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS organization_members;
DROP TABLE IF EXISTS organizations;
DROP TABLE IF EXISTS users;
DROP FUNCTION IF EXISTS set_updated_at();
