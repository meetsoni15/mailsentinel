-- MailSentinel Initial PostgreSQL Schema
-- Up Migration

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Trigger function for updated_at columns
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 1. Users
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user',
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ
);
CREATE INDEX idx_users_email ON users (email) WHERE deleted_at IS NULL;

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2. Organizations
CREATE TABLE organizations (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    slug       TEXT NOT NULL UNIQUE,
    plan       TEXT NOT NULL DEFAULT 'free',
    settings   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);
CREATE INDEX idx_organizations_slug ON organizations (slug) WHERE deleted_at IS NULL;

CREATE TRIGGER trg_organizations_updated_at
    BEFORE UPDATE ON organizations FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 3. Organization Members
CREATE TABLE organization_members (
    user_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id    UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, org_id)
);
CREATE INDEX idx_org_members_org_id ON organization_members (org_id);

-- 4. API Keys (stored as SHA-256 hash; never plaintext)
CREATE TABLE api_keys (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    key_prefix  TEXT NOT NULL,
    key_hash    TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    permissions JSONB NOT NULL DEFAULT '["checks:run","domains:read"]'::jsonb,
    rate_limit  INTEGER NOT NULL DEFAULT 60,
    last_used   TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_api_keys_org_id ON api_keys (org_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_api_keys_hash ON api_keys (key_hash) WHERE revoked_at IS NULL;

-- 5. Monitored Domains
CREATE TABLE domains (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain             TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'active',
    monitoring_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_score         DOUBLE PRECISION,
    last_checked       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, domain)
);
CREATE INDEX idx_domains_org_id ON domains (org_id);
CREATE INDEX idx_domains_domain ON domains (domain);

CREATE TRIGGER trg_domains_updated_at
    BEFORE UPDATE ON domains FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 6. Domain Assets
CREATE TABLE domain_assets (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id     UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    asset_type    TEXT NOT NULL,
    data          JSONB NOT NULL,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_domain_assets_domain_id ON domain_assets (domain_id);

-- 7. Email Checks (email_hash only; never stores raw email address)
CREATE TABLE email_checks (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     UUID REFERENCES organizations(id) ON DELETE CASCADE,
    email_hash TEXT NOT NULL,
    domain     TEXT NOT NULL,
    result     JSONB NOT NULL,
    score      DOUBLE PRECISION NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_email_checks_org_created ON email_checks (org_id, created_at DESC);
CREATE INDEX idx_email_checks_domain ON email_checks (domain);
CREATE INDEX idx_email_checks_expires ON email_checks (expires_at) WHERE expires_at IS NOT NULL;

-- 8. Domain Checks
CREATE TABLE domain_checks (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     UUID REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id  UUID REFERENCES domains(id) ON DELETE SET NULL,
    domain     TEXT NOT NULL,
    result     JSONB NOT NULL,
    score      DOUBLE PRECISION NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_domain_checks_org_created ON domain_checks (org_id, created_at DESC);
CREATE INDEX idx_domain_checks_domain ON domain_checks (domain, created_at DESC);

-- 9. IP Checks
CREATE TABLE ip_checks (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         UUID REFERENCES organizations(id) ON DELETE CASCADE,
    ip             INET NOT NULL,
    classification TEXT NOT NULL,
    result         JSONB NOT NULL,
    score          DOUBLE PRECISION NOT NULL,
    expires_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_ip_checks_org_created ON ip_checks (org_id, created_at DESC);
CREATE INDEX idx_ip_checks_ip ON ip_checks (ip, created_at DESC);

-- 10. DNS Snapshots
CREATE TABLE dns_snapshots (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id   UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    records     JSONB NOT NULL,
    record_hash TEXT NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_dns_snapshots_domain_time ON dns_snapshots (domain_id, captured_at DESC);

-- 11. Authentication Records
CREATE TABLE authentication_records (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id   UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    record_type TEXT NOT NULL CHECK (record_type IN ('spf', 'dkim', 'dmarc', 'bimi', 'mta-sts', 'tls-rpt')),
    selector    TEXT,
    record      TEXT NOT NULL,
    analysis    JSONB NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_auth_records_domain_type ON authentication_records (domain_id, record_type, captured_at DESC);

-- 12. Reputation Findings
CREATE TABLE reputation_findings (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      UUID REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id   UUID REFERENCES domains(id) ON DELETE CASCADE,
    ip          INET,
    category    TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    evidence    JSONB NOT NULL DEFAULT '[]'::jsonb,
    provider    TEXT,
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    found_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);
CREATE INDEX idx_rep_findings_domain ON reputation_findings (domain_id, found_at DESC);
CREATE INDEX idx_rep_findings_unresolved ON reputation_findings (org_id, severity) WHERE resolved_at IS NULL;

-- 13. Threat Intelligence Cache
CREATE TABLE threat_intelligence (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target      TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'ip')),
    provider    TEXT NOT NULL,
    data        JSONB NOT NULL,
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (target, target_type, provider)
);
CREATE INDEX idx_threat_intel_expires ON threat_intelligence (expires_at);

-- 14. Monitoring Jobs
CREATE TABLE monitoring_jobs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id        UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (interval_seconds >= 60),
    checks           JSONB NOT NULL DEFAULT '["dns","spf","dmarc"]'::jsonb,
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'disabled')),
    last_run         TIMESTAMPTZ,
    next_run         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (domain_id)
);
CREATE INDEX idx_monitoring_jobs_due ON monitoring_jobs (next_run) WHERE status = 'active';

-- 15. Monitoring Events
CREATE TABLE monitoring_events (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id      UUID NOT NULL REFERENCES monitoring_jobs(id) ON DELETE CASCADE,
    domain_id   UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    event_type  TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'medium',
    old_value   JSONB,
    new_value   JSONB,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_monitoring_events_domain ON monitoring_events (domain_id, detected_at DESC);

-- 16. Alert Channels
CREATE TABLE alert_channels (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    type       TEXT NOT NULL CHECK (type IN ('email', 'webhook', 'slack')),
    config     JSONB NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_alert_channels_org ON alert_channels (org_id) WHERE enabled = TRUE;

-- 17. Alerts
CREATE TABLE alerts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_id        UUID REFERENCES monitoring_events(id) ON DELETE SET NULL,
    channel_id      UUID REFERENCES alert_channels(id) ON DELETE SET NULL,
    severity        TEXT NOT NULL,
    message         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'acknowledged')),
    sent_at         TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_alerts_org_status ON alerts (org_id, status, created_at DESC);

-- 18. Provider Configs (API keys encrypted at application layer)
CREATE TABLE provider_configs (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider          TEXT NOT NULL,
    api_key_encrypted BYTEA,
    settings          JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, provider)
);

-- 19. Audit Logs
CREATE TABLE audit_logs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        UUID REFERENCES organizations(id) ON DELETE SET NULL,
    user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id   TEXT,
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip            INET,
    request_id    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_org_time ON audit_logs (org_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs (action, created_at DESC);

-- 20. DMARC Reports
CREATE TABLE dmarc_reports (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id        UUID REFERENCES domains(id) ON DELETE SET NULL,
    domain           TEXT NOT NULL,
    reporter         TEXT NOT NULL,
    report_id        TEXT NOT NULL,
    date_range_begin TIMESTAMPTZ NOT NULL,
    date_range_end   TIMESTAMPTZ NOT NULL,
    policy_published JSONB NOT NULL DEFAULT '{}'::jsonb,
    xml_data         TEXT,
    parsed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, reporter, report_id)
);
CREATE INDEX idx_dmarc_reports_org_domain ON dmarc_reports (org_id, domain, date_range_begin DESC);

-- 21. DMARC Report Records
CREATE TABLE dmarc_report_records (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id     UUID NOT NULL REFERENCES dmarc_reports(id) ON DELETE CASCADE,
    source_ip     INET NOT NULL,
    count         INTEGER NOT NULL,
    spf_result    TEXT NOT NULL,
    dkim_result   TEXT NOT NULL,
    disposition   TEXT NOT NULL,
    header_from   TEXT NOT NULL,
    envelope_from TEXT
);
CREATE INDEX idx_dmarc_records_report ON dmarc_report_records (report_id);
CREATE INDEX idx_dmarc_records_source_ip ON dmarc_report_records (source_ip);
