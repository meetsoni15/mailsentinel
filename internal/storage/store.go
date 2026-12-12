// Package storage defines persistence models and repository interfaces for
// MailSentinel's API server and background worker.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var (
	// ErrNotFound indicates the requested record does not exist.
	ErrNotFound = errors.New("storage: record not found")

	// ErrConflict indicates a uniqueness constraint violation.
	ErrConflict = errors.New("storage: record already exists")
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Organization struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Slug      string          `json:"slug"`
	Plan      string          `json:"plan"`
	Settings  json.RawMessage `json:"settings,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type OrgMembership struct {
	UserID   string    `json:"user_id"`
	OrgID    string    `json:"org_id"`
	Role     string    `json:"role"` // owner, admin, member, viewer
	JoinedAt time.Time `json:"joined_at"`
}

type APIKey struct {
	ID          string     `json:"id"`
	OrgID       string     `json:"org_id"`
	CreatedBy   string     `json:"created_by,omitempty"`
	KeyPrefix   string     `json:"key_prefix"`
	KeyHash     string     `json:"-"`
	Name        string     `json:"name"`
	Permissions []string   `json:"permissions"`
	RateLimit   int        `json:"rate_limit"`
	LastUsed    *time.Time `json:"last_used,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type MonitoredDomain struct {
	ID                string     `json:"id"`
	OrgID             string     `json:"org_id"`
	Domain            string     `json:"domain"`
	Status            string     `json:"status"`
	MonitoringEnabled bool       `json:"monitoring_enabled"`
	IntervalSeconds   int        `json:"interval_seconds,omitempty"`
	LastScore         *float64   `json:"last_score,omitempty"`
	LastChecked       *time.Time `json:"last_checked,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type StoredCheckResult struct {
	ID        string          `json:"id"`
	OrgID     string          `json:"org_id"`
	Type      string          `json:"type"`   // email, domain, ip
	Target    string          `json:"target"` // domain, IP, or HMAC email hash (never plaintext email)
	Domain    string          `json:"domain,omitempty"`
	Score     float64         `json:"score"`
	Payload   json.RawMessage `json:"result"`
	CreatedAt time.Time       `json:"created_at"`
}

type StoredFinding struct {
	ID         string          `json:"id"`
	OrgID      string          `json:"org_id"`
	DomainID   string          `json:"domain_id"`
	Category   string          `json:"category"`
	Severity   string          `json:"severity"`
	Title      string          `json:"title"`
	Provider   string          `json:"provider,omitempty"`
	Confidence float64         `json:"confidence"`
	Evidence   json.RawMessage `json:"evidence,omitempty"`
	FoundAt    time.Time       `json:"found_at"`
	ResolvedAt *time.Time      `json:"resolved_at,omitempty"`
}

type AuditLog struct {
	ID           string          `json:"id"`
	OrgID        string          `json:"org_id,omitempty"`
	UserID       string          `json:"user_id,omitempty"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id,omitempty"`
	Details      json.RawMessage `json:"details,omitempty"`
	IP           string          `json:"ip,omitempty"`
	RequestID    string          `json:"request_id,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

type DashboardOverview struct {
	MonitoredDomains int             `json:"monitored_domains"`
	ActiveMonitoring int             `json:"active_monitoring"`
	AverageScore     float64         `json:"average_score"`
	TotalChecks24h   int             `json:"total_checks_24h"`
	OpenCriticalHigh int             `json:"open_critical_high"`
	RecentFindings   []StoredFinding `json:"recent_findings"`
	HealthDist       map[string]int  `json:"health_distribution"` // healthy, warning, critical
}

type DNSSnapshot struct {
	ID         string          `json:"id"`
	DomainID   string          `json:"domain_id"`
	Records    json.RawMessage `json:"records"`
	RecordHash string          `json:"record_hash"`
	CapturedAt time.Time       `json:"captured_at"`
}

type MonitoringJob struct {
	ID              string     `json:"id"`
	OrgID           string     `json:"org_id"`
	DomainID        string     `json:"domain_id"`
	Domain          string     `json:"domain"`
	IntervalSeconds int        `json:"interval_seconds"`
	Checks          []string   `json:"checks"`
	Status          string     `json:"status"`
	LastRun         *time.Time `json:"last_run,omitempty"`
	NextRun         time.Time  `json:"next_run"`
}

type MonitoringEvent struct {
	ID         string          `json:"id"`
	JobID      string          `json:"job_id,omitempty"`
	OrgID      string          `json:"org_id"`
	DomainID   string          `json:"domain_id"`
	Domain     string          `json:"domain,omitempty"`
	EventType  string          `json:"event_type"`
	Severity   string          `json:"severity"`
	OldValue   json.RawMessage `json:"old_value,omitempty"`
	NewValue   json.RawMessage `json:"new_value,omitempty"`
	DetectedAt time.Time       `json:"detected_at"`
}

type AlertChannel struct {
	ID        string          `json:"id"`
	OrgID     string          `json:"org_id"`
	Name      string          `json:"name"`
	Type      string          `json:"type"` // webhook, slack, email
	Config    json.RawMessage `json:"config"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
}

type Alert struct {
	ID             string     `json:"id"`
	OrgID          string     `json:"org_id"`
	EventID        string     `json:"event_id,omitempty"`
	ChannelID      string     `json:"channel_id,omitempty"`
	Severity       string     `json:"severity"`
	Message        string     `json:"message"`
	Status         string     `json:"status"` // pending, sent, failed, acknowledged
	SentAt         *time.Time `json:"sent_at,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type StoredDMARCReport struct {
	ID            string          `json:"id"`
	OrgID         string          `json:"org_id"`
	Domain        string          `json:"domain"`
	Reporter      string          `json:"reporter"`
	ReportID      string          `json:"report_id"`
	DateBegin     time.Time       `json:"date_begin"`
	DateEnd       time.Time       `json:"date_end"`
	Policy        string          `json:"policy"`
	TotalMessages int             `json:"total_messages"`
	PassedCount   int             `json:"passed_count"`
	FailedCount   int             `json:"failed_count"`
	Senders       json.RawMessage `json:"senders"`
	ParsedAt      time.Time       `json:"parsed_at"`
}

// Store defines the persistence contract required by the API and worker.
type Store interface {
	Ping(ctx context.Context) error

	// Users & Orgs
	CreateUserWithOrg(ctx context.Context, user *User, org *Organization) (*OrgMembership, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)
	ListUserOrgs(ctx context.Context, userID string) ([]OrgMembership, error)

	// API Keys
	CreateAPIKey(ctx context.Context, key *APIKey) error
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error)
	ListAPIKeys(ctx context.Context, orgID string) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, orgID, keyID string) error
	TouchAPIKey(ctx context.Context, keyID string) error

	// Domains & Monitoring
	CreateDomain(ctx context.Context, d *MonitoredDomain) error
	GetDomain(ctx context.Context, orgID, domainID string) (*MonitoredDomain, error)
	ListDomains(ctx context.Context, orgID string, page, perPage int) ([]MonitoredDomain, int, error)
	DeleteDomain(ctx context.Context, orgID, domainID string) error
	EnableMonitoring(ctx context.Context, orgID, domainID string, intervalSeconds int, checks []string) error
	ListDueMonitoringJobs(ctx context.Context, now time.Time, limit int) ([]MonitoringJob, error)
	UpdateMonitoringJobRun(ctx context.Context, jobID string, lastRun, nextRun time.Time) error
	GetLatestDNSSnapshot(ctx context.Context, domainID string) (*DNSSnapshot, error)
	SaveDNSSnapshot(ctx context.Context, snap *DNSSnapshot) error
	SaveMonitoringEvent(ctx context.Context, ev *MonitoringEvent) error
	ListMonitoringEvents(ctx context.Context, orgID, domainID string, limit int) ([]MonitoringEvent, error)

	// Alerts & Channels
	CreateAlertChannel(ctx context.Context, ch *AlertChannel) error
	ListAlertChannels(ctx context.Context, orgID string) ([]AlertChannel, error)
	DeleteAlertChannel(ctx context.Context, orgID, channelID string) error
	SaveAlert(ctx context.Context, alert *Alert) error
	ListAlerts(ctx context.Context, orgID string, limit int) ([]Alert, error)
	AcknowledgeAlert(ctx context.Context, orgID, alertID string) error

	// DMARC Reports
	SaveDMARCReport(ctx context.Context, rep *StoredDMARCReport) error
	ListDMARCReports(ctx context.Context, orgID string, limit int) ([]StoredDMARCReport, error)

	// Check Results & Findings
	SaveCheckResult(ctx context.Context, res *StoredCheckResult) error
	GetCheckResult(ctx context.Context, orgID, id string) (*StoredCheckResult, error)
	GetDomainHistory(ctx context.Context, orgID, domainID string, page, perPage int) ([]StoredCheckResult, int, error)
	SaveDomainFindings(ctx context.Context, orgID, domainID string, findings []StoredFinding) error
	GetDomainFindings(ctx context.Context, orgID, domainID string, page, perPage int) ([]StoredFinding, int, error)
	GetDashboardOverview(ctx context.Context, orgID string) (*DashboardOverview, error)

	// Audit
	WriteAuditLog(ctx context.Context, entry *AuditLog) error
}
