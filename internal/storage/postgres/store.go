package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/meetsoni15/mailsentinel/internal/storage"
)

// Store implements storage.Store backed by PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
}

// NewPool creates a configured pgxpool.Pool and verifies connectivity.
func NewPool(ctx context.Context, dsn string, maxConns, minConns int32, maxLifetime time.Duration) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	if minConns > 0 {
		cfg.MinConns = minConns
	}
	if maxLifetime > 0 {
		cfg.MaxConnLifetime = maxLifetime
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

// NewStore wraps an existing pgxpool.Pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) CreateUserWithOrg(ctx context.Context, user *storage.User, org *storage.Organization) (*storage.OrgMembership, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, password_hash, name, role, status)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at, updated_at`,
		strings.ToLower(strings.TrimSpace(user.Email)),
		user.PasswordHash,
		user.Name,
		defaultStr(user.Role, "user"),
		defaultStr(user.Status, "active"),
	).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}

	settings := org.Settings
	if len(settings) == 0 {
		settings = json.RawMessage(`{}`)
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO organizations (name, slug, plan, settings)
		VALUES ($1, $2, $3, $4)
		RETURNING id, created_at, updated_at`,
		org.Name, org.Slug, defaultStr(org.Plan, "free"), settings,
	).Scan(&org.ID, &org.CreatedAt, &org.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}

	var m storage.OrgMembership
	err = tx.QueryRow(ctx, `
		INSERT INTO organization_members (user_id, org_id, role)
		VALUES ($1, $2, 'owner')
		RETURNING user_id, org_id, role, joined_at`,
		user.ID, org.ID,
	).Scan(&m.UserID, &m.OrgID, &m.Role, &m.JoinedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*storage.User, error) {
	var u storage.User
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, password_hash, name, role, status, created_at, updated_at
		FROM users WHERE email = $1 AND deleted_at IS NULL`,
		strings.ToLower(strings.TrimSpace(email)),
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Name, &u.Role, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*storage.User, error) {
	var u storage.User
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, password_hash, name, role, status, created_at, updated_at
		FROM users WHERE id = $1 AND deleted_at IS NULL`,
		id,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Name, &u.Role, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &u, nil
}

func (s *Store) ListUserOrgs(ctx context.Context, userID string) ([]storage.OrgMembership, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT user_id, org_id, role, joined_at
		FROM organization_members WHERE user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.OrgMembership
	for rows.Next() {
		var m storage.OrgMembership
		if err := rows.Scan(&m.UserID, &m.OrgID, &m.Role, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) CreateAPIKey(ctx context.Context, key *storage.APIKey) error {
	permsRaw, err := json.Marshal(key.Permissions)
	if err != nil {
		return err
	}
	var createdBy any
	if key.CreatedBy != "" {
		createdBy = key.CreatedBy
	}
	err = s.pool.QueryRow(ctx, `
		INSERT INTO api_keys (org_id, created_by, key_prefix, key_hash, name, permissions, rate_limit, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at`,
		key.OrgID, createdBy, key.KeyPrefix, key.KeyHash, key.Name, permsRaw, key.RateLimit, key.ExpiresAt,
	).Scan(&key.ID, &key.CreatedAt)
	return mapPGErr(err)
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, keyHash string) (*storage.APIKey, error) {
	var k storage.APIKey
	var permsRaw []byte
	var createdBy *string
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, created_by, key_prefix, key_hash, name, permissions, rate_limit, last_used, expires_at, revoked_at, created_at
		FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL`,
		keyHash,
	).Scan(&k.ID, &k.OrgID, &createdBy, &k.KeyPrefix, &k.KeyHash, &k.Name, &permsRaw, &k.RateLimit, &k.LastUsed, &k.ExpiresAt, &k.RevokedAt, &k.CreatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	if createdBy != nil {
		k.CreatedBy = *createdBy
	}
	_ = json.Unmarshal(permsRaw, &k.Permissions)
	return &k, nil
}

func (s *Store) ListAPIKeys(ctx context.Context, orgID string) ([]storage.APIKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, key_prefix, name, permissions, rate_limit, last_used, expires_at, created_at
		FROM api_keys WHERE org_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.APIKey
	for rows.Next() {
		var k storage.APIKey
		var permsRaw []byte
		if err := rows.Scan(&k.ID, &k.OrgID, &k.KeyPrefix, &k.Name, &permsRaw, &k.RateLimit, &k.LastUsed, &k.ExpiresAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(permsRaw, &k.Permissions)
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAPIKey(ctx context.Context, orgID, keyID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_keys SET revoked_at = NOW()
		WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL`, keyID, orgID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) TouchAPIKey(ctx context.Context, keyID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE api_keys SET last_used = NOW() WHERE id = $1`, keyID)
	return err
}

func (s *Store) CreateDomain(ctx context.Context, d *storage.MonitoredDomain) error {
	d.Domain = strings.ToLower(strings.TrimSpace(d.Domain))
	err := s.pool.QueryRow(ctx, `
		INSERT INTO domains (org_id, domain, status, monitoring_enabled)
		VALUES ($1, $2, $3, $4)
		RETURNING id, created_at, updated_at`,
		d.OrgID, d.Domain, defaultStr(d.Status, "active"), d.MonitoringEnabled,
	).Scan(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	return mapPGErr(err)
}

func (s *Store) GetDomain(ctx context.Context, orgID, domainID string) (*storage.MonitoredDomain, error) {
	var d storage.MonitoredDomain
	err := s.pool.QueryRow(ctx, `
		SELECT d.id, d.org_id, d.domain, d.status, d.monitoring_enabled,
		       COALESCE(m.interval_seconds, 0), d.last_score, d.last_checked, d.created_at, d.updated_at
		FROM domains d
		LEFT JOIN monitoring_jobs m ON m.domain_id = d.id
		WHERE d.id = $1 AND d.org_id = $2`, domainID, orgID,
	).Scan(&d.ID, &d.OrgID, &d.Domain, &d.Status, &d.MonitoringEnabled, &d.IntervalSeconds, &d.LastScore, &d.LastChecked, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &d, nil
}

func (s *Store) ListDomains(ctx context.Context, orgID string, page, perPage int) ([]storage.MonitoredDomain, int, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 20
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM domains WHERE org_id = $1`, orgID).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.org_id, d.domain, d.status, d.monitoring_enabled,
		       COALESCE(m.interval_seconds, 0), d.last_score, d.last_checked, d.created_at, d.updated_at
		FROM domains d
		LEFT JOIN monitoring_jobs m ON m.domain_id = d.id
		WHERE d.org_id = $1
		ORDER BY d.created_at DESC
		LIMIT $2 OFFSET $3`, orgID, perPage, (page-1)*perPage)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []storage.MonitoredDomain
	for rows.Next() {
		var d storage.MonitoredDomain
		if err := rows.Scan(&d.ID, &d.OrgID, &d.Domain, &d.Status, &d.MonitoringEnabled, &d.IntervalSeconds, &d.LastScore, &d.LastChecked, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

func (s *Store) DeleteDomain(ctx context.Context, orgID, domainID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM domains WHERE id = $1 AND org_id = $2`, domainID, orgID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) EnableMonitoring(ctx context.Context, orgID, domainID string, intervalSeconds int, checks []string) error {
	if intervalSeconds < 60 {
		intervalSeconds = 3600
	}
	checksJSON, _ := json.Marshal(checks)
	if len(checks) == 0 {
		checksJSON = []byte(`["dns","spf","dmarc"]`)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `UPDATE domains SET monitoring_enabled = TRUE WHERE id = $1 AND org_id = $2`, domainID, orgID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO monitoring_jobs (org_id, domain_id, interval_seconds, checks, status, next_run)
		VALUES ($1, $2, $3, $4, 'active', NOW() + ($3 || ' seconds')::interval)
		ON CONFLICT (domain_id) DO UPDATE
		SET interval_seconds = EXCLUDED.interval_seconds,
		    checks = EXCLUDED.checks,
		    status = 'active'`,
		orgID, domainID, intervalSeconds, checksJSON,
	)
	if err != nil {
		return mapPGErr(err)
	}
	return tx.Commit(ctx)
}

func (s *Store) SaveCheckResult(ctx context.Context, res *storage.StoredCheckResult) error {
	switch res.Type {
	case "email":
		return s.pool.QueryRow(ctx, `
			INSERT INTO email_checks (org_id, email_hash, domain, result, score)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING id, created_at`,
			nullUUID(res.OrgID), res.Target, res.Domain, res.Payload, res.Score,
		).Scan(&res.ID, &res.CreatedAt)
	case "domain":
		err := s.pool.QueryRow(ctx, `
			INSERT INTO domain_checks (org_id, domain, result, score)
			VALUES ($1, $2, $3, $4)
			RETURNING id, created_at`,
			nullUUID(res.OrgID), res.Domain, res.Payload, res.Score,
		).Scan(&res.ID, &res.CreatedAt)
		if err != nil {
			return err
		}
		if res.OrgID != "" && res.Domain != "" {
			_, _ = s.pool.Exec(ctx, `
				UPDATE domains SET last_score = $1, last_checked = $2
				WHERE org_id = $3 AND domain = $4`, res.Score, res.CreatedAt, res.OrgID, res.Domain)
		}
		return nil
	case "ip":
		return s.pool.QueryRow(ctx, `
			INSERT INTO ip_checks (org_id, ip, classification, result, score)
			VALUES ($1, $2::inet, 'checked', $3, $4)
			RETURNING id, created_at`,
			nullUUID(res.OrgID), res.Target, res.Payload, res.Score,
		).Scan(&res.ID, &res.CreatedAt)
	default:
		return fmt.Errorf("unsupported check type %q", res.Type)
	}
}

func (s *Store) GetCheckResult(ctx context.Context, orgID, id string) (*storage.StoredCheckResult, error) {
	var out storage.StoredCheckResult
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id::text, 'domain', domain, domain, score, result, created_at FROM domain_checks WHERE id = $1 AND org_id = $2
		UNION ALL
		SELECT id, org_id::text, 'email', email_hash, domain, score, result, created_at FROM email_checks WHERE id = $1 AND org_id = $2
		UNION ALL
		SELECT id, org_id::text, 'ip', host(ip), '', score, result, created_at FROM ip_checks WHERE id = $1 AND org_id = $2
		LIMIT 1`, id, orgID,
	).Scan(&out.ID, &out.OrgID, &out.Type, &out.Target, &out.Domain, &out.Score, &out.Payload, &out.CreatedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &out, nil
}

func (s *Store) GetDomainHistory(ctx context.Context, orgID, domainID string, page, perPage int) ([]storage.StoredCheckResult, int, error) {
	d, err := s.GetDomain(ctx, orgID, domainID)
	if err != nil {
		return nil, 0, err
	}
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 20
	}

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM domain_checks WHERE org_id = $1 AND domain = $2`, orgID, d.Domain).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id::text, 'domain', domain, domain, score, result, created_at
		FROM domain_checks WHERE org_id = $1 AND domain = $2
		ORDER BY created_at DESC LIMIT $3 OFFSET $4`, orgID, d.Domain, perPage, (page-1)*perPage)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []storage.StoredCheckResult
	for rows.Next() {
		var r storage.StoredCheckResult
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Type, &r.Target, &r.Domain, &r.Score, &r.Payload, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Store) SaveDomainFindings(ctx context.Context, orgID, domainID string, findings []storage.StoredFinding) error {
	for i := range findings {
		ev := findings[i].Evidence
		if len(ev) == 0 {
			ev = json.RawMessage(`[]`)
		}
		err := s.pool.QueryRow(ctx, `
			INSERT INTO reputation_findings (org_id, domain_id, category, severity, title, evidence, provider, confidence, found_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id`,
			orgID, domainID, findings[i].Category, findings[i].Severity, findings[i].Title,
			ev, findings[i].Provider, findings[i].Confidence, findings[i].FoundAt,
		).Scan(&findings[i].ID)
		if err != nil {
			return mapPGErr(err)
		}
	}
	return nil
}

func (s *Store) GetDomainFindings(ctx context.Context, orgID, domainID string, page, perPage int) ([]storage.StoredFinding, int, error) {
	if _, err := s.GetDomain(ctx, orgID, domainID); err != nil {
		return nil, 0, err
	}
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 20
	}

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM reputation_findings WHERE org_id = $1 AND domain_id = $2`, orgID, domainID).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id::text, domain_id::text, category, severity, title, COALESCE(provider,''), confidence, evidence, found_at, resolved_at
		FROM reputation_findings WHERE org_id = $1 AND domain_id = $2
		ORDER BY found_at DESC LIMIT $3 OFFSET $4`, orgID, domainID, perPage, (page-1)*perPage)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []storage.StoredFinding
	for rows.Next() {
		var f storage.StoredFinding
		if err := rows.Scan(&f.ID, &f.OrgID, &f.DomainID, &f.Category, &f.Severity, &f.Title, &f.Provider, &f.Confidence, &f.Evidence, &f.FoundAt, &f.ResolvedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

func (s *Store) GetDashboardOverview(ctx context.Context, orgID string) (*storage.DashboardOverview, error) {
	ov := &storage.DashboardOverview{
		HealthDist: map[string]int{"healthy": 0, "warning": 0, "critical": 0},
	}

	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE monitoring_enabled),
			COALESCE(AVG(last_score), 0),
			COUNT(*) FILTER (WHERE last_score >= 80),
			COUNT(*) FILTER (WHERE last_score >= 50 AND last_score < 80),
			COUNT(*) FILTER (WHERE last_score < 50)
		FROM domains WHERE org_id = $1`, orgID,
	).Scan(
		&ov.MonitoredDomains,
		&ov.ActiveMonitoring,
		&ov.AverageScore,
		&[]int{0}[0], &[]int{0}[0], &[]int{0}[0],
	)
	if err != nil {
		return nil, err
	}

	var healthy, warning, critical int
	err = s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE last_score >= 80),
			COUNT(*) FILTER (WHERE last_score >= 50 AND last_score < 80),
			COUNT(*) FILTER (WHERE last_score < 50)
		FROM domains WHERE org_id = $1`, orgID,
	).Scan(&healthy, &warning, &critical)
	if err == nil {
		ov.HealthDist["healthy"] = healthy
		ov.HealthDist["warning"] = warning
		ov.HealthDist["critical"] = critical
	}

	_ = s.pool.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM domain_checks WHERE org_id = $1 AND created_at > NOW() - INTERVAL '24 hours') +
			(SELECT COUNT(*) FROM email_checks WHERE org_id = $1 AND created_at > NOW() - INTERVAL '24 hours') +
			(SELECT COUNT(*) FROM ip_checks WHERE org_id = $1 AND created_at > NOW() - INTERVAL '24 hours')`,
		orgID,
	).Scan(&ov.TotalChecks24h)

	_ = s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM reputation_findings
		WHERE org_id = $1 AND resolved_at IS NULL AND severity IN ('critical', 'high')`,
		orgID,
	).Scan(&ov.OpenCriticalHigh)

	return ov, nil
}

func (s *Store) ListDueMonitoringJobs(ctx context.Context, now time.Time, limit int) ([]storage.MonitoringJob, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT j.id, j.org_id::text, j.domain_id::text, d.domain, j.interval_seconds, j.checks, j.status, j.last_run, j.next_run
		FROM monitoring_jobs j
		JOIN domains d ON d.id = j.domain_id
		WHERE j.status = 'active' AND j.next_run <= $1
		ORDER BY j.next_run ASC
		LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.MonitoringJob
	for rows.Next() {
		var j storage.MonitoringJob
		var checksRaw []byte
		if err := rows.Scan(&j.ID, &j.OrgID, &j.DomainID, &j.Domain, &j.IntervalSeconds, &checksRaw, &j.Status, &j.LastRun, &j.NextRun); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(checksRaw, &j.Checks)
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMonitoringJobRun(ctx context.Context, jobID string, lastRun, nextRun time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE monitoring_jobs SET last_run = $2, next_run = $3 WHERE id = $1`,
		jobID, lastRun, nextRun)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) GetLatestDNSSnapshot(ctx context.Context, domainID string) (*storage.DNSSnapshot, error) {
	var snap storage.DNSSnapshot
	err := s.pool.QueryRow(ctx, `
		SELECT id, domain_id::text, records, record_hash, captured_at
		FROM dns_snapshots WHERE domain_id = $1
		ORDER BY captured_at DESC LIMIT 1`, domainID,
	).Scan(&snap.ID, &snap.DomainID, &snap.Records, &snap.RecordHash, &snap.CapturedAt)
	if err != nil {
		return nil, mapPGErr(err)
	}
	return &snap, nil
}

func (s *Store) SaveDNSSnapshot(ctx context.Context, snap *storage.DNSSnapshot) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO dns_snapshots (domain_id, records, record_hash)
		VALUES ($1, $2, $3)
		RETURNING id, captured_at`,
		snap.DomainID, snap.Records, snap.RecordHash,
	).Scan(&snap.ID, &snap.CapturedAt)
}

func (s *Store) SaveMonitoringEvent(ctx context.Context, ev *storage.MonitoringEvent) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO monitoring_events (job_id, domain_id, event_type, severity, old_value, new_value)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, detected_at`,
		nullUUID(ev.JobID), ev.DomainID, ev.EventType, defaultStr(ev.Severity, "medium"), ev.OldValue, ev.NewValue,
	).Scan(&ev.ID, &ev.DetectedAt)
}

func (s *Store) ListMonitoringEvents(ctx context.Context, orgID, domainID string, limit int) ([]storage.MonitoringEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.id, COALESCE(e.job_id::text,''), d.org_id::text, e.domain_id::text, d.domain,
		       e.event_type, e.severity, e.old_value, e.new_value, e.detected_at
		FROM monitoring_events e
		JOIN domains d ON d.id = e.domain_id
		WHERE d.org_id = $1 AND ($2 = '' OR e.domain_id::text = $2)
		ORDER BY e.detected_at DESC
		LIMIT $3`, orgID, domainID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.MonitoringEvent
	for rows.Next() {
		var ev storage.MonitoringEvent
		if err := rows.Scan(&ev.ID, &ev.JobID, &ev.OrgID, &ev.DomainID, &ev.Domain, &ev.EventType, &ev.Severity, &ev.OldValue, &ev.NewValue, &ev.DetectedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) CreateAlertChannel(ctx context.Context, ch *storage.AlertChannel) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO alert_channels (org_id, name, type, config, enabled)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`,
		ch.OrgID, ch.Name, ch.Type, ch.Config, ch.Enabled,
	).Scan(&ch.ID, &ch.CreatedAt)
}

func (s *Store) ListAlertChannels(ctx context.Context, orgID string) ([]storage.AlertChannel, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id::text, name, type, config, enabled, created_at
		FROM alert_channels WHERE org_id = $1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.AlertChannel
	for rows.Next() {
		var ch storage.AlertChannel
		if err := rows.Scan(&ch.ID, &ch.OrgID, &ch.Name, &ch.Type, &ch.Config, &ch.Enabled, &ch.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAlertChannel(ctx context.Context, orgID, channelID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1 AND org_id = $2`, channelID, orgID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) SaveAlert(ctx context.Context, alert *storage.Alert) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO alerts (org_id, event_id, channel_id, severity, message, status, sent_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at`,
		alert.OrgID, nullUUID(alert.EventID), nullUUID(alert.ChannelID), alert.Severity, alert.Message, defaultStr(alert.Status, "pending"), alert.SentAt,
	).Scan(&alert.ID, &alert.CreatedAt)
}

func (s *Store) ListAlerts(ctx context.Context, orgID string, limit int) ([]storage.Alert, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id::text, COALESCE(event_id::text,''), COALESCE(channel_id::text,''), severity, message, status, sent_at, acknowledged_at, created_at
		FROM alerts WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.Alert
	for rows.Next() {
		var a storage.Alert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.EventID, &a.ChannelID, &a.Severity, &a.Message, &a.Status, &a.SentAt, &a.AcknowledgedAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AcknowledgeAlert(ctx context.Context, orgID, alertID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts SET status = 'acknowledged', acknowledged_at = NOW()
		WHERE id = $1 AND org_id = $2`, alertID, orgID)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) SaveDMARCReport(ctx context.Context, rep *storage.StoredDMARCReport) error {
	metaJSON, _ := json.Marshal(map[string]any{
		"policy":         rep.Policy,
		"total_messages": rep.TotalMessages,
		"passed_count":   rep.PassedCount,
		"failed_count":   rep.FailedCount,
		"senders":        rep.Senders,
	})
	return s.pool.QueryRow(ctx, `
		INSERT INTO dmarc_reports (org_id, domain, reporter, report_id, date_range_begin, date_range_end, policy_published)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, reporter, report_id) DO UPDATE SET policy_published = EXCLUDED.policy_published
		RETURNING id, parsed_at`,
		rep.OrgID, rep.Domain, rep.Reporter, rep.ReportID, rep.DateBegin, rep.DateEnd, metaJSON,
	).Scan(&rep.ID, &rep.ParsedAt)
}

func (s *Store) ListDMARCReports(ctx context.Context, orgID string, limit int) ([]storage.StoredDMARCReport, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id::text, domain, reporter, report_id, date_range_begin, date_range_end, policy_published, parsed_at
		FROM dmarc_reports WHERE org_id = $1 ORDER BY parsed_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.StoredDMARCReport
	for rows.Next() {
		var r storage.StoredDMARCReport
		var metaRaw []byte
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Domain, &r.Reporter, &r.ReportID, &r.DateBegin, &r.DateEnd, &metaRaw, &r.ParsedAt); err != nil {
			return nil, err
		}
		var meta struct {
			Policy        string          `json:"policy"`
			TotalMessages int             `json:"total_messages"`
			PassedCount   int             `json:"passed_count"`
			FailedCount   int             `json:"failed_count"`
			Senders       json.RawMessage `json:"senders"`
		}
		if json.Unmarshal(metaRaw, &meta) == nil {
			r.Policy = meta.Policy
			r.TotalMessages = meta.TotalMessages
			r.PassedCount = meta.PassedCount
			r.FailedCount = meta.FailedCount
			r.Senders = meta.Senders
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) WriteAuditLog(ctx context.Context, entry *storage.AuditLog) error {
	details := entry.Details
	if len(details) == 0 {
		details = json.RawMessage(`{}`)
	}
	var ipVal any
	if entry.IP != "" {
		ipVal = entry.IP
	}
	return s.pool.QueryRow(ctx, `
		INSERT INTO audit_logs (org_id, user_id, action, resource_type, resource_id, details, ip, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8)
		RETURNING id, created_at`,
		nullUUID(entry.OrgID), nullUUID(entry.UserID), entry.Action, entry.ResourceType,
		entry.ResourceID, details, ipVal, entry.RequestID,
	).Scan(&entry.ID, &entry.CreatedAt)
}

func mapPGErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return storage.ErrConflict
	}
	return err
}

func nullUUID(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
