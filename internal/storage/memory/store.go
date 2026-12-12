// Package memory provides a thread-safe in-memory Store for tests and
// lightweight standalone API execution without PostgreSQL.
package memory

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/meetsoni15/mailsentinel/internal/storage"
)

type Store struct {
	mu           sync.RWMutex
	users        map[string]*storage.User
	usersEmail   map[string]string
	orgs         map[string]*storage.Organization
	members      []storage.OrgMembership
	apiKeys      map[string]*storage.APIKey
	apiKeyHash   map[string]string
	domains      map[string]*storage.MonitoredDomain
	jobs         map[string]*storage.MonitoringJob
	snapshots    map[string][]storage.DNSSnapshot
	events       []storage.MonitoringEvent
	channels     map[string]*storage.AlertChannel
	alerts       []storage.Alert
	dmarcReports []storage.StoredDMARCReport
	results      map[string]*storage.StoredCheckResult
	resultOrder  []string
	findings     map[string][]storage.StoredFinding
	auditLogs    []storage.AuditLog
}

func NewStore() *Store {
	return &Store{
		users:      make(map[string]*storage.User),
		usersEmail: make(map[string]string),
		orgs:       make(map[string]*storage.Organization),
		apiKeys:    make(map[string]*storage.APIKey),
		apiKeyHash: make(map[string]string),
		domains:    make(map[string]*storage.MonitoredDomain),
		jobs:       make(map[string]*storage.MonitoringJob),
		snapshots:  make(map[string][]storage.DNSSnapshot),
		channels:   make(map[string]*storage.AlertChannel),
		results:    make(map[string]*storage.StoredCheckResult),
		findings:   make(map[string][]storage.StoredFinding),
	}
}

func (s *Store) Ping(_ context.Context) error { return nil }

func (s *Store) CreateUserWithOrg(_ context.Context, user *storage.User, org *storage.Organization) (*storage.OrgMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	emailKey := strings.ToLower(strings.TrimSpace(user.Email))
	if _, exists := s.usersEmail[emailKey]; exists {
		return nil, storage.ErrConflict
	}

	now := time.Now().UTC()
	if user.ID == "" {
		user.ID = uuid.NewString()
	}
	user.Email = emailKey
	user.CreatedAt = now
	user.UpdatedAt = now
	if user.Status == "" {
		user.Status = "active"
	}
	if user.Role == "" {
		user.Role = "user"
	}

	if org.ID == "" {
		org.ID = uuid.NewString()
	}
	org.CreatedAt = now
	org.UpdatedAt = now
	if org.Plan == "" {
		org.Plan = "free"
	}

	s.users[user.ID] = cloneUser(user)
	s.usersEmail[emailKey] = user.ID
	s.orgs[org.ID] = org

	m := storage.OrgMembership{
		UserID:   user.ID,
		OrgID:    org.ID,
		Role:     "owner",
		JoinedAt: now,
	}
	s.members = append(s.members, m)
	return &m, nil
}

func (s *Store) GetUserByEmail(_ context.Context, email string) (*storage.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.usersEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return cloneUser(s.users[id]), nil
}

func (s *Store) GetUserByID(_ context.Context, id string) (*storage.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return cloneUser(u), nil
}

func (s *Store) ListUserOrgs(_ context.Context, userID string) ([]storage.OrgMembership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []storage.OrgMembership
	for _, m := range s.members {
		if m.UserID == userID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Store) CreateAPIKey(_ context.Context, key *storage.APIKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.apiKeyHash[key.KeyHash]; exists {
		return storage.ErrConflict
	}
	if key.ID == "" {
		key.ID = uuid.NewString()
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	cp := *key
	s.apiKeys[key.ID] = &cp
	s.apiKeyHash[key.KeyHash] = key.ID
	return nil
}

func (s *Store) GetAPIKeyByHash(_ context.Context, keyHash string) (*storage.APIKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.apiKeyHash[keyHash]
	if !ok {
		return nil, storage.ErrNotFound
	}
	k := s.apiKeys[id]
	if k.RevokedAt != nil {
		return nil, storage.ErrNotFound
	}
	cp := *k
	return &cp, nil
}

func (s *Store) ListAPIKeys(_ context.Context, orgID string) ([]storage.APIKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []storage.APIKey
	for _, k := range s.apiKeys {
		if k.OrgID == orgID && k.RevokedAt == nil {
			out = append(out, *k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) RevokeAPIKey(_ context.Context, orgID, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.apiKeys[keyID]
	if !ok || k.OrgID != orgID || k.RevokedAt != nil {
		return storage.ErrNotFound
	}
	now := time.Now().UTC()
	k.RevokedAt = &now
	return nil
}

func (s *Store) TouchAPIKey(_ context.Context, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.apiKeys[keyID]; ok {
		now := time.Now().UTC()
		k.LastUsed = &now
	}
	return nil
}

func (s *Store) CreateDomain(_ context.Context, d *storage.MonitoredDomain) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	normDom := strings.ToLower(strings.TrimSpace(d.Domain))
	for _, existing := range s.domains {
		if existing.OrgID == d.OrgID && existing.Domain == normDom {
			return storage.ErrConflict
		}
	}
	now := time.Now().UTC()
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	d.Domain = normDom
	if d.Status == "" {
		d.Status = "active"
	}
	d.CreatedAt = now
	d.UpdatedAt = now
	cp := *d
	s.domains[d.ID] = &cp
	return nil
}

func (s *Store) GetDomain(_ context.Context, orgID, domainID string) (*storage.MonitoredDomain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return nil, storage.ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (s *Store) ListDomains(_ context.Context, orgID string, page, perPage int) ([]storage.MonitoredDomain, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var all []storage.MonitoredDomain
	for _, d := range s.domains {
		if d.OrgID == orgID {
			all = append(all, *d)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	return paginateSlice(all, page, perPage), len(all), nil
}

func (s *Store) DeleteDomain(_ context.Context, orgID, domainID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return storage.ErrNotFound
	}
	delete(s.domains, domainID)
	return nil
}

func (s *Store) EnableMonitoring(_ context.Context, orgID, domainID string, intervalSeconds int, checks []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return storage.ErrNotFound
	}
	if intervalSeconds < 60 {
		intervalSeconds = 3600
	}
	if len(checks) == 0 {
		checks = []string{"dns", "spf", "dmarc"}
	}
	d.MonitoringEnabled = true
	d.IntervalSeconds = intervalSeconds
	d.UpdatedAt = time.Now().UTC()

	if j, exists := s.jobs[domainID]; exists {
		j.IntervalSeconds = intervalSeconds
		j.Checks = append([]string(nil), checks...)
		j.Status = "active"
	} else {
		s.jobs[domainID] = &storage.MonitoringJob{
			ID:              uuid.NewString(),
			OrgID:           orgID,
			DomainID:        domainID,
			Domain:          d.Domain,
			IntervalSeconds: intervalSeconds,
			Checks:          append([]string(nil), checks...),
			Status:          "active",
			NextRun:         time.Now().UTC(),
		}
	}
	return nil
}

func (s *Store) ListDueMonitoringJobs(_ context.Context, now time.Time, limit int) ([]storage.MonitoringJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []storage.MonitoringJob
	for _, j := range s.jobs {
		if j.Status == "active" && !j.NextRun.After(now) {
			out = append(out, *j)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) UpdateMonitoringJobRun(_ context.Context, jobID string, lastRun, nextRun time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == jobID {
			lr := lastRun
			j.LastRun = &lr
			j.NextRun = nextRun
			return nil
		}
	}
	return storage.ErrNotFound
}

func (s *Store) GetLatestDNSSnapshot(_ context.Context, domainID string) (*storage.DNSSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snaps := s.snapshots[domainID]
	if len(snaps) == 0 {
		return nil, storage.ErrNotFound
	}
	cp := snaps[len(snaps)-1]
	return &cp, nil
}

func (s *Store) SaveDNSSnapshot(_ context.Context, snap *storage.DNSSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.ID == "" {
		snap.ID = uuid.NewString()
	}
	if snap.CapturedAt.IsZero() {
		snap.CapturedAt = time.Now().UTC()
	}
	s.snapshots[snap.DomainID] = append(s.snapshots[snap.DomainID], *snap)
	return nil
}

func (s *Store) SaveMonitoringEvent(_ context.Context, ev *storage.MonitoringEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.DetectedAt.IsZero() {
		ev.DetectedAt = time.Now().UTC()
	}
	s.events = append([]storage.MonitoringEvent{*ev}, s.events...)
	return nil
}

func (s *Store) ListMonitoringEvents(_ context.Context, orgID, domainID string, limit int) ([]storage.MonitoringEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var out []storage.MonitoringEvent
	for _, ev := range s.events {
		if ev.OrgID != orgID {
			continue
		}
		if domainID != "" && ev.DomainID != domainID {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *Store) CreateAlertChannel(_ context.Context, ch *storage.AlertChannel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch.ID == "" {
		ch.ID = uuid.NewString()
	}
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = time.Now().UTC()
	}
	cp := *ch
	s.channels[ch.ID] = &cp
	return nil
}

func (s *Store) ListAlertChannels(_ context.Context, orgID string) ([]storage.AlertChannel, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []storage.AlertChannel
	for _, ch := range s.channels {
		if ch.OrgID == orgID {
			out = append(out, *ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) DeleteAlertChannel(_ context.Context, orgID, channelID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.channels[channelID]
	if !ok || ch.OrgID != orgID {
		return storage.ErrNotFound
	}
	delete(s.channels, channelID)
	return nil
}

func (s *Store) SaveAlert(_ context.Context, alert *storage.Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if alert.ID == "" {
		alert.ID = uuid.NewString()
	}
	if alert.CreatedAt.IsZero() {
		alert.CreatedAt = time.Now().UTC()
	}
	s.alerts = append([]storage.Alert{*alert}, s.alerts...)
	return nil
}

func (s *Store) ListAlerts(_ context.Context, orgID string, limit int) ([]storage.Alert, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var out []storage.Alert
	for _, a := range s.alerts {
		if a.OrgID == orgID {
			out = append(out, a)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) AcknowledgeAlert(_ context.Context, orgID, alertID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.alerts {
		if s.alerts[i].ID == alertID && s.alerts[i].OrgID == orgID {
			now := time.Now().UTC()
			s.alerts[i].Status = "acknowledged"
			s.alerts[i].AcknowledgedAt = &now
			return nil
		}
	}
	return storage.ErrNotFound
}

func (s *Store) SaveDMARCReport(_ context.Context, rep *storage.StoredDMARCReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rep.ID == "" {
		rep.ID = uuid.NewString()
	}
	if rep.ParsedAt.IsZero() {
		rep.ParsedAt = time.Now().UTC()
	}
	s.dmarcReports = append([]storage.StoredDMARCReport{*rep}, s.dmarcReports...)
	return nil
}

func (s *Store) ListDMARCReports(_ context.Context, orgID string, limit int) ([]storage.StoredDMARCReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var out []storage.StoredDMARCReport
	for _, r := range s.dmarcReports {
		if r.OrgID == orgID {
			out = append(out, r)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) SaveCheckResult(_ context.Context, res *storage.StoredCheckResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res.ID == "" {
		res.ID = uuid.NewString()
	}
	if res.CreatedAt.IsZero() {
		res.CreatedAt = time.Now().UTC()
	}
	cp := *res
	s.results[res.ID] = &cp
	s.resultOrder = append(s.resultOrder, res.ID)

	if res.Type == "domain" && res.Domain != "" {
		for _, d := range s.domains {
			if d.OrgID == res.OrgID && d.Domain == res.Domain {
				sc := res.Score
				now := res.CreatedAt
				d.LastScore = &sc
				d.LastChecked = &now
				d.UpdatedAt = now
			}
		}
	}
	return nil
}

func (s *Store) GetCheckResult(_ context.Context, orgID, id string) (*storage.StoredCheckResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.results[id]
	if !ok || r.OrgID != orgID {
		return nil, storage.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (s *Store) GetDomainHistory(_ context.Context, orgID, domainID string, page, perPage int) ([]storage.StoredCheckResult, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return nil, 0, storage.ErrNotFound
	}
	var matching []storage.StoredCheckResult
	for i := len(s.resultOrder) - 1; i >= 0; i-- {
		r := s.results[s.resultOrder[i]]
		if r.OrgID == orgID && r.Domain == d.Domain {
			matching = append(matching, *r)
		}
	}
	return paginateSlice(matching, page, perPage), len(matching), nil
}

func (s *Store) SaveDomainFindings(_ context.Context, orgID, domainID string, findings []storage.StoredFinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return storage.ErrNotFound
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = uuid.NewString()
		}
		findings[i].OrgID = orgID
		findings[i].DomainID = domainID
	}
	s.findings[domainID] = append(findings, s.findings[domainID]...)
	return nil
}

func (s *Store) GetDomainFindings(_ context.Context, orgID, domainID string, page, perPage int) ([]storage.StoredFinding, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domainID]
	if !ok || d.OrgID != orgID {
		return nil, 0, storage.ErrNotFound
	}
	list := s.findings[domainID]
	return paginateSlice(list, page, perPage), len(list), nil
}

func (s *Store) GetDashboardOverview(_ context.Context, orgID string) (*storage.DashboardOverview, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ov := &storage.DashboardOverview{
		HealthDist: map[string]int{"healthy": 0, "warning": 0, "critical": 0},
	}

	var scoreSum float64
	var scoreCount int
	for _, d := range s.domains {
		if d.OrgID != orgID {
			continue
		}
		ov.MonitoredDomains++
		if d.MonitoringEnabled {
			ov.ActiveMonitoring++
		}
		if d.LastScore != nil {
			scoreSum += *d.LastScore
			scoreCount++
			switch {
			case *d.LastScore >= 80:
				ov.HealthDist["healthy"]++
			case *d.LastScore >= 50:
				ov.HealthDist["warning"]++
			default:
				ov.HealthDist["critical"]++
			}
		}
	}
	if scoreCount > 0 {
		ov.AverageScore = scoreSum / float64(scoreCount)
	}

	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	for _, r := range s.results {
		if r.OrgID == orgID && r.CreatedAt.After(cutoff) {
			ov.TotalChecks24h++
		}
	}

	for domID, list := range s.findings {
		d, ok := s.domains[domID]
		if !ok || d.OrgID != orgID {
			continue
		}
		for _, f := range list {
			if f.ResolvedAt == nil && (f.Severity == "critical" || f.Severity == "high") {
				ov.OpenCriticalHigh++
			}
			if len(ov.RecentFindings) < 10 {
				ov.RecentFindings = append(ov.RecentFindings, f)
			}
		}
	}

	return ov, nil
}

func (s *Store) WriteAuditLog(_ context.Context, entry *storage.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	s.auditLogs = append(s.auditLogs, *entry)
	return nil
}

func cloneUser(u *storage.User) *storage.User {
	cp := *u
	return &cp
}

func paginateSlice[T any](items []T, page, perPage int) []T {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 20
	}
	start := (page - 1) * perPage
	if start >= len(items) {
		return nil
	}
	end := start + perPage
	if end > len(items) {
		end = len(items)
	}
	out := make([]T, end-start)
	copy(out, items[start:end])
	return out
}
