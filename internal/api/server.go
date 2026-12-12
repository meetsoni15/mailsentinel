// Package api implements the MailSentinel versioned REST API (/api/v1).
package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

var slugNonAlphaNum = regexp.MustCompile(`[^a-z0-9-]+`)

// Server encapsulates the HTTP router and dependencies for the MailSentinel REST API.
type Server struct {
	cfg         *config.Config
	scanner     *ms.Scanner
	store       storage.Store
	jwt         *auth.JWTManager
	rateLimiter RateLimiterBackend
	idempotency *idempotencyStore
	logger      *slog.Logger
	metrics     *apiMetrics
	promReg     *prometheus.Registry
	router      chi.Router
}

// ServerOption configures optional dependencies on Server.
type ServerOption func(*Server)

// WithRateLimiter overrides the default in-memory rate limiter (e.g., with Redis).
func WithRateLimiter(rl RateLimiterBackend) ServerOption {
	return func(s *Server) {
		if rl != nil {
			s.rateLimiter = rl
		}
	}
}

// WithLogger overrides the default slog logger.
func WithLogger(l *slog.Logger) ServerOption {
	return func(s *Server) {
		if l != nil {
			s.logger = l
		}
	}
}

// NewServer constructs and wires the Chi HTTP router and all /api/v1 endpoints.
func NewServer(cfg *config.Config, scanner *ms.Scanner, store storage.Store, jwtMgr *auth.JWTManager, opts ...ServerOption) *Server {
	reg := prometheus.NewRegistry()
	s := &Server{
		cfg:         cfg,
		scanner:     scanner,
		store:       store,
		jwt:         jwtMgr,
		rateLimiter: newMemoryRateLimiter(),
		idempotency: newIdempotencyStore(),
		logger:      slog.Default(),
		promReg:     reg,
		metrics:     newAPIMetrics(reg),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.router = s.buildRouter()
	return s
}

// Router returns the root http.Handler.
func (s *Server) Router() http.Handler {
	return s.router
}

// MountExtra registers additional route groups (such as the Web UI) on the root router.
func (s *Server) MountExtra(fn func(chi.Router)) {
	if fn != nil {
		fn(s.router)
	}
}

func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(requestIDMiddleware)
	r.Use(securityHeadersMiddleware)
	r.Use(recoverMiddleware(s.logger))
	r.Use(maxBodyMiddleware(s.cfg.Server.MaxBodyBytes))
	r.Use(loggingAndMetricsMiddleware(s.logger, s.metrics))

	r.Handle("/metrics", promhttp.HandlerFor(s.promReg, promhttp.HandlerOpts{}))

	r.Route("/api/v1", func(v1 chi.Router) {
		// Unauthenticated probes
		v1.Get("/health", s.handleHealth)
		v1.Get("/ready", s.handleReady)

		// Authentication routes (strict IP rate limit)
		v1.Group(func(authGrp chi.Router) {
			authGrp.Use(s.rateLimitMiddleware(s.cfg.RateLimit.AuthPerMin))
			authGrp.Post("/auth/register", s.handleRegister)
			authGrp.Post("/auth/login", s.handleLogin)
		})

		// Authenticated routes (JWT or API key)
		v1.Group(func(priv chi.Router) {
			priv.Use(s.authMiddleware)
			priv.Use(s.rateLimitMiddleware(s.cfg.RateLimit.ChecksPerMin))
			priv.Use(s.idempotencyMiddleware)

			// Intelligence check endpoints
			priv.With(requirePerm(auth.PermChecksRun)).Post("/email/check", s.handleEmailCheck)
			priv.With(requirePerm(auth.PermChecksRun)).Post("/domain/analyze", s.handleDomainAnalyze)
			priv.With(requirePerm(auth.PermChecksRun)).Post("/domain/reputation", s.handleDomainReputation)
			priv.With(requirePerm(auth.PermChecksRun)).Post("/domain/authentication", s.handleDomainAuth)
			priv.With(requirePerm(auth.PermChecksRun)).Post("/ip/reputation", s.handleIPReputation)

			// Results lookup
			priv.With(requirePerm(auth.PermResultsRead)).Get("/results/{id}", s.handleGetResult)

			// Monitored domains & history
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/domains", s.handleListDomains)
			priv.With(requirePerm(auth.PermDomainsWrite)).Post("/domains", s.handleCreateDomain)
			priv.With(requirePerm(auth.PermDomainsWrite)).Delete("/domains/{id}", s.handleDeleteDomain)
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/domains/{id}/history", s.handleDomainHistory)
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/domains/{id}/findings", s.handleDomainFindings)
			priv.With(requirePerm(auth.PermDomainsWrite)).Post("/domains/{id}/monitor", s.handleDomainMonitor)

			// Dashboard overview
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/dashboard/overview", s.handleDashboardOverview)

			// Monitoring events, alerts, and DMARC reports
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/monitoring/events", s.handleListMonitoringEvents)
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/alerts", s.handleListAlerts)
			priv.With(requirePerm(auth.PermDomainsWrite)).Post("/alerts/{id}/acknowledge", s.handleAcknowledgeAlert)
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/alert-channels", s.handleListAlertChannels)
			priv.With(requirePerm(auth.PermOrgAdmin)).Post("/alert-channels", s.handleCreateAlertChannel)
			priv.With(requirePerm(auth.PermOrgAdmin)).Delete("/alert-channels/{id}", s.handleDeleteAlertChannel)
			priv.With(requirePerm(auth.PermDomainsRead)).Get("/dmarc/reports", s.handleListDMARCReports)
			priv.With(requirePerm(auth.PermDomainsWrite)).Post("/dmarc/reports", s.handleUploadDMARCReport)

			// API Key management (organization-scoped)
			priv.With(requirePerm(auth.PermAPIKeysManage)).Get("/orgs/{id}/apikeys", s.handleListAPIKeys)
			priv.With(requirePerm(auth.PermAPIKeysManage)).Post("/orgs/{id}/apikeys", s.handleCreateAPIKey)
			priv.With(requirePerm(auth.PermAPIKeysManage)).Delete("/orgs/{id}/apikeys/{keyId}", s.handleRevokeAPIKey)
		})
	})

	return r
}

// --------------------------------------------------------------------------
// Health & Readiness
// --------------------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "NOT_READY", "Storage dependency unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ready",
		"time":   time.Now().UTC(),
	})
}

// --------------------------------------------------------------------------
// Auth & Organization API Key Handlers
// --------------------------------------------------------------------------

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
		OrgName  string `json:"org_name"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, _, err := ms.ParseEmail(req.Email); err != nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid email address.", ErrorDetail{Field: "email", Reason: err.Error()})
		return
	}
	if len(req.Password) < 8 {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid password.", ErrorDetail{Field: "password", Reason: "must be at least 8 characters"})
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Name is required.", ErrorDetail{Field: "name", Reason: "must not be empty"})
		return
	}

	pwHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}

	orgName := strings.TrimSpace(req.OrgName)
	if orgName == "" {
		orgName = req.Name + "'s Workspace"
	}
	slug := slugNonAlphaNum.ReplaceAllString(strings.ToLower(orgName), "-")
	slug = strings.Trim(slug, "-") + "-" + uuid.NewString()[:8]

	user := &storage.User{
		Email:        req.Email,
		PasswordHash: pwHash,
		Name:         strings.TrimSpace(req.Name),
	}
	org := &storage.Organization{
		Name: orgName,
		Slug: slug,
	}

	mem, err := s.store.CreateUserWithOrg(r.Context(), user, org)
	if err != nil {
		if errors.Is(err, storage.ErrConflict) {
			writeError(w, r, http.StatusConflict, "CONFLICT", "An account with that email already exists.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to create account.")
		return
	}

	accessTok, err := s.jwt.IssueAccessToken(user.ID, org.ID, mem.Role)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUTH_ERROR", "Failed to issue access token.")
		return
	}
	refreshTok, _ := s.jwt.IssueRefreshToken(user.ID, org.ID, mem.Role)

	s.audit(r, org.ID, user.ID, "user.register", "user", user.ID, nil)

	writeJSON(w, http.StatusCreated, map[string]any{
		"user":          user,
		"organization":  org,
		"role":          mem.Role,
		"access_token":  accessTok,
		"refresh_token": refreshTok,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	user, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password.")
		return
	}
	if err := auth.VerifyPassword(req.Password, user.PasswordHash); err != nil {
		s.audit(r, "", user.ID, "user.login_failed", "user", user.ID, nil)
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password.")
		return
	}

	orgs, err := s.store.ListUserOrgs(r.Context(), user.ID)
	if err != nil || len(orgs) == 0 {
		writeError(w, r, http.StatusForbidden, "NO_ORGANIZATION", "User does not belong to any organization.")
		return
	}

	primary := orgs[0]
	accessTok, err := s.jwt.IssueAccessToken(user.ID, primary.OrgID, primary.Role)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUTH_ERROR", "Failed to issue access token.")
		return
	}
	refreshTok, _ := s.jwt.IssueRefreshToken(user.ID, primary.OrgID, primary.Role)

	s.audit(r, primary.OrgID, user.ID, "user.login", "user", user.ID, nil)

	writeJSON(w, http.StatusOK, map[string]any{
		"user":          user,
		"org_id":        primary.OrgID,
		"role":          primary.Role,
		"access_token":  accessTok,
		"refresh_token": refreshTok,
	})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	orgID := chi.URLParam(r, "id")
	if orgID != p.OrgID {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot access another organization's API keys.")
		return
	}

	keys, err := s.store.ListAPIKeys(r.Context(), orgID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list API keys.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	orgID := chi.URLParam(r, "id")
	if orgID != p.OrgID {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot create API keys for another organization.")
		return
	}

	var req struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
		RateLimit   int      `json:"rate_limit"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "API key name is required.", ErrorDetail{Field: "name", Reason: "must not be empty"})
		return
	}
	if len(req.Permissions) == 0 {
		req.Permissions = []string{string(auth.PermChecksRun), string(auth.PermResultsRead), string(auth.PermDomainsRead)}
	}
	if req.RateLimit <= 0 {
		req.RateLimit = s.cfg.RateLimit.ChecksPerMin
	}

	plain, prefix, hash, err := auth.GenerateAPIKey()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "KEY_GEN_ERROR", "Failed to generate API key.")
		return
	}

	key := &storage.APIKey{
		OrgID:       orgID,
		CreatedBy:   p.UserID,
		KeyPrefix:   prefix,
		KeyHash:     hash,
		Name:        strings.TrimSpace(req.Name),
		Permissions: req.Permissions,
		RateLimit:   req.RateLimit,
	}
	if err := s.store.CreateAPIKey(r.Context(), key); err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to store API key.")
		return
	}

	s.audit(r, orgID, p.UserID, "apikey.create", "api_key", key.ID, map[string]string{"name": key.Name})

	writeJSON(w, http.StatusCreated, map[string]any{
		"api_key": key,
		"token":   plain, // Shown once at creation
	})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	orgID := chi.URLParam(r, "id")
	keyID := chi.URLParam(r, "keyId")
	if orgID != p.OrgID {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot revoke another organization's API key.")
		return
	}

	if err := s.store.RevokeAPIKey(r.Context(), orgID, keyID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "API key not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to revoke API key.")
		return
	}

	s.audit(r, orgID, p.UserID, "apikey.revoke", "api_key", keyID, nil)
	w.WriteHeader(http.StatusNoContent)
}

// --------------------------------------------------------------------------
// Intelligence Check Handlers
// --------------------------------------------------------------------------

func (s *Server) handleEmailCheck(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		Email       string `json:"email"`
		SaveHistory bool   `json:"save_history"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Email is required.", ErrorDetail{Field: "email", Reason: "must not be empty"})
		return
	}

	res, err := s.scanner.CheckEmail(r.Context(), req.Email)
	if err != nil {
		s.metrics.checksTotal.WithLabelValues("email", "error").Inc()
		writeError(w, r, http.StatusUnprocessableEntity, "CHECK_FAILED", err.Error())
		return
	}
	s.metrics.checksTotal.WithLabelValues("email", "ok").Inc()

	var resultID string
	// Privacy requirement: never store checked email addresses by default;
	// only store pseudonymized HMAC hash when caller explicitly opts in.
	if req.SaveHistory || s.cfg.Privacy.StoreEmailHistoryByDefault {
		payload, _ := json.Marshal(res)
		stored := &storage.StoredCheckResult{
			OrgID:   p.OrgID,
			Type:    "email",
			Target:  auth.PseudonymizeEmail(s.cfg.Auth.HMACHashSecret, req.Email),
			Domain:  res.Domain,
			Score:   res.Score.Value,
			Payload: payload,
		}
		if err := s.store.SaveCheckResult(r.Context(), stored); err == nil {
			resultID = stored.ID
		}
	}

	s.logger.Info("email check completed",
		"component", "api",
		"request_id", RequestIDFromContext(r.Context()),
		"email", RedactEmail(req.Email),
		"score", res.Score.Value,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"result_id": resultID,
		"result":    res,
	})
}

func (s *Server) handleDomainAnalyze(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.scanner.AnalyzeDomain(r.Context(), req.Domain)
	if err != nil {
		s.metrics.checksTotal.WithLabelValues("domain_analyze", "error").Inc()
		status := http.StatusUnprocessableEntity
		if errors.Is(err, ms.ErrInvalidDomain) {
			status = http.StatusBadRequest
		}
		writeError(w, r, status, "VALIDATION_ERROR", err.Error())
		return
	}
	s.metrics.checksTotal.WithLabelValues("domain_analyze", "ok").Inc()

	payload, _ := json.Marshal(res)
	stored := &storage.StoredCheckResult{
		OrgID:   p.OrgID,
		Type:    "domain",
		Target:  res.Domain,
		Domain:  res.Domain,
		Score:   res.Score.Value,
		Payload: payload,
	}
	_ = s.store.SaveCheckResult(r.Context(), stored)

	writeJSON(w, http.StatusOK, map[string]any{
		"result_id": stored.ID,
		"result":    res,
	})
}

func (s *Server) handleDomainReputation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	domRes, err := s.scanner.CheckDomain(r.Context(), req.Domain)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	repRes, repErr := s.scanner.CheckReputation(r.Context(), domRes.Domain)
	if repErr != nil && !errors.Is(repErr, ms.ErrProviderUnavailable) {
		writeError(w, r, http.StatusBadGateway, "PROVIDER_ERROR", repErr.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":     domRes,
		"reputation": repRes,
	})
}

func (s *Server) handleDomainAuth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain       string `json:"domain"`
		DKIMSelector string `json:"dkim_selector"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	spfRes, err := s.scanner.CheckSPF(r.Context(), req.Domain)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	dmarcRes, _ := s.scanner.CheckDMARC(r.Context(), req.Domain)
	mxRes, _ := s.scanner.CheckMX(r.Context(), req.Domain)

	var dkimList []ms.DKIMResult
	if strings.TrimSpace(req.DKIMSelector) != "" {
		if dkimRes, err := s.scanner.CheckDKIM(r.Context(), req.Domain, req.DKIMSelector); err == nil {
			dkimList = append(dkimList, *dkimRes)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain": req.Domain,
		"spf":    spfRes,
		"dmarc":  dmarcRes,
		"dkim":   dkimList,
		"mx":     mxRes,
	})
}

func (s *Server) handleIPReputation(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		IP string `json:"ip"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.scanner.CheckIP(r.Context(), req.IP)
	if err != nil {
		s.metrics.checksTotal.WithLabelValues("ip", "error").Inc()
		if errors.Is(err, ms.ErrInvalidIP) {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid IP address.")
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "CHECK_FAILED", err.Error())
		return
	}
	s.metrics.checksTotal.WithLabelValues("ip", "ok").Inc()

	payload, _ := json.Marshal(res)
	stored := &storage.StoredCheckResult{
		OrgID:   p.OrgID,
		Type:    "ip",
		Target:  res.IP,
		Score:   res.Score.Value,
		Payload: payload,
	}
	_ = s.store.SaveCheckResult(r.Context(), stored)

	writeJSON(w, http.StatusOK, map[string]any{
		"result_id": stored.ID,
		"result":    res,
	})
}

func (s *Server) handleGetResult(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	res, err := s.store.GetCheckResult(r.Context(), p.OrgID, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Check result not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to retrieve check result.")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --------------------------------------------------------------------------
// Domain Management & Dashboard Handlers
// --------------------------------------------------------------------------

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	page, perPage := parsePagination(r)
	domains, total, err := s.store.ListDomains(r.Context(), p.OrgID, page, perPage)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to list domains.")
		return
	}
	writePaginationHeaders(w, r, page, perPage, total)
	writeJSON(w, http.StatusOK, map[string]any{
		"domains":  domains,
		"total":    total,
		"page":     page,
		"per_page": perPage,
	})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Validate domain via CheckSPF/normalize check semantics (or CheckDomain)
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if dom == "" || !strings.Contains(dom, ".") {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "Valid domain name is required.", ErrorDetail{Field: "domain", Reason: "must be a valid FQDN"})
		return
	}

	d := &storage.MonitoredDomain{
		OrgID:  p.OrgID,
		Domain: dom,
	}
	if err := s.store.CreateDomain(r.Context(), d); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			writeError(w, r, http.StatusConflict, "CONFLICT", "Domain already registered for this organization.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to register domain.")
		return
	}

	s.audit(r, p.OrgID, p.UserID, "domain.create", "domain", d.ID, map[string]string{"domain": d.Domain})
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteDomain(r.Context(), p.OrgID, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to delete domain.")
		return
	}
	s.audit(r, p.OrgID, p.UserID, "domain.delete", "domain", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDomainHistory(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	page, perPage := parsePagination(r)
	history, total, err := s.store.GetDomainHistory(r.Context(), p.OrgID, id, page, perPage)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to retrieve domain history.")
		return
	}
	writePaginationHeaders(w, r, page, perPage, total)
	writeJSON(w, http.StatusOK, map[string]any{
		"history":  history,
		"total":    total,
		"page":     page,
		"per_page": perPage,
	})
}

func (s *Server) handleDomainFindings(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	page, perPage := parsePagination(r)
	findings, total, err := s.store.GetDomainFindings(r.Context(), p.OrgID, id, page, perPage)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to retrieve findings.")
		return
	}
	writePaginationHeaders(w, r, page, perPage, total)
	writeJSON(w, http.StatusOK, map[string]any{
		"findings": findings,
		"total":    total,
		"page":     page,
		"per_page": perPage,
	})
}

func (s *Server) handleDomainMonitor(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		IntervalSeconds int      `json:"interval_seconds"`
		Checks          []string `json:"checks"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.IntervalSeconds < 60 {
		req.IntervalSeconds = 3600
	}
	if err := s.store.EnableMonitoring(r.Context(), p.OrgID, id, req.IntervalSeconds, req.Checks); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found.")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to enable monitoring.")
		return
	}
	s.audit(r, p.OrgID, p.UserID, "domain.monitor.enable", "domain", id, req)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain_id":        id,
		"monitoring":       true,
		"interval_seconds": req.IntervalSeconds,
	})
}

func (s *Server) handleDashboardOverview(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	ov, err := s.store.GetDashboardOverview(r.Context(), p.OrgID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to load dashboard overview.")
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Malformed JSON request body: "+err.Error())
		return false
	}
	return true
}

func (s *Server) audit(r *http.Request, orgID, userID, action, resType, resID string, details any) {
	var raw json.RawMessage
	if details != nil {
		raw, _ = json.Marshal(details)
	}
	_ = s.store.WriteAuditLog(r.Context(), &storage.AuditLog{
		OrgID:        orgID,
		UserID:       userID,
		Action:       action,
		ResourceType: resType,
		ResourceID:   resID,
		Details:      raw,
		IP:           clientIP(r),
		RequestID:    RequestIDFromContext(r.Context()),
	})
}
