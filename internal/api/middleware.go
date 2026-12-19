package api

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/meetsoni15/mailsentinel/internal/auth"
)

type ctxKey string

const (
	ctxKeyRequestID ctxKey = "request_id"
	ctxKeyAuth      ctxKey = "auth_principal"
)

// Principal identifies the authenticated caller (JWT user or API key).
type Principal struct {
	UserID   string
	OrgID    string
	Role     string
	Scopes   []string
	AuthType string // "jwt" or "apikey"
	KeyID    string
	RateMax  int
}

// RequestIDFromContext returns the request ID stored in ctx.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

// PrincipalFromContext returns the authenticated Principal stored in ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKeyAuth).(Principal)
	return p, ok
}

// --------------------------------------------------------------------------
// Metrics
// --------------------------------------------------------------------------

type apiMetrics struct {
	requestsTotal   *prometheus.CounterVec
	requestDuration *prometheus.HistogramVec
	checksTotal     *prometheus.CounterVec
}

func newAPIMetrics(reg prometheus.Registerer) *apiMetrics {
	m := &apiMetrics{
		requestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mailsentinel_http_requests_total",
			Help: "Total HTTP requests processed by MailSentinel API.",
		}, []string{"method", "path", "status"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "mailsentinel_http_request_duration_seconds",
			Help:    "HTTP request latency distribution.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "path"}),
		checksTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mailsentinel_checks_total",
			Help: "Total intelligence checks executed.",
		}, []string{"type", "outcome"}),
	}
	reg.MustRegister(m.requestsTotal, m.requestDuration, m.checksTotal)
	return m
}

// --------------------------------------------------------------------------
// Core HTTP Middlewares
// --------------------------------------------------------------------------

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if _, err := uuid.Parse(reqID); err != nil {
			reqID = uuid.NewString()
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://unpkg.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-XSS-Protection", "0")
		next.ServeHTTP(w, r)
	})
}

func recoverMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("http handler panic recovered",
						"component", "api",
						"request_id", RequestIDFromContext(r.Context()),
						"panic", fmt.Sprint(rec),
						"stack", string(debug.Stack()),
					)
					writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected internal error occurred.")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status  int
	body    bytes.Buffer
	capture bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	if w.capture {
		w.body.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func loggingAndMetricsMiddleware(logger *slog.Logger, m *apiMetrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			scw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(scw, r)
			dur := time.Since(start)

			statusStr := fmt.Sprintf("%d", scw.status)
			m.requestsTotal.WithLabelValues(r.Method, r.URL.Path, statusStr).Inc()
			m.requestDuration.WithLabelValues(r.Method, r.URL.Path).Observe(dur.Seconds())

			logger.Info("http request",
				"component", "api",
				"request_id", RequestIDFromContext(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"status", scw.status,
				"duration_ms", dur.Milliseconds(),
				"remote_ip", clientIP(r),
			)
		})
	}
}

func maxBodyMiddleware(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil && maxBytes > 0 {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// --------------------------------------------------------------------------
// Rate Limiter (Redis optional + in-memory fixed window fallback)
// --------------------------------------------------------------------------

type RateLimiterBackend interface {
	AllowFixedWindow(ctx context.Context, subject string, limit int, window time.Duration) (bool, int, error)
}

type memoryRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]rlBucket
	nowFn   func() time.Time
}

type rlBucket struct {
	windowID int64
	count    int
}

func newMemoryRateLimiter() *memoryRateLimiter {
	return &memoryRateLimiter{
		buckets: make(map[string]rlBucket),
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
}

func (m *memoryRateLimiter) AllowFixedWindow(_ context.Context, subject string, limit int, window time.Duration) (bool, int, error) {
	if limit <= 0 {
		return true, 0, nil
	}
	now := time.Now().UTC()
	if m.nowFn != nil {
		now = m.nowFn()
	}
	winID := now.Unix() / int64(window.Seconds())
	m.mu.Lock()
	defer m.mu.Unlock()

	b := m.buckets[subject]
	if b.windowID != winID {
		b = rlBucket{windowID: winID, count: 0}
	}
	b.count++
	m.buckets[subject] = b

	if b.count > limit {
		return false, 0, nil
	}
	return true, limit - b.count, nil
}

func (s *Server) rateLimitMiddleware(defaultLimit int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			subject := "ip:" + clientIP(r)
			limit := defaultLimit

			if p, ok := PrincipalFromContext(r.Context()); ok {
				if p.KeyID != "" {
					subject = "key:" + p.KeyID
					if p.RateMax > 0 {
						limit = p.RateMax
					}
				} else if p.OrgID != "" {
					subject = "org:" + p.OrgID
				}
			}

			allowed, remaining, err := s.rateLimiter.AllowFixedWindow(r.Context(), subject, limit, time.Minute)
			if err == nil {
				w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", limit))
				w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
				if !allowed {
					writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Rate limit exceeded. Retry shortly.")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// --------------------------------------------------------------------------
// Authentication & RBAC Middlewares
// --------------------------------------------------------------------------

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Check X-API-Key or Authorization: ApiKey ...
		apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if apiKey == "" && strings.HasPrefix(authHeader, "ApiKey ") {
			apiKey = strings.TrimSpace(strings.TrimPrefix(authHeader, "ApiKey "))
		}

		if apiKey != "" {
			hash := auth.HashAPIKey(apiKey)
			rec, err := s.store.GetAPIKeyByHash(r.Context(), hash)
			if err != nil {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid API key.")
				return
			}
			if rec.ExpiresAt != nil && time.Now().UTC().After(*rec.ExpiresAt) {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "API key has expired.")
				return
			}
			_ = s.store.TouchAPIKey(r.Context(), rec.ID)

			p := Principal{
				UserID:   rec.CreatedBy,
				OrgID:    rec.OrgID,
				Scopes:   rec.Permissions,
				AuthType: "apikey",
				KeyID:    rec.ID,
				RateMax:  rec.RateLimit,
			}
			ctx := context.WithValue(r.Context(), ctxKeyAuth, p)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// 2. Check Authorization: Bearer <jwt>
		if strings.HasPrefix(authHeader, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			claims, err := s.jwt.Parse(tok)
			if err != nil || claims.Type != "access" {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or expired bearer token.")
				return
			}
			p := Principal{
				UserID:   claims.UserID,
				OrgID:    claims.OrgID,
				Role:     claims.Role,
				AuthType: "jwt",
			}
			ctx := context.WithValue(r.Context(), ctxKeyAuth, p)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required via Bearer token or X-API-Key.")
	})
}

func requirePerm(perm auth.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required.")
				return
			}
			allowed := false
			if p.AuthType == "apikey" {
				allowed = auth.HasScope(p.Scopes, perm)
			} else {
				allowed = auth.HasRolePermission(p.Role, perm)
			}
			if !allowed {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", fmt.Sprintf("Missing required permission: %s", perm))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// --------------------------------------------------------------------------
// Idempotency Middleware
// --------------------------------------------------------------------------

type idempotencyEntry struct {
	status    int
	body      []byte
	expiresAt time.Time
}

type idempotencyStore struct {
	mu      sync.Mutex
	entries map[string]idempotencyEntry
}

func newIdempotencyStore() *idempotencyStore {
	return &idempotencyStore{entries: make(map[string]idempotencyEntry)}
}

func (s *Server) idempotencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		p, _ := PrincipalFromContext(r.Context())
		cacheKey := p.OrgID + ":" + r.URL.Path + ":" + key

		s.idempotency.mu.Lock()
		entry, ok := s.idempotency.entries[cacheKey]
		if ok && time.Now().Before(entry.expiresAt) {
			s.idempotency.mu.Unlock()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Idempotent-Replay", "true")
			w.WriteHeader(entry.status)
			_, _ = w.Write(entry.body)
			return
		}
		s.idempotency.mu.Unlock()

		scw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK, capture: true}
		next.ServeHTTP(scw, r)

		if scw.status >= 200 && scw.status < 300 {
			s.idempotency.mu.Lock()
			s.idempotency.entries[cacheKey] = idempotencyEntry{
				status:    scw.status,
				body:      append([]byte(nil), scw.body.Bytes()...),
				expiresAt: time.Now().Add(10 * time.Minute),
			}
			s.idempotency.mu.Unlock()
		}
	})
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[0])); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
