package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/meetsoni15/mailsentinel/internal/auth"
	"github.com/meetsoni15/mailsentinel/internal/config"
	"github.com/meetsoni15/mailsentinel/internal/dmarc"
	"github.com/meetsoni15/mailsentinel/internal/intelligence/lookalike"
	"github.com/meetsoni15/mailsentinel/internal/storage"
	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
	"github.com/meetsoni15/mailsentinel/web"
)

var slugClean = regexp.MustCompile(`[^a-z0-9-]+`)

type sessionUser struct {
	UserID string
	OrgID  string
	Email  string
	Role   string
}

type ctxKey string

const ctxSessionUser ctxKey = "ui_session_user"

// Handler serves all MailSentinel web UI pages and HTMX endpoints.
type Handler struct {
	cfg      *config.Config
	scanner  *ms.Scanner
	store    storage.Store
	jwt      *auth.JWTManager
	authTmpl *template.Template
	pages    map[string]*template.Template
	partials *template.Template
	staticFS http.Handler
}

// NewHandler parses all embedded templates once and returns a ready Handler.
func NewHandler(cfg *config.Config, scanner *ms.Scanner, store storage.Store, jwtMgr *auth.JWTManager) (*Handler, error) {
	funcs := template.FuncMap{
		"mul100": func(v float64) float64 { return v * 100 },
		"derefFloat": func(p *float64) float64 {
			if p == nil {
				return 0
			}
			return *p
		},
	}

	authTmpl, err := template.New("auth.html").Funcs(funcs).ParseFS(web.FS, "templates/pages/auth.html")
	if err != nil {
		return nil, fmt.Errorf("parse auth template: %w", err)
	}

	partials, err := template.New("partials").Funcs(funcs).ParseFS(web.FS, "templates/partials/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse partials: %w", err)
	}

	pageNames := []string{"dashboard", "email", "domain", "ip", "monitoring", "dmarc", "threats", "settings"}
	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		t, err := template.New("base").Funcs(funcs).ParseFS(
			web.FS,
			"templates/layouts/base.html",
			"templates/pages/"+name+".html",
			"templates/partials/*.html",
		)
		if err != nil {
			return nil, fmt.Errorf("parse page %s: %w", name, err)
		}
		pages[name] = t
	}

	staticSub, err := fs.Sub(web.FS, "static")
	if err != nil {
		return nil, fmt.Errorf("static fs: %w", err)
	}

	return &Handler{
		cfg:      cfg,
		scanner:  scanner,
		store:    store,
		jwt:      jwtMgr,
		authTmpl: authTmpl,
		pages:    pages,
		partials: partials,
		staticFS: http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))),
	}, nil
}

// Mount registers UI routes onto r.
func (h *Handler) Mount(r chi.Router) {
	r.Handle("/static/*", h.staticFS)

	r.Group(func(uiGrp chi.Router) {
		uiGrp.Use(csrfMiddleware)

		// Public auth routes
		uiGrp.Get("/", h.handleRoot)
		uiGrp.Get("/login", h.handleLoginPage)
		uiGrp.Post("/login", h.handleLoginSubmit)
		uiGrp.Get("/register", h.handleRegisterPage)
		uiGrp.Post("/register", h.handleRegisterSubmit)
		uiGrp.Post("/logout", h.handleLogout)

		// Authenticated app routes
		uiGrp.Group(func(authed chi.Router) {
			authed.Use(h.requireSession)

			authed.Get("/dashboard", h.handleDashboard)
			authed.Get("/email", h.handleEmailPage)
			authed.Post("/ui/email/check", h.handleEmailCheckPartial)

			authed.Get("/domain", h.handleDomainPage)
			authed.Post("/ui/domain/analyze", h.handleDomainAnalyzePartial)

			authed.Get("/ip", h.handleIPPage)
			authed.Post("/ui/ip/check", h.handleIPCheckPartial)

			authed.Get("/monitoring", h.handleMonitoringPage)
			authed.Post("/ui/monitoring/domains", h.handleMonitoringAdd)
			authed.Post("/ui/monitoring/domains/{id}/enable", h.handleMonitoringEnable)
			authed.Delete("/ui/monitoring/domains/{id}", h.handleMonitoringDelete)
			authed.Post("/ui/monitoring/alerts/{id}/ack", h.handleMonitoringAckAlert)

			authed.Get("/dmarc", h.handleDMARCPage)
			authed.Post("/ui/dmarc/parse", h.handleDMARCParsePartial)

			authed.Get("/threats", h.handleThreatsPage)
			authed.Post("/ui/threats/lookalike", h.handleThreatLookalikePartial)

			authed.Get("/settings", h.handleSettingsPage)
			authed.Post("/ui/settings/apikeys", h.handleSettingsCreateAPIKey)
			authed.Delete("/ui/settings/apikeys/{id}", h.handleSettingsRevokeAPIKey)
			authed.Post("/ui/settings/channels", h.handleSettingsCreateChannel)
			authed.Delete("/ui/settings/channels/{id}", h.handleSettingsDeleteChannel)
		})
	})
}

func (h *Handler) baseData(w http.ResponseWriter, r *http.Request, title, activeNav string) map[string]any {
	csrf := ensureCSRFCookie(w, r)
	su, _ := r.Context().Value(ctxSessionUser).(sessionUser)
	orgShort := su.OrgID
	if len(orgShort) > 8 {
		orgShort = orgShort[:8]
	}
	return map[string]any{
		"Title":      title,
		"ActiveNav":  activeNav,
		"CSRFToken":  csrf,
		"UserEmail":  su.Email,
		"Role":       su.Role,
		"OrgID":      su.OrgID,
		"OrgIDShort": orgShort,
	}
}

func (h *Handler) renderPage(w http.ResponseWriter, name string, data any) {
	t, ok := h.pages[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "render error: "+err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handler) renderPartial(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.partials.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "render error: "+err.Error(), http.StatusInternalServerError)
	}
}

// --------------------------------------------------------------------------
// Session & Auth Handlers
// --------------------------------------------------------------------------

func (h *Handler) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		claims, err := h.jwt.Parse(c.Value)
		if err != nil || claims.Type != "access" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u, err := h.store.GetUserByID(r.Context(), claims.UserID)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSessionUser, sessionUser{
			UserID: u.ID,
			OrgID:  claims.OrgID,
			Email:  u.Email,
			Role:   claims.Role,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
		MaxAge:   int(h.cfg.Auth.AccessTokenTTL.Seconds()),
	})
}

func (h *Handler) handleRoot(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if claims, err := h.jwt.Parse(c.Value); err == nil && claims.Type == "access" {
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.authTmpl.Execute(w, map[string]any{
		"IsRegister": false,
		"CSRFToken":  ensureCSRFCookie(w, r),
	})
}

func (h *Handler) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	renderErr := func(msg string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = h.authTmpl.Execute(w, map[string]any{
			"IsRegister": false,
			"CSRFToken":  ensureCSRFCookie(w, r),
			"Error":      msg,
		})
	}

	u, err := h.store.GetUserByEmail(r.Context(), email)
	if err != nil || auth.VerifyPassword(password, u.PasswordHash) != nil {
		renderErr("Invalid email or password.")
		return
	}
	orgs, err := h.store.ListUserOrgs(r.Context(), u.ID)
	if err != nil || len(orgs) == 0 {
		renderErr("No organization assigned to account.")
		return
	}
	tok, err := h.jwt.IssueAccessToken(u.ID, orgs[0].OrgID, orgs[0].Role)
	if err != nil {
		renderErr("Failed to start session.")
		return
	}
	h.setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handler) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.authTmpl.Execute(w, map[string]any{
		"IsRegister": true,
		"CSRFToken":  ensureCSRFCookie(w, r),
	})
}

func (h *Handler) handleRegisterSubmit(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	orgName := strings.TrimSpace(r.FormValue("org_name"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	renderErr := func(status int, msg string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = h.authTmpl.Execute(w, map[string]any{
			"IsRegister": true,
			"CSRFToken":  ensureCSRFCookie(w, r),
			"Error":      msg,
		})
	}

	if _, _, err := ms.ParseEmail(email); err != nil {
		renderErr(http.StatusBadRequest, "Please enter a valid email address.")
		return
	}
	if name == "" || len(password) < 8 {
		renderErr(http.StatusBadRequest, "Name and a password of at least 8 characters are required.")
		return
	}
	pwHash, err := auth.HashPassword(password)
	if err != nil {
		renderErr(http.StatusBadRequest, err.Error())
		return
	}
	if orgName == "" {
		orgName = name + "'s Workspace"
	}
	slug := strings.Trim(slugClean.ReplaceAllString(strings.ToLower(orgName), "-"), "-") + "-" + uuid.NewString()[:8]

	u := &storage.User{Email: email, PasswordHash: pwHash, Name: name}
	org := &storage.Organization{Name: orgName, Slug: slug}
	mem, err := h.store.CreateUserWithOrg(r.Context(), u, org)
	if err != nil {
		if errors.Is(err, storage.ErrConflict) {
			renderErr(http.StatusConflict, "An account with this email already exists.")
			return
		}
		renderErr(http.StatusInternalServerError, "Failed to register account.")
		return
	}
	tok, err := h.jwt.IssueAccessToken(u.ID, org.ID, mem.Role)
	if err != nil {
		renderErr(http.StatusInternalServerError, "Session creation failed.")
		return
	}
	h.setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --------------------------------------------------------------------------
// Dashboard & Checker Pages
// --------------------------------------------------------------------------

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(w, r, "Security Posture Dashboard", "dashboard")
	su := r.Context().Value(ctxSessionUser).(sessionUser)

	ov, err := h.store.GetDashboardOverview(r.Context(), su.OrgID)
	if err != nil {
		ov = &storage.DashboardOverview{HealthDist: map[string]int{"healthy": 0, "warning": 0, "critical": 0}}
	}

	chartCfg, _ := json.Marshal(map[string]any{
		"type": "doughnut",
		"data": map[string]any{
			"labels": []string{"Healthy (>=80)", "Warning (50-79)", "Critical (<50)"},
			"datasets": []map[string]any{{
				"data":            []int{ov.HealthDist["healthy"], ov.HealthDist["warning"], ov.HealthDist["critical"]},
				"backgroundColor": []string{"#10b981", "#f59e0b", "#ef4444"},
				"borderWidth":     0,
			}},
		},
		"options": map[string]any{
			"responsive":          true,
			"maintainAspectRatio": false,
			"plugins": map[string]any{
				"legend": map[string]any{"position": "bottom", "labels": map[string]any{"color": "#94a3b8"}},
			},
		},
	})

	data["Overview"] = ov
	data["ChartConfigJSON"] = string(chartCfg)
	h.renderPage(w, "dashboard", data)
}

func (h *Handler) handleEmailPage(w http.ResponseWriter, r *http.Request) {
	h.renderPage(w, "email", h.baseData(w, r, "Email Intelligence", "email"))
}

func (h *Handler) handleEmailCheckPartial(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.FormValue("email"))
	res, err := h.scanner.CheckEmail(r.Context(), email)
	if err != nil {
		h.renderPartial(w, "email_result", map[string]any{"Error": err.Error()})
		return
	}
	h.renderPartial(w, "email_result", map[string]any{"Result": res})
}

func (h *Handler) handleDomainPage(w http.ResponseWriter, r *http.Request) {
	h.renderPage(w, "domain", h.baseData(w, r, "Domain Intelligence", "domain"))
}

func (h *Handler) handleDomainAnalyzePartial(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	domain := strings.TrimSpace(r.FormValue("domain"))
	selector := strings.TrimSpace(r.FormValue("selector"))

	analysis, err := h.scanner.AnalyzeDomain(r.Context(), domain)
	if err != nil {
		h.renderPartial(w, "domain_result", map[string]any{"Error": err.Error()})
		return
	}

	var dkimRes *ms.DKIMResult
	if selector != "" {
		if d, err := h.scanner.CheckDKIM(r.Context(), analysis.Domain, selector); err == nil {
			dkimRes = d
		}
	}

	payload, _ := json.Marshal(analysis)
	_ = h.store.SaveCheckResult(r.Context(), &storage.StoredCheckResult{
		OrgID:   su.OrgID,
		Type:    "domain",
		Target:  analysis.Domain,
		Domain:  analysis.Domain,
		Score:   analysis.Score.Value,
		Payload: payload,
	})

	h.renderPartial(w, "domain_result", map[string]any{
		"Analysis": analysis,
		"DKIM":     dkimRes,
	})
}

func (h *Handler) handleIPPage(w http.ResponseWriter, r *http.Request) {
	h.renderPage(w, "ip", h.baseData(w, r, "IP Intelligence", "ip"))
}

func (h *Handler) handleIPCheckPartial(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	ip := strings.TrimSpace(r.FormValue("ip"))

	res, err := h.scanner.CheckIP(r.Context(), ip)
	if err != nil {
		h.renderPartial(w, "ip_result", map[string]any{"Error": err.Error()})
		return
	}

	payload, _ := json.Marshal(res)
	_ = h.store.SaveCheckResult(r.Context(), &storage.StoredCheckResult{
		OrgID:   su.OrgID,
		Type:    "ip",
		Target:  res.IP,
		Score:   res.Score.Value,
		Payload: payload,
	})

	h.renderPartial(w, "ip_result", map[string]any{"Result": res})
}

// --------------------------------------------------------------------------
// Monitoring Handlers
// --------------------------------------------------------------------------

func (h *Handler) monitoringData(ctx context.Context, orgID, errMsg string) map[string]any {
	domains, _, _ := h.store.ListDomains(ctx, orgID, 1, 100)
	events, _ := h.store.ListMonitoringEvents(ctx, orgID, "", 25)
	alerts, _ := h.store.ListAlerts(ctx, orgID, 25)
	return map[string]any{
		"Domains": domains,
		"Events":  events,
		"Alerts":  alerts,
		"Error":   errMsg,
	}
}

func (h *Handler) handleMonitoringPage(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(w, r, "Domain Monitoring", "monitoring")
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	for k, v := range h.monitoringData(r.Context(), su.OrgID, "") {
		data[k] = v
	}
	h.renderPage(w, "monitoring", data)
}

func (h *Handler) handleMonitoringAdd(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.FormValue("domain")), "."))
	var errMsg string
	if dom == "" || !strings.Contains(dom, ".") {
		errMsg = "Please enter a valid domain name."
	} else {
		err := h.store.CreateDomain(r.Context(), &storage.MonitoredDomain{OrgID: su.OrgID, Domain: dom})
		if err != nil {
			errMsg = err.Error()
		}
	}
	h.renderPartial(w, "monitoring_list", h.monitoringData(r.Context(), su.OrgID, errMsg))
}

func (h *Handler) handleMonitoringEnable(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	id := chi.URLParam(r, "id")
	var errMsg string
	if err := h.store.EnableMonitoring(r.Context(), su.OrgID, id, 3600, []string{"dns", "spf", "dmarc"}); err != nil {
		errMsg = err.Error()
	}
	h.renderPartial(w, "monitoring_list", h.monitoringData(r.Context(), su.OrgID, errMsg))
}

func (h *Handler) handleMonitoringDelete(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	id := chi.URLParam(r, "id")
	_ = h.store.DeleteDomain(r.Context(), su.OrgID, id)
	h.renderPartial(w, "monitoring_list", h.monitoringData(r.Context(), su.OrgID, ""))
}

func (h *Handler) handleMonitoringAckAlert(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	id := chi.URLParam(r, "id")
	_ = h.store.AcknowledgeAlert(r.Context(), su.OrgID, id)
	h.renderPartial(w, "monitoring_list", h.monitoringData(r.Context(), su.OrgID, ""))
}

// --------------------------------------------------------------------------
// DMARC Analytics & Threat Intel Handlers
// --------------------------------------------------------------------------

func (h *Handler) handleDMARCPage(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(w, r, "DMARC Analytics", "dmarc")
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	reports, _ := h.store.ListDMARCReports(r.Context(), su.OrgID, 25)
	data["Reports"] = reports
	h.renderPage(w, "dmarc", data)
}

func (h *Handler) handleDMARCParsePartial(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	if err := r.ParseMultipartForm(6 << 20); err != nil {
		h.renderPartial(w, "dmarc_report", map[string]any{"Error": "Invalid upload: " + err.Error()})
		return
	}
	file, _, err := r.FormFile("report")
	if err != nil {
		h.renderPartial(w, "dmarc_report", map[string]any{"Error": "Please select an XML or .xml.gz report file."})
		return
	}
	defer func() { _ = file.Close() }()

	raw, err := io.ReadAll(io.LimitReader(file, 6<<20))
	if err != nil {
		h.renderPartial(w, "dmarc_report", map[string]any{"Error": err.Error()})
		return
	}
	rep, err := dmarc.ParseAggregateReport(raw)
	if err != nil {
		h.renderPartial(w, "dmarc_report", map[string]any{"Error": err.Error()})
		return
	}

	sendersRaw, _ := json.Marshal(rep.Senders)
	_ = h.store.SaveDMARCReport(r.Context(), &storage.StoredDMARCReport{
		OrgID:         su.OrgID,
		Domain:        rep.Domain,
		Reporter:      rep.Reporter,
		ReportID:      rep.ReportID,
		DateBegin:     rep.DateBegin,
		DateEnd:       rep.DateEnd,
		Policy:        rep.Policy,
		TotalMessages: rep.TotalMessages,
		PassedCount:   rep.PassedCount,
		FailedCount:   rep.FailedCount,
		Senders:       sendersRaw,
	})

	chartCfg, _ := json.Marshal(map[string]any{
		"type": "bar",
		"data": map[string]any{
			"labels": []string{"Aligned Pass", "Failed"},
			"datasets": []map[string]any{{
				"label":           "Messages",
				"data":            []int{rep.PassedCount, rep.FailedCount},
				"backgroundColor": []string{"#10b981", "#f97316"},
			}},
		},
		"options": map[string]any{
			"responsive":          true,
			"maintainAspectRatio": false,
			"plugins":             map[string]any{"legend": map[string]any{"display": false}},
			"scales": map[string]any{
				"x": map[string]any{"ticks": map[string]any{"color": "#94a3b8"}},
				"y": map[string]any{"ticks": map[string]any{"color": "#94a3b8"}},
			},
		},
	})

	h.renderPartial(w, "dmarc_report", map[string]any{
		"Report":          rep,
		"ChartConfigJSON": string(chartCfg),
	})
}

func (h *Handler) handleThreatsPage(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(w, r, "Threat Intelligence", "threats")
	data["Providers"] = h.cfg.Providers
	h.renderPage(w, "threats", data)
}

func (h *Handler) handleThreatLookalikePartial(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.FormValue("domain"))
	checkDNS := r.FormValue("check_dns") == "true"

	variants := lookalike.Generate(domain, 30)
	if len(variants) == 0 {
		h.renderPartial(w, "threat_lookalikes", map[string]any{"Error": "Enter a valid domain (e.g., example.com)."})
		return
	}
	if checkDNS {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		variants = lookalike.CheckDNS(ctx, h.scanner, variants)
	}

	h.renderPartial(w, "threat_lookalikes", map[string]any{
		"Variants":   variants,
		"CheckedDNS": checkDNS,
	})
}

// --------------------------------------------------------------------------
// Settings Handlers
// --------------------------------------------------------------------------

func (h *Handler) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(w, r, "Settings", "settings")
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	keys, _ := h.store.ListAPIKeys(r.Context(), su.OrgID)
	channels, _ := h.store.ListAlertChannels(r.Context(), su.OrgID)
	data["APIKeys"] = keys
	data["Channels"] = channels
	data["Privacy"] = h.cfg.Privacy
	data["Retention"] = h.cfg.Retention
	h.renderPage(w, "settings", data)
}

func (h *Handler) handleSettingsCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	name := strings.TrimSpace(r.FormValue("name"))
	var errMsg, createdTok string

	if name == "" {
		errMsg = "API key name is required."
	} else {
		plain, prefix, hash, err := auth.GenerateAPIKey()
		if err != nil {
			errMsg = err.Error()
		} else {
			err := h.store.CreateAPIKey(r.Context(), &storage.APIKey{
				OrgID:       su.OrgID,
				CreatedBy:   su.UserID,
				KeyPrefix:   prefix,
				KeyHash:     hash,
				Name:        name,
				Permissions: []string{string(auth.PermChecksRun), string(auth.PermResultsRead), string(auth.PermDomainsRead)},
				RateLimit:   h.cfg.RateLimit.ChecksPerMin,
			})
			if err != nil {
				errMsg = err.Error()
			} else {
				createdTok = plain
			}
		}
	}

	keys, _ := h.store.ListAPIKeys(r.Context(), su.OrgID)
	h.renderPartial(w, "apikey_list", map[string]any{
		"APIKeys":      keys,
		"CreatedToken": createdTok,
		"Error":        errMsg,
	})
}

func (h *Handler) handleSettingsRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	id := chi.URLParam(r, "id")
	_ = h.store.RevokeAPIKey(r.Context(), su.OrgID, id)
	keys, _ := h.store.ListAPIKeys(r.Context(), su.OrgID)
	h.renderPartial(w, "apikey_list", map[string]any{"APIKeys": keys})
}

func (h *Handler) handleSettingsCreateChannel(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	name := strings.TrimSpace(r.FormValue("name"))
	chType := strings.ToLower(strings.TrimSpace(r.FormValue("type")))
	targetURL := strings.TrimSpace(r.FormValue("url"))

	var errMsg string
	if name == "" || targetURL == "" {
		errMsg = "Channel name and webhook URL are required."
	} else if chType != "webhook" && chType != "slack" {
		errMsg = "Channel type must be webhook or slack."
	} else {
		cfgRaw, _ := json.Marshal(map[string]string{"url": targetURL})
		if err := h.store.CreateAlertChannel(r.Context(), &storage.AlertChannel{
			OrgID:   su.OrgID,
			Name:    name,
			Type:    chType,
			Config:  cfgRaw,
			Enabled: true,
		}); err != nil {
			errMsg = err.Error()
		}
	}

	channels, _ := h.store.ListAlertChannels(r.Context(), su.OrgID)
	h.renderPartial(w, "alert_channels", map[string]any{"Channels": channels, "Error": errMsg})
}

func (h *Handler) handleSettingsDeleteChannel(w http.ResponseWriter, r *http.Request) {
	su := r.Context().Value(ctxSessionUser).(sessionUser)
	id := chi.URLParam(r, "id")
	_ = h.store.DeleteAlertChannel(r.Context(), su.OrgID, id)
	channels, _ := h.store.ListAlertChannels(r.Context(), su.OrgID)
	h.renderPartial(w, "alert_channels", map[string]any{"Channels": channels})
}
