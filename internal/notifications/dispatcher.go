// Package notifications dispatches monitoring and security alerts to
// configured webhook, Slack, and email channels with SSRF guards and deduplication.
package notifications

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/meetsoni15/mailsentinel/internal/storage"
)

type WebhookConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

type EmailChannelConfig struct {
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	From     string `json:"from"`
	To       string `json:"to"`
}

// Dispatcher sends alerts across enabled organization alert channels.
type Dispatcher struct {
	store      storage.Store
	httpClient *http.Client
	logger     *slog.Logger
	dedupeTTL  time.Duration

	mu     sync.Mutex
	recent map[string]time.Time
}

// NewDispatcher creates an SSRF-safe notification Dispatcher.
func NewDispatcher(store storage.Store, logger *slog.Logger, dedupeTTL time.Duration) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if dedupeTTL <= 0 {
		dedupeTTL = time.Hour
	}
	return &Dispatcher{
		store:      store,
		httpClient: newSafeWebhookClient(10 * time.Second),
		logger:     logger,
		dedupeTTL:  dedupeTTL,
		recent:     make(map[string]time.Time),
	}
}

// Dispatch evaluates deduplication, records alerts, and delivers to all enabled channels.
func (d *Dispatcher) Dispatch(ctx context.Context, ev *storage.MonitoringEvent, message string) {
	if d.isDuplicate(ev) {
		return
	}

	channels, err := d.store.ListAlertChannels(ctx, ev.OrgID)
	if err != nil {
		d.logger.Error("list alert channels failed", "org_id", ev.OrgID, "err", err)
		return
	}

	if len(channels) == 0 {
		_ = d.store.SaveAlert(ctx, &storage.Alert{
			OrgID:    ev.OrgID,
			EventID:  ev.ID,
			Severity: ev.Severity,
			Message:  message,
			Status:   "pending",
		})
		return
	}

	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		alert := &storage.Alert{
			OrgID:     ev.OrgID,
			EventID:   ev.ID,
			ChannelID: ch.ID,
			Severity:  ev.Severity,
			Message:   message,
			Status:    "pending",
		}

		if err := d.sendToChannel(ctx, ch, ev, message); err != nil {
			alert.Status = "failed"
			d.logger.Warn("alert delivery failed", "channel_id", ch.ID, "type", ch.Type, "err", err)
		} else {
			now := time.Now().UTC()
			alert.Status = "sent"
			alert.SentAt = &now
		}
		_ = d.store.SaveAlert(ctx, alert)
	}
}

func (d *Dispatcher) sendToChannel(ctx context.Context, ch storage.AlertChannel, ev *storage.MonitoringEvent, msg string) error {
	switch strings.ToLower(ch.Type) {
	case "webhook":
		var cfg WebhookConfig
		if err := json.Unmarshal(ch.Config, &cfg); err != nil || cfg.URL == "" {
			return fmt.Errorf("invalid webhook config")
		}
		payload, _ := json.Marshal(map[string]any{
			"event_id":    ev.ID,
			"domain":      ev.Domain,
			"event_type":  ev.EventType,
			"severity":    ev.Severity,
			"message":     msg,
			"detected_at": ev.DetectedAt,
		})
		return d.postJSON(ctx, cfg.URL, cfg.Secret, payload)

	case "slack":
		var cfg WebhookConfig
		if err := json.Unmarshal(ch.Config, &cfg); err != nil || cfg.URL == "" {
			return fmt.Errorf("invalid slack webhook config")
		}
		payload, _ := json.Marshal(map[string]any{
			"text": fmt.Sprintf("[MailSentinel %s] %s: %s", strings.ToUpper(ev.Severity), ev.Domain, msg),
		})
		return d.postJSON(ctx, cfg.URL, "", payload)

	case "email":
		var cfg EmailChannelConfig
		if err := json.Unmarshal(ch.Config, &cfg); err != nil || cfg.SMTPHost == "" || cfg.To == "" || cfg.From == "" {
			return fmt.Errorf("invalid email channel config")
		}
		port := cfg.SMTPPort
		if port == 0 {
			port = 587
		}
		addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, port)
		var auth smtp.Auth
		if cfg.Username != "" {
			auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.SMTPHost)
		}
		body := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: [MailSentinel %s] %s\r\n\r\n%s\r\n",
			cfg.From, cfg.To, strings.ToUpper(ev.Severity), ev.Domain, msg)
		return smtp.SendMail(addr, auth, cfg.From, []string{cfg.To}, []byte(body))

	default:
		return fmt.Errorf("unsupported channel type %q", ch.Type)
	}
}

func (d *Dispatcher) postJSON(ctx context.Context, targetURL, secret string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MailSentinel-Alert/1.0")
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		req.Header.Set("X-MailSentinel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) isDuplicate(ev *storage.MonitoringEvent) bool {
	key := ev.OrgID + ":" + ev.DomainID + ":" + ev.EventType
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if prev, ok := d.recent[key]; ok && now.Sub(prev) < d.dedupeTTL {
		return true
	}
	d.recent[key] = now
	return false
}

var blockedCIDRs []*net.IPNet

func init() {
	for _, c := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7", "fe80::/10",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			blockedCIDRs = append(blockedCIDRs, n)
		}
	}
}

func newSafeWebhookClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				return fmt.Errorf("ssrf guard: blocked non-public IP %s", host)
			}
			for _, cidr := range blockedCIDRs {
				if cidr.Contains(ip) {
					return fmt.Errorf("ssrf guard: blocked reserved IP %s", host)
				}
			}
			return nil
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: timeout},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("webhook redirect blocked")
			}
			return nil
		},
	}
}
