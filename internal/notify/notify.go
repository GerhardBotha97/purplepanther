// Package notify delivers scan events to operator-configured channels.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// Config contains optional notification channels.
type Config struct {
	WebhookURL string
	SlackURL   string
	SMTPHost   string
	SMTPPort   int
	SMTPUser   string
	SMTPPass   string
	SMTPFrom   string
	SMTPTo     string
}

// Event is one notification payload.
type Event struct {
	Type       string `json:"type"`
	Repository string `json:"repository"`
	Revision   string `json:"revision,omitempty"`
	ScanRunID  string `json:"scan_run_id,omitempty"`
	URL        string `json:"url,omitempty"`
	Findings   int    `json:"findings"`
	Critical   int    `json:"critical"`
	High       int    `json:"high"`
	Summary    string `json:"summary"`
}

// Notifier delivers events to configured channels.
type Notifier struct {
	cfg    Config
	client *http.Client
}

// New creates a notifier.
func New(cfg Config) *Notifier {
	return &Notifier{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

// Configured reports whether any channel is enabled.
func (n *Notifier) Configured() bool {
	if n == nil {
		return false
	}
	return n.cfg.WebhookURL != "" || n.cfg.SlackURL != "" || n.cfg.SMTPHost != ""
}

// Send delivers an event to every configured channel. Delivery errors are
// returned for logging but must not fail the scan job.
func (n *Notifier) Send(ctx context.Context, event Event) error {
	if n == nil || !n.Configured() {
		return nil
	}
	var failures []string
	if n.cfg.WebhookURL != "" {
		if err := n.postJSON(ctx, n.cfg.WebhookURL, event); err != nil {
			failures = append(failures, "webhook: "+err.Error())
		}
	}
	if n.cfg.SlackURL != "" {
		if err := n.postJSON(ctx, n.cfg.SlackURL, map[string]string{"text": formatSlack(event)}); err != nil {
			failures = append(failures, "slack: "+err.Error())
		}
	}
	if n.cfg.SMTPHost != "" {
		if err := n.sendEmail(event); err != nil {
			failures = append(failures, "email: "+err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("notification delivery failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

func (n *Notifier) postJSON(ctx context.Context, endpoint string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "purplepanther")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("endpoint returned %s", resp.Status)
	}
	return nil
}

func (n *Notifier) sendEmail(event Event) error {
	if n.cfg.SMTPFrom == "" || n.cfg.SMTPTo == "" {
		return fmt.Errorf("SMTP_FROM and SMTP_TO are required")
	}
	port := n.cfg.SMTPPort
	if port == 0 {
		port = 587
	}
	address := fmt.Sprintf("%s:%d", n.cfg.SMTPHost, port)
	var auth smtp.Auth
	if n.cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", n.cfg.SMTPUser, n.cfg.SMTPPass, n.cfg.SMTPHost)
	}
	subject := fmt.Sprintf("PurplePanther: %s", event.Repository)
	body := fmt.Sprintf("%s\n\n%s\n\n%s", event.Summary, event.Repository, event.URL)
	message := []byte("To: " + n.cfg.SMTPTo + "\r\n" +
		"From: " + n.cfg.SMTPFrom + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		body + "\r\n")
	return smtp.SendMail(address, auth, n.cfg.SMTPFrom, strings.Split(n.cfg.SMTPTo, ","), message)
}

func formatSlack(event Event) string {
	return fmt.Sprintf("%s — %s: %d findings (%d critical, %d high)\n%s",
		event.Type, event.Repository, event.Findings, event.Critical, event.High, event.Summary)
}
