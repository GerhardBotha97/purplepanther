package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// VerifySignature validates X-Hub-Signature-256 over the raw request body.
func VerifySignature(secret string, body []byte, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	const prefix = "sha256="
	if !strings.HasPrefix(signature, prefix) {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(signature, prefix))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return len(provided) == len(expected) && subtle.ConstantTimeCompare(provided, expected) == 1
}

// Repository is the subset of the webhook repository payload PurplePanther uses.
type Repository struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	Owner         struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// PullRequestEvent is the subset of a pull_request webhook payload PurplePanther uses.
type PullRequestEvent struct {
	Action       string     `json:"action"`
	Number       int        `json:"number"`
	Repository   Repository `json:"repository"`
	Installation struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
	} `json:"installation"`
	PullRequest struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
		Merged  bool   `json:"merged"`
		Draft   bool   `json:"draft"`
		User    struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			SHA  string      `json:"sha"`
			Ref  string      `json:"ref"`
			Repo *Repository `json:"repo"`
		} `json:"head"`
		Base struct {
			SHA  string      `json:"sha"`
			Ref  string      `json:"ref"`
			Repo *Repository `json:"repo"`
		} `json:"base"`
	} `json:"pull_request"`
}

// ParsePullRequestEvent decodes a pull_request event.
func ParsePullRequestEvent(body []byte) (PullRequestEvent, error) {
	var event PullRequestEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return PullRequestEvent{}, fmt.Errorf("decode pull_request event: %w", err)
	}
	if event.Number == 0 || event.Repository.FullName == "" || event.Installation.ID == 0 {
		return PullRequestEvent{}, fmt.Errorf("pull_request event is missing required fields")
	}
	if event.Action != "closed" && event.PullRequest.Head.SHA == "" {
		return PullRequestEvent{}, fmt.Errorf("pull_request event is missing required fields")
	}
	return event, nil
}

// PushEvent is the subset of a push webhook payload PurplePanther uses.
type PushEvent struct {
	Ref          string     `json:"ref"`
	Before       string     `json:"before"`
	After        string     `json:"after"`
	Deleted      bool       `json:"deleted"`
	Repository   Repository `json:"repository"`
	Installation struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
	} `json:"installation"`
}

// ParsePushEvent decodes a push event.
func ParsePushEvent(body []byte) (PushEvent, error) {
	var event PushEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return PushEvent{}, fmt.Errorf("decode push event: %w", err)
	}
	if event.Repository.FullName == "" || event.Installation.ID == 0 || event.After == "" {
		return PushEvent{}, fmt.Errorf("push event is missing required fields")
	}
	return event, nil
}

// InstallationEvent is the subset of an installation webhook payload.
type InstallationEvent struct {
	Action       string `json:"action"`
	Installation struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
	} `json:"installation"`
}

// ParseInstallationEvent decodes an installation event.
func ParseInstallationEvent(body []byte) (InstallationEvent, error) {
	var event InstallationEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return InstallationEvent{}, fmt.Errorf("decode installation event: %w", err)
	}
	if event.Installation.ID == 0 || event.Action == "" {
		return InstallationEvent{}, fmt.Errorf("installation event is missing required fields")
	}
	return event, nil
}

// IsScannableAction reports whether the PR action should start a scan.
func IsScannableAction(action string) bool {
	switch action {
	case "opened", "reopened", "synchronize", "ready_for_review":
		return true
	default:
		return false
	}
}
