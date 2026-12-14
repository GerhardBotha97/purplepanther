package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestVerifySignature(t *testing.T) {
	secret := "whsec"
	body := []byte(`{"action":"opened"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !VerifySignature(secret, body, signature) {
		t.Fatal("expected valid signature")
	}
	if VerifySignature(secret, body, "sha256=deadbeef") {
		t.Fatal("expected invalid signature")
	}
	if VerifySignature("", body, signature) {
		t.Fatal("expected empty secret to fail")
	}
}

func TestParsePullRequestEvent(t *testing.T) {
	body := []byte(`{
		"action": "opened",
		"number": 12,
		"repository": {"id": 1, "name": "repo", "full_name": "org/repo", "default_branch": "main", "owner": {"login": "org"}},
		"installation": {"id": 99, "account": {"login": "org", "type": "Organization"}},
		"pull_request": {
			"head": {"sha": "headsha", "ref": "feature", "repo": {"full_name": "fork/repo"}},
			"base": {"sha": "basesha", "ref": "main", "repo": {"full_name": "org/repo"}}
		}
	}`)
	event, err := ParsePullRequestEvent(body)
	if err != nil {
		t.Fatal(err)
	}
	if event.Number != 12 || event.PullRequest.Head.SHA != "headsha" || event.Installation.ID != 99 {
		t.Fatalf("unexpected event: %+v", event)
	}
	if !IsScannableAction(event.Action) {
		t.Fatal("expected opened to be scannable")
	}
	if IsScannableAction("closed") {
		t.Fatal("expected closed to be skipped")
	}
}

func TestParsePushEvent(t *testing.T) {
	body := []byte(`{
		"ref": "refs/heads/main",
		"before": "old",
		"after": "new",
		"deleted": false,
		"repository": {"id": 1, "name": "repo", "full_name": "org/repo", "default_branch": "main", "owner": {"login": "org"}},
		"installation": {"id": 99, "account": {"login": "org", "type": "Organization"}}
	}`)
	event, err := ParsePushEvent(body)
	if err != nil {
		t.Fatal(err)
	}
	if event.After != "new" || event.Ref != "refs/heads/main" || event.Installation.ID != 99 {
		t.Fatalf("unexpected push event: %+v", event)
	}
}

func TestParseInstallationEvent(t *testing.T) {
	event, err := ParseInstallationEvent([]byte(`{"action":"suspend","installation":{"id":99,"account":{"login":"org","type":"Organization"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if event.Action != "suspend" || event.Installation.ID != 99 {
		t.Fatalf("unexpected installation event: %+v", event)
	}
}
