package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebhookDelivery(t *testing.T) {
	var received Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	notifier := New(Config{WebhookURL: server.URL})
	if !notifier.Configured() {
		t.Fatal("expected webhook to be configured")
	}
	event := Event{
		Type:       "demo_scan",
		Repository: "demo/purplepanther",
		Findings:   3,
		Summary:    "test notification",
	}
	if err := notifier.Send(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if received.Repository != event.Repository || received.Findings != 3 {
		t.Fatalf("unexpected event: %+v", received)
	}
}
