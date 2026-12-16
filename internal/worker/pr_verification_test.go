package worker

import "testing"

func TestVerificationCheckConclusion(t *testing.T) {
	cases := map[string]string{
		"passed":          "success",
		"failed":          "failure",
		"error":           "failure",
		"baseline_failed": "neutral",
		"not_configured":  "neutral",
		"":                "neutral",
	}
	for status, want := range cases {
		if got := verificationCheckConclusion(status); got != want {
			t.Errorf("verificationCheckConclusion(%q) = %q, want %q", status, got, want)
		}
	}
}
