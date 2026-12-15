package worker

import "testing"

func TestParseCVSS3Score(t *testing.T) {
	cases := []struct {
		vector string
		score  float64
		label  string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1, "high"},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2, "medium"},
	}
	for _, tc := range cases {
		score, ok := parseCVSS3Score(tc.vector)
		if !ok || score != tc.score {
			t.Fatalf("%s: score=%v ok=%v, want %v", tc.vector, score, ok, tc.score)
		}
		if label := severityFromCVSS(score); label != tc.label {
			t.Fatalf("%s: label=%s, want %s", tc.vector, label, tc.label)
		}
	}
}
