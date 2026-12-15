package runner

import "testing"

func TestValidatePinnedImage(t *testing.T) {
	if err := validatePinnedImage("", false); err == nil {
		t.Fatal("empty image should fail")
	}
	if err := validatePinnedImage("python:3-alpine", false); err != nil {
		t.Fatalf("unpinned image should pass when digest not required: %v", err)
	}
	if err := validatePinnedImage("python:3-alpine", true); err == nil {
		t.Fatal("unpinned image should fail when digest required")
	}
	if err := validatePinnedImage("python@sha256:0123456789abcdef", true); err != nil {
		t.Fatalf("digest-pinned image should pass: %v", err)
	}
}
