package secret

import (
	"path/filepath"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	box, err := LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := box.Encrypt("sk-test-secret")
	if err != nil {
		t.Fatal(err)
	}
	if ciphertext == "sk-test-secret" {
		t.Fatal("secret was not encrypted")
	}
	plain, err := box.Decrypt(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "sk-test-secret" {
		t.Fatalf("unexpected plaintext: %q", plain)
	}
}

func TestPersistedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	first, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, _ := first.Encrypt("value")
	plain, err := second.Decrypt(ciphertext)
	if err != nil || plain != "value" {
		t.Fatalf("persisted key failed: %v", err)
	}
}
