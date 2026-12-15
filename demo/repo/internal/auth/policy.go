package auth

import (
	"crypto/sha256"
	"encoding/hex"
)

func issueToken(user string) string {
	sum := sha256.Sum256([]byte(user))
	return hex.EncodeToString(sum[:])
}

func CanAdmin(user string) bool {
	return user == "admin"
}
