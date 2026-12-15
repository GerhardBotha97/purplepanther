package remediate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ActionTokenTTL is the lifetime of the one-click signed Fix now link.
const ActionTokenTTL = 14 * 24 * time.Hour

// ErrInvalidActionToken is returned when a remediation action token is
// malformed, expired, or does not match the remediation.
var ErrInvalidActionToken = errors.New("invalid or expired remediation action link")

// SignActionToken creates a signed token that authorizes requesting one
// remediation without a console session.
func SignActionToken(secret, remediationID string, expires time.Time) (string, error) {
	if secret == "" {
		return "", fmt.Errorf("action link signing key is not configured")
	}
	if remediationID == "" {
		return "", fmt.Errorf("remediation id is required")
	}
	payload := remediationID + "|" + strconv.FormatInt(expires.UTC().Unix(), 10)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	signature := actionSignature(secret, encoded)
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// VerifyActionToken validates a signed action token for a remediation.
func VerifyActionToken(secret, remediationID, token string, now time.Time) error {
	if secret == "" || remediationID == "" || token == "" {
		return ErrInvalidActionToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return ErrInvalidActionToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(signature, actionSignature(secret, parts[0])) {
		return ErrInvalidActionToken
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidActionToken
	}
	payload := string(payloadBytes)
	separator := strings.LastIndex(payload, "|")
	if separator <= 0 {
		return ErrInvalidActionToken
	}
	if payload[:separator] != remediationID {
		return ErrInvalidActionToken
	}
	expiry, err := strconv.ParseInt(payload[separator+1:], 10, 64)
	if err != nil {
		return ErrInvalidActionToken
	}
	if !now.Before(time.Unix(expiry, 0)) {
		return ErrInvalidActionToken
	}
	return nil
}

func actionSignature(secret, encodedPayload string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(encodedPayload))
	return mac.Sum(nil)
}
