// Package auth provides API token authentication and role checks.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Role is an organization or repository role.
type Role string

const (
	RoleAdmin      Role = "admin"
	RoleMaintainer Role = "maintainer"
	RoleViewer     Role = "viewer"
)

// AtLeast reports whether the role satisfies the required role.
func (r Role) AtLeast(required Role) bool {
	rank := map[Role]int{RoleViewer: 1, RoleMaintainer: 2, RoleAdmin: 3}
	return rank[r] >= rank[required] && rank[r] != 0
}

// Principal is the authenticated caller.
type Principal struct {
	ID           string   `json:"id"`
	Username     string   `json:"username,omitempty"`
	Name         string   `json:"name"`
	Email        string   `json:"email,omitempty"`
	Role         Role     `json:"role"`
	Repositories []string `json:"repositories,omitempty"`
	AuthType     string   `json:"auth_type"`
	SessionID    string   `json:"-"`
}

// Can reports whether the principal satisfies a required role.
func (p Principal) Can(required Role) bool {
	return p.Role.AtLeast(required)
}

// CanRepo reports whether the principal may access a repository. A nil
// repository list means organization-wide access.
func (p Principal) CanRepo(repositoryID string) bool {
	if p.Repositories == nil {
		return true
	}
	for _, id := range p.Repositories {
		if id == repositoryID {
			return true
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal stores a principal in a request context.
func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

// FromContext reads the authenticated principal.
func FromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalKey{}).(Principal)
	return principal, ok
}

// ErrUnauthenticated means no valid credential was presented.
var ErrUnauthenticated = errors.New("authentication required")

// TokenPrincipal is a stored API token identity.
type TokenPrincipal struct {
	ID           string
	Name         string
	Role         Role
	Repositories []string
	ExpiresAt    *time.Time
	RevokedAt    *time.Time
}

// LocalUser is a username/password identity.
type LocalUser struct {
	ID             string
	OrganizationID string
	Username       string
	DisplayName    string
	Email          string
	Role           Role
	PasswordHash   string
	Disabled       bool
}

// SessionPrincipal is a validated browser session.
type SessionPrincipal struct {
	ID             string
	UserID         string
	OrganizationID string
	Username       string
	Name           string
	Email          string
	Role           Role
	ExpiresAt      time.Time
	RevokedAt      *time.Time
}

// Store is the storage dependency for authentication.
type Store interface {
	LookupAPIToken(ctx context.Context, tokenHash string) (TokenPrincipal, error)
	TouchAPIToken(ctx context.Context, id string) error
	FindLocalUser(ctx context.Context, username string) (LocalUser, error)
	CreateUserSession(ctx context.Context, userID, tokenHash string, expiresAt time.Time) (string, error)
	LookupUserSession(ctx context.Context, tokenHash string) (SessionPrincipal, error)
	TouchUserSession(ctx context.Context, id string) error
	RevokeUserSession(ctx context.Context, tokenHash string) error
	ChangeUserPassword(ctx context.Context, userID, passwordHash, keepSessionID string) error
	ListUserSessions(ctx context.Context, userID string) ([]UserSession, error)
	RevokeUserSessionByID(ctx context.Context, userID, sessionID string) error
}

// UserSession is a browser session shown to the account owner.
type UserSession struct {
	ID         string     `json:"id"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Current    bool       `json:"current"`
}

// Manager authenticates API requests and browser sessions.
type Manager struct {
	Store      Store
	DevAuth    bool
	DevRole    Role
	DevName    string
	SessionTTL time.Duration
}

// ErrInvalidCredentials means the username or password is wrong.
var ErrInvalidCredentials = errors.New("invalid username or password")

// ErrDisabledUser means the account exists but is disabled.
var ErrDisabledUser = errors.New("user is disabled")

// NewManager creates an authentication manager.
func NewManager(store Store, devAuth bool, devRole Role) *Manager {
	if devRole == "" {
		devRole = RoleAdmin
	}
	return &Manager{
		Store:      store,
		DevAuth:    devAuth,
		DevRole:    devRole,
		DevName:    "Development administrator",
		SessionTTL: 12 * time.Hour,
	}
}

// SessionCookieName is the HttpOnly browser session cookie.
const SessionCookieName = "pp_session"

// CSRFCookieName is the readable double-submit CSRF cookie paired with the
// session cookie. Mutating cookie-authenticated requests must echo its value in
// the X-CSRF-Token header.
const CSRFCookieName = "pp_csrf"

// CSRFHeaderName is the request header checked against CSRFCookieName.
const CSRFHeaderName = "X-CSRF-Token"

func (m *Manager) authenticateSessionToken(ctx context.Context, token, authType string) (Principal, error) {
	if !strings.HasPrefix(token, "ps_") || m.Store == nil {
		return Principal{}, ErrUnauthenticated
	}
	session, err := m.Store.LookupUserSession(ctx, HashToken(token))
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	now := time.Now()
	if session.RevokedAt != nil || session.ExpiresAt.Before(now) {
		return Principal{}, ErrUnauthenticated
	}
	go func() {
		touchCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = m.Store.TouchUserSession(touchCtx, session.ID)
	}()
	return Principal{
		ID:        session.UserID,
		Username:  session.Username,
		Name:      session.Name,
		Email:     session.Email,
		Role:      session.Role,
		AuthType:  authType,
		SessionID: session.ID,
	}, nil
}

// Authenticate resolves a bearer token, an HttpOnly browser session cookie, or
// returns the development principal when enabled. An invalid bearer token never
// falls back to dev auth.
func (m *Manager) Authenticate(ctx context.Context, r *http.Request) (Principal, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header != "" {
		const prefix = "Bearer "
		if !strings.HasPrefix(header, prefix) {
			return Principal{}, ErrUnauthenticated
		}
		token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
		if token == "" || m.Store == nil {
			return Principal{}, ErrUnauthenticated
		}
		if strings.HasPrefix(token, "ps_") {
			return m.authenticateSessionToken(ctx, token, "user_session")
		}
		if !strings.HasPrefix(token, "pp_") {
			return Principal{}, ErrUnauthenticated
		}
		record, err := m.Store.LookupAPIToken(ctx, HashToken(token))
		if err != nil {
			return Principal{}, ErrUnauthenticated
		}
		now := time.Now()
		if record.RevokedAt != nil || (record.ExpiresAt != nil && record.ExpiresAt.Before(now)) {
			return Principal{}, ErrUnauthenticated
		}
		go func() {
			touchCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = m.Store.TouchAPIToken(touchCtx, record.ID)
		}()
		return Principal{
			ID:           record.ID,
			Name:         record.Name,
			Role:         record.Role,
			Repositories: record.Repositories,
			AuthType:     "api_token",
		}, nil
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return m.authenticateSessionToken(ctx, strings.TrimSpace(cookie.Value), "cookie_session")
	}
	if m.DevAuth {
		return Principal{
			ID:       "dev",
			Name:     m.DevName,
			Role:     m.DevRole,
			AuthType: "development",
		}, nil
	}
	return Principal{}, ErrUnauthenticated
}

// Login validates a username/password and creates a browser session token.
func (m *Manager) Login(ctx context.Context, username, password string) (Principal, string, error) {
	if m.Store == nil {
		return Principal{}, "", ErrInvalidCredentials
	}
	user, err := m.Store.FindLocalUser(ctx, strings.TrimSpace(username))
	if err != nil {
		return Principal{}, "", ErrInvalidCredentials
	}
	if user.Disabled {
		return Principal{}, "", ErrDisabledUser
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return Principal{}, "", ErrInvalidCredentials
	}
	token, hash, err := NewSessionToken()
	if err != nil {
		return Principal{}, "", err
	}
	ttl := m.SessionTTL
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	expiresAt := time.Now().Add(ttl)
	sessionID, err := m.Store.CreateUserSession(ctx, user.ID, hash, expiresAt)
	if err != nil {
		return Principal{}, "", fmt.Errorf("create user session: %w", err)
	}
	return Principal{
		ID:        user.ID,
		Username:  user.Username,
		Name:      user.DisplayName,
		Email:     user.Email,
		Role:      user.Role,
		AuthType:  "user_session",
		SessionID: sessionID,
	}, token, nil
}

// ChangePassword verifies the current password and updates it, revoking all
// other browser sessions for the user.
func (m *Manager) ChangePassword(ctx context.Context, principal Principal, currentPassword, newPassword string) error {
	if m.Store == nil || principal.Username == "" {
		return ErrUnauthenticated
	}
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	user, err := m.Store.FindLocalUser(ctx, principal.Username)
	if err != nil || user.ID != principal.ID {
		return ErrUnauthenticated
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(currentPassword)); err != nil {
		return ErrInvalidCredentials
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	return m.Store.ChangeUserPassword(ctx, user.ID, hash, principal.SessionID)
}

// RevokeSession revokes a browser session token.
func (m *Manager) RevokeSession(ctx context.Context, token string) error {
	if m.Store == nil || !strings.HasPrefix(token, "ps_") {
		return nil
	}
	return m.Store.RevokeUserSession(ctx, HashToken(token))
}

// NewSessionToken returns a browser session token and its storage hash.
func NewSessionToken() (string, string, error) {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", "", fmt.Errorf("generate session token: %w", err)
	}
	token := "ps_" + base64.RawURLEncoding.EncodeToString(data)
	return token, HashToken(token), nil
}

// HashPassword creates a bcrypt password hash.
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// ValidatePassword applies the local password policy.
func ValidatePassword(password string) error {
	if len(password) < 10 {
		return fmt.Errorf("password must be at least 10 characters")
	}
	if len(password) > 256 {
		return fmt.Errorf("password is too long")
	}
	return nil
}

// ValidateUsername applies the local username policy.
func ValidateUsername(username string) error {
	if len(username) < 3 || len(username) > 64 {
		return fmt.Errorf("username must be between 3 and 64 characters")
	}
	for _, char := range username {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return fmt.Errorf("username may contain letters, numbers, dots, underscores, and dashes")
	}
	return nil
}

// NewToken returns a one-time plaintext token and its storage hash.
func NewToken() (string, string, error) {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", "", fmt.Errorf("generate API token: %w", err)
	}
	token := "pp_" + base64.RawURLEncoding.EncodeToString(data)
	return token, HashToken(token), nil
}

// HashToken returns the SHA-256 hash stored for an API token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ParseRole validates a role string.
func ParseRole(value string) (Role, bool) {
	switch Role(value) {
	case RoleAdmin, RoleMaintainer, RoleViewer:
		return Role(value), true
	default:
		return "", false
	}
}
