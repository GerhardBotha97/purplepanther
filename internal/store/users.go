package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/purplepanther/purplepanther/internal/auth"
)

// User is a local account with its organization role.
type User struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email,omitempty"`
	Role        string     `json:"role"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

// CreateLocalUser creates a local account and organization membership.
func (s *Store) CreateLocalUser(ctx context.Context, organizationID, username, displayName, email, passwordHash, role string) (User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, fmt.Errorf("begin create user: %w", err)
	}
	defer tx.Rollback(ctx)

	var user User
	err = tx.QueryRow(ctx, `
		INSERT INTO users (username, display_name, email, password_hash)
		VALUES ($1, $2, NULLIF($3, ''), $4)
		RETURNING id::text, username, COALESCE(display_name, ''), COALESCE(email, ''), created_at
	`, username, displayName, email, passwordHash).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Email, &user.CreatedAt)
	if err != nil {
		return User{}, fmt.Errorf("insert user: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memberships (organization_id, user_id, role)
		VALUES ($1, $2, $3)
	`, organizationID, user.ID, role); err != nil {
		return User{}, fmt.Errorf("insert membership: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit create user: %w", err)
	}
	user.Role = role
	return user, nil
}

// EnsureBootstrapAdmin creates or promotes the bootstrap administrator.
func (s *Store) EnsureBootstrapAdmin(ctx context.Context, organizationID, username, displayName, passwordHash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin bootstrap admin: %w", err)
	}
	defer tx.Rollback(ctx)

	var userID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE lower(username) = lower($1)`, username).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.QueryRow(ctx, `
			INSERT INTO users (username, display_name, password_hash)
			VALUES ($1, $2, $3)
			RETURNING id::text
		`, username, displayName, passwordHash).Scan(&userID); err != nil {
			return fmt.Errorf("insert bootstrap admin: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("find bootstrap admin: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memberships (organization_id, user_id, role)
		VALUES ($1, $2, 'admin')
		ON CONFLICT (organization_id, user_id) DO UPDATE SET role = 'admin'
	`, organizationID, userID); err != nil {
		return fmt.Errorf("bootstrap admin membership: %w", err)
	}
	return tx.Commit(ctx)
}

// ListUsers returns local users in one organization.
func (s *Store) ListUsers(ctx context.Context, organizationID string) ([]User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT u.id::text, u.username, COALESCE(u.display_name, ''), COALESCE(u.email, ''),
			m.role, u.disabled, u.created_at, u.last_login_at
		FROM users u
		JOIN memberships m ON m.user_id = u.id
		WHERE m.organization_id = $1
		ORDER BY u.username
	`, organizationID)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.Username, &user.DisplayName, &user.Email, &user.Role, &user.Disabled, &user.CreatedAt, &user.LastLoginAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		out = append(out, user)
	}
	return out, rows.Err()
}

// FindLocalUser finds a local account by username in the default organization.
func (s *Store) FindLocalUser(ctx context.Context, username string) (auth.LocalUser, error) {
	var user auth.LocalUser
	var role string
	err := s.pool.QueryRow(ctx, `
		SELECT u.id::text, m.organization_id::text, u.username,
			COALESCE(u.display_name, ''), COALESCE(u.email, ''),
			m.role, COALESCE(u.password_hash, ''), u.disabled
		FROM users u
		JOIN memberships m ON m.user_id = u.id
		JOIN organizations o ON o.id = m.organization_id AND o.slug = 'default'
		WHERE lower(u.username) = lower($1)
		LIMIT 1
	`, strings.TrimSpace(username)).Scan(
		&user.ID,
		&user.OrganizationID,
		&user.Username,
		&user.DisplayName,
		&user.Email,
		&role,
		&user.PasswordHash,
		&user.Disabled,
	)
	if err != nil {
		return auth.LocalUser{}, fmt.Errorf("find local user: %w", err)
	}
	user.Role = auth.Role(role)
	return user, nil
}

// CreateUserSession records a hashed browser session token.
func (s *Store) CreateUserSession(ctx context.Context, userID, tokenHash string, expiresAt time.Time) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO user_sessions (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id::text
	`, userID, tokenHash, expiresAt).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create user session: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, userID); err != nil {
		return "", fmt.Errorf("update last login: %w", err)
	}
	return id, nil
}

// LookupUserSession resolves a browser session token hash.
func (s *Store) LookupUserSession(ctx context.Context, tokenHash string) (auth.SessionPrincipal, error) {
	var session auth.SessionPrincipal
	var role string
	var disabled bool
	err := s.pool.QueryRow(ctx, `
		SELECT s.id::text, s.user_id::text, m.organization_id::text,
			u.username, COALESCE(u.display_name, u.username), COALESCE(u.email, ''),
			m.role, s.expires_at, s.revoked_at, u.disabled
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		JOIN memberships m ON m.user_id = u.id
		JOIN organizations o ON o.id = m.organization_id AND o.slug = 'default'
		WHERE s.token_hash = $1
		LIMIT 1
	`, tokenHash).Scan(
		&session.ID,
		&session.UserID,
		&session.OrganizationID,
		&session.Username,
		&session.Name,
		&session.Email,
		&role,
		&session.ExpiresAt,
		&session.RevokedAt,
		&disabled,
	)
	if err != nil {
		return auth.SessionPrincipal{}, fmt.Errorf("lookup user session: %w", err)
	}
	if disabled {
		return auth.SessionPrincipal{}, auth.ErrDisabledUser
	}
	session.Role = auth.Role(role)
	return session, nil
}

// TouchUserSession updates last-used time.
func (s *Store) TouchUserSession(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE user_sessions SET last_used_at = now() WHERE id = $1`, id)
	return err
}

// RevokeUserSession revokes a browser session by token hash.
func (s *Store) RevokeUserSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `UPDATE user_sessions SET revoked_at = now() WHERE token_hash = $1`, tokenHash)
	return err
}

// ChangeUserPassword updates a password and revokes all sessions except the
// current one.
func (s *Store) ChangeUserPassword(ctx context.Context, userID, passwordHash, keepSessionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin password change: %w", err)
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, userID, passwordHash)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("user not found")
	}
	if keepSessionID == "" {
		if _, err := tx.Exec(ctx, `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}
	} else {
		if _, err := tx.Exec(ctx, `
			UPDATE user_sessions SET revoked_at = now()
			WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL
		`, userID, keepSessionID); err != nil {
			return fmt.Errorf("revoke other sessions: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// ListUserSessions returns browser sessions for the account owner.
func (s *Store) ListUserSessions(ctx context.Context, userID string) ([]auth.UserSession, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, created_at, last_used_at, expires_at, revoked_at
		FROM user_sessions
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT 50
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user sessions: %w", err)
	}
	defer rows.Close()
	var out []auth.UserSession
	for rows.Next() {
		var session auth.UserSession
		if err := rows.Scan(&session.ID, &session.CreatedAt, &session.LastUsedAt, &session.ExpiresAt, &session.RevokedAt); err != nil {
			return nil, fmt.Errorf("scan user session: %w", err)
		}
		out = append(out, session)
	}
	return out, rows.Err()
}

// RevokeUserSessionByID revokes one of the user's own sessions.
func (s *Store) RevokeUserSessionByID(ctx context.Context, userID, sessionID string) error {
	tag, err := s.ExecRevokeSession(ctx, userID, sessionID)
	if err != nil {
		return err
	}
	if tag == 0 {
		return fmt.Errorf("session not found")
	}
	return nil
}

func (s *Store) ExecRevokeSession(ctx context.Context, userID, sessionID string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE user_sessions SET revoked_at = now()
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
	`, sessionID, userID)
	if err != nil {
		return 0, fmt.Errorf("revoke user session: %w", err)
	}
	return tag.RowsAffected(), nil
}

// UpdateUserRole changes a user's organization role. The last administrator
// cannot be demoted.
func (s *Store) UpdateUserRole(ctx context.Context, organizationID, userID, role string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin role update: %w", err)
	}
	defer tx.Rollback(ctx)
	if role != "admin" {
		var admins int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM memberships
			WHERE organization_id = $1 AND role = 'admin' AND user_id <> $2
		`, organizationID, userID).Scan(&admins); err != nil {
			return fmt.Errorf("count admins: %w", err)
		}
		if admins == 0 {
			return fmt.Errorf("cannot remove the last administrator")
		}
	}
	tag, err := tx.Exec(ctx, `
		UPDATE memberships SET role = $3
		WHERE organization_id = $1 AND user_id = $2
	`, organizationID, userID, role)
	if err != nil {
		return fmt.Errorf("update user role: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("user not found")
	}
	return tx.Commit(ctx)
}

// DeleteUser removes a local account. The last administrator cannot be deleted.
func (s *Store) DeleteUser(ctx context.Context, organizationID, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete user: %w", err)
	}
	defer tx.Rollback(ctx)
	var role string
	if err := tx.QueryRow(ctx, `
		SELECT role FROM memberships WHERE organization_id = $1 AND user_id = $2
	`, organizationID, userID).Scan(&role); err != nil {
		return fmt.Errorf("find user membership: %w", err)
	}
	if role == "admin" {
		var admins int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM memberships
			WHERE organization_id = $1 AND role = 'admin' AND user_id <> $2
		`, organizationID, userID).Scan(&admins); err != nil {
			return fmt.Errorf("count admins: %w", err)
		}
		if admins == 0 {
			return fmt.Errorf("cannot delete the last administrator")
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	return tx.Commit(ctx)
}

// ResetUserPassword updates a password and revokes all browser sessions.
func (s *Store) ResetUserPassword(ctx context.Context, userID, passwordHash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin password reset: %w", err)
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, userID, passwordHash)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("user not found")
	}
	if _, err := tx.Exec(ctx, `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}
	return tx.Commit(ctx)
}

// RecordAuditEvent appends an audit record.
func (s *Store) RecordAuditEvent(ctx context.Context, organizationID, actor, action, target string, metadata map[string]any) error {
	data, _ := json.Marshal(metadata)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_events (organization_id, actor, action, target, metadata)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5::jsonb)
	`, organizationID, actor, action, target, string(data))
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}
