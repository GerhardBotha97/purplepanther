package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeStore struct {
	record  TokenPrincipal
	user    LocalUser
	session SessionPrincipal
	err     error
}

func (f *fakeStore) LookupAPIToken(_ context.Context, _ string) (TokenPrincipal, error) {
	return f.record, f.err
}
func (f *fakeStore) TouchAPIToken(_ context.Context, _ string) error { return nil }
func (f *fakeStore) FindLocalUser(_ context.Context, _ string) (LocalUser, error) {
	return f.user, f.err
}
func (f *fakeStore) CreateUserSession(_ context.Context, _, _ string, _ time.Time) (string, error) {
	return "", nil
}
func (f *fakeStore) LookupUserSession(_ context.Context, _ string) (SessionPrincipal, error) {
	return f.session, f.err
}
func (f *fakeStore) TouchUserSession(_ context.Context, _ string) error         { return nil }
func (f *fakeStore) RevokeUserSession(_ context.Context, _ string) error        { return nil }
func (f *fakeStore) ChangeUserPassword(_ context.Context, _, _, _ string) error { return nil }
func (f *fakeStore) ListUserSessions(_ context.Context, _ string) ([]UserSession, error) {
	return nil, nil
}
func (f *fakeStore) RevokeUserSessionByID(_ context.Context, _, _ string) error { return nil }

func TestRoles(t *testing.T) {
	if !RoleAdmin.AtLeast(RoleMaintainer) || !RoleMaintainer.AtLeast(RoleViewer) || RoleViewer.AtLeast(RoleAdmin) {
		t.Fatal("role hierarchy is incorrect")
	}
	principal := Principal{Role: RoleAdmin, Repositories: []string{"repo-a"}}
	if !principal.CanRepo("repo-a") || principal.CanRepo("repo-b") {
		t.Fatal("repository scope is incorrect")
	}
	orgWide := Principal{Role: RoleViewer}
	if !orgWide.CanRepo("anything") {
		t.Fatal("nil repository scope should allow all repositories")
	}
}

func TestDevAuth(t *testing.T) {
	manager := NewManager(nil, true, RoleMaintainer)
	request := httptest.NewRequest("GET", "/api/v1/overview", nil)
	principal, err := manager.Authenticate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if principal.Role != RoleMaintainer || principal.AuthType != "development" {
		t.Fatalf("unexpected principal: %+v", principal)
	}
}

func TestBearerToken(t *testing.T) {
	token, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) < 20 || hash != HashToken(token) {
		t.Fatal("token generation failed")
	}
	store := &fakeStore{record: TokenPrincipal{ID: "token-1", Name: "CI", Role: RoleViewer}}
	manager := NewManager(store, false, RoleAdmin)
	request := httptest.NewRequest("GET", "/api/v1/overview", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	principal, err := manager.Authenticate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if principal.ID != "token-1" || principal.Role != RoleViewer {
		t.Fatalf("unexpected principal: %+v", principal)
	}
}

func TestMissingAuth(t *testing.T) {
	manager := NewManager(nil, false, RoleAdmin)
	request := httptest.NewRequest("GET", "/api/v1/overview", nil)
	if _, err := manager.Authenticate(context.Background(), request); err != ErrUnauthenticated {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
}

func TestLoginAndSession(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{
		user: LocalUser{ID: "user-1", Username: "alex", DisplayName: "Alex", Role: RoleViewer, PasswordHash: hash},
		session: SessionPrincipal{
			ID: "session-1", UserID: "user-1", Name: "Alex", Role: RoleViewer,
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	manager := NewManager(store, false, RoleAdmin)
	principal, token, err := manager.Login(context.Background(), "alex", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if principal.Role != RoleViewer || token[:3] != "ps_" {
		t.Fatalf("unexpected login result: %+v %q", principal, token)
	}
	if _, _, err := manager.Login(context.Background(), "alex", "wrong-password"); err != ErrInvalidCredentials {
		t.Fatalf("expected invalid credentials, got %v", err)
	}
	request := httptest.NewRequest("GET", "/api/v1/overview", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	sessionPrincipal, err := manager.Authenticate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if sessionPrincipal.ID != "user-1" || sessionPrincipal.AuthType != "user_session" {
		t.Fatalf("unexpected session principal: %+v", sessionPrincipal)
	}
}
