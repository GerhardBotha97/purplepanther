package auth

import "time"

type Session struct {
	User      string
	ExpiresAt time.Time
	Token     string
}

func NewSession(user string) *Session {
	return &Session{
		User:      user,
		ExpiresAt: time.Now().Add(12 * time.Hour),
		Token:     issueToken(user),
	}
}

func (s *Session) Valid() bool {
	return s.Token != "" && time.Now().Before(s.ExpiresAt)
}
