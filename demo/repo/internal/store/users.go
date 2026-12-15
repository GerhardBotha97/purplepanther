package store

import "errors"

type User struct {
	ID   string
	Name string
	Role string
}

var ErrNotFound = errors.New("user not found")

func FindUser(id string) (*User, error) {
	if id == "" {
		return nil, ErrNotFound
	}
	return &User{ID: id, Name: "Demo User", Role: "viewer"}, nil
}
