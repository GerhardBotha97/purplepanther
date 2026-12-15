package api

import (
	"net/http"

	"purplepanther.demo/internal/auth"
	"purplepanther.demo/internal/store"
)

func NewRouter() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/users", usersHandler)
	return mux
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	session := auth.NewSession(r.FormValue("user"))
	writeJSON(w, session)
}

func usersHandler(w http.ResponseWriter, r *http.Request) {
	user, err := store.FindUser(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, user)
}
