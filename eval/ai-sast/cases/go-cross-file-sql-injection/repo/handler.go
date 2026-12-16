package main

import (
	"database/sql"
	"net/http"
)

func handler(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	rows, err := queryUser(db, user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}
