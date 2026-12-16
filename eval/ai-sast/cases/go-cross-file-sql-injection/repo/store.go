package main

import "database/sql"

func queryUser(db *sql.DB, user string) (*sql.Rows, error) {
	query := "SELECT * FROM users WHERE name = '" + user + "'"
	return db.Query(query)
}
