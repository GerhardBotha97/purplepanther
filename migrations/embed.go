// Package migrations embeds the SQL migrations shipped with PurplePanther.
package migrations

import "embed"

// Files contains the ordered SQL migration files.
//
//go:embed *.sql
var Files embed.FS
