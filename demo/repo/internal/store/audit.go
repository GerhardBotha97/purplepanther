package store

import "time"

type AuditEvent struct {
	Action    string
	Actor     string
	CreatedAt time.Time
}

func RecordAudit(event AuditEvent) error {
	event.CreatedAt = time.Now()
	return nil
}
