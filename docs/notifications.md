# Notifications

PurplePanther can deliver scan events to a generic webhook, Slack incoming
webhook, or SMTP email. Delivery is best-effort: a notification failure is
logged but does not fail the scan job.

## Generic webhook

```sh
PURPLEPANTHER_NOTIFY_WEBHOOK_URL=https://hooks.example.com/purplepanther
```

The webhook receives JSON:

```json
{
  "type": "pull_request_scan",
  "repository": "acme/api",
  "revision": "abc123",
  "scan_run_id": "0b9a...",
  "url": "https://purplepanther.example.com/#findings",
  "findings": 4,
  "critical": 0,
  "high": 2,
  "summary": "PR #42 scanned: 1 secret, 2 dependency, 1 license, 0 AI findings."
}
```

## Slack

```sh
PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

PurplePanther posts a plain `{"text": "..."}` message. Configure the Slack
incoming webhook in the target channel.

## Email

```sh
PURPLEPANTHER_SMTP_HOST=smtp.example.com
PURPLEPANTHER_SMTP_PORT=587
PURPLEPANTHER_SMTP_USERNAME=...
PURPLEPANTHER_SMTP_PASSWORD=...
PURPLEPANTHER_SMTP_FROM=purplepanther@example.com
PURPLEPANTHER_SMTP_TO=security@example.com
```

SMTP uses STARTTLS on port 587. Implicit TLS on port 465 is not supported yet.
`SMTP_TO` may contain a comma-separated recipient list.

## Operational notes

- Notifications are sent after scan completion, not per finding.
- Webhook and Slack endpoints are operator-controlled; validate their trust and
  network reachability before enabling.
- Notification delivery does not block or alter the deterministic security
  result.
- Future work adds delivery records, retries, deduplication, and per-repository
  channel routing.
