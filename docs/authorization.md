# Authentication and authorization

PurplePanther supports local username/password accounts, browser sessions,
scoped API tokens, and an explicit development-auth mode. OIDC remains the next
authentication layer; the role and repository-scope model is already enforced by
the API.

## Roles

| Role | Capabilities |
| --- | --- |
| `viewer` | Read repositories, findings, scans, dependencies, SBOMs, licenses, and settings |
| `maintainer` | Viewer capabilities plus demo/manual scan triggers and finding triage |
| `admin` | All capabilities, including user management, API tokens, audit log, and development operations |

Roles are hierarchical: admin > maintainer > viewer.

## Bootstrap administrator

Docker Compose creates a local administrator on first start:

```sh
PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME=admin
PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD=<strong-password>
PURPLEPANTHER_BOOTSTRAP_ADMIN_NAME=Administrator
```

`.env.example` uses `purplepanther` only as a local demo default. Change the
password before exposing the deployment. The bootstrap only creates the account
or ensures its admin membership; it does not overwrite an existing password.

## Browser sign-in

The console signs in with username and password:

```http
POST /api/v1/auth/login
Content-Type: application/json

{"username":"admin","password":"..."}
```

On success the server sets an HttpOnly `pp_session` cookie and a readable
double-submit `pp_csrf` cookie (both `SameSite=Lax`; `Secure` when the public
URL is HTTPS or the request is HTTPS), with a 12-hour session expiry. The
console sends the CSRF token in `X-CSRF-Token` on mutating requests. The server
stores only the session token's SHA-256 hash in `user_sessions`.
`POST /api/v1/auth/logout` revokes the current session and clears both cookies.
Legacy bearer-session handling remains readable for existing automation, but
new API clients should use scoped API tokens (`pp_...`).

A signed-in administrator can open **Administration → Users** to:

- Add local users with a username, display name, email, password, and role
- Change a user's role
- Reset a password and revoke that user's sessions
- Remove a user
- Prevent deletion or demotion of the last administrator
- Review access changes in the audit log

Every signed-in user can open **Account** to change their own password and review
their browser sessions. Account shows the current session and a collapsed history;
users can sign out other active sessions in bulk or revoke individual sessions.
Changing a password revokes all other sessions.

## API tokens

Machine clients can use a separate scoped bearer token (`pp_...`). API tokens
are for CLI and automation clients; they are not a browser login option. Start
with an admin bootstrap token, or create one from **Administration → API
tokens**:

```sh
PURPLEPANTHER_BOOTSTRAP_TOKEN=pp_<long-random-value>
```

The bootstrap token must start with `pp_` (for example
`pp_$(openssl rand -hex 32)`) because bearer authentication uses that prefix to
distinguish API tokens from browser session tokens. Then create a scoped token:

```sh
curl -sS -X POST http://localhost:8080/api/v1/tokens \
  -H "Authorization: Bearer $PURPLEPANTHER_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "ci-viewer",
    "role": "viewer",
    "repositories": ["<repository-uuid>"],
    "expires_in_hours": 24
  }'
```

The plaintext token is returned once. PurplePanther stores only its SHA-256
hash. Use it as:

```sh
curl -H "Authorization: Bearer pp_..." http://localhost:8080/api/v1/findings
```

## Repository scope

An API token can be organization-wide or limited to specific repository IDs:

- `repositories` omitted or `null`: all repositories
- `repositories: []`: no repositories
- `repositories: ["<uuid>"]`: only those repositories

Repository filtering is applied to overview counts, repositories, findings,
scan runs, dependencies, SBOMs, licenses, and SBOM downloads. Browser users are
currently organization-scoped; per-repository user grants are a next step. Jobs
listing requires maintainer or admin.

## Request protection

- Public: `GET /healthz`, `GET /readyz`, `GET /api/v1/version`,
  `POST /api/v1/auth/login`, and the signed GitHub webhook
- Every other `/api/` route requires a user session or API token
- Missing or invalid credentials return `401`
- Insufficient role returns `403`
- Invalid bearer credentials never fall back to development auth
- User passwords are hashed with bcrypt
- Browser session tokens are hashed at rest and expire after 12 hours

## Development auth

For local UI work, development auth can bypass login:

```sh
PURPLEPANTHER_DEV_AUTH=true
PURPLEPANTHER_DEV_ROLE=admin
```

Docker Compose defaults development auth to `false` and uses the bootstrap
administrator instead.

## Network exposure

The Compose proxy supports a client-IP allowlist for tunneled access:

```sh
PURPLEPANTHER_ALLOWED_IP=203.0.113.10
```

When set, requests arriving through a proxy/tunnel must have that IP as the
final `X-Forwarded-For` entry. Local direct requests without a forwarded header
remain allowed. The signed GitHub webhook path
(`/api/v1/webhooks/github`) is exempt because GitHub delivers from changing IP
ranges and authenticity is verified with HMAC.

If the deployment is exposed through ngrok, ngrok's own IP-restriction traffic
policy requires a paid plan. The proxy allowlist enforces the same restriction
behind ngrok using the client IP that ngrok appends to `X-Forwarded-For`.

## Still to build

- OIDC authorization-code sign-in and group-to-role mapping
- Account lockout and more advanced adaptive login throttling (basic login
  rate limiting is implemented)
- Per-repository grants for browser users
- User invitation email flow
- Scheduled audit export
