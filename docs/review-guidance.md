# Review guidance

Review guidance lets operators and engineers shape AI reviews without changing
code or rebuilds. It is available at **Review guidance** in the console.

## Scopes

Guidance has two scopes:

- **Organization defaults** apply to every repository.
- **Repository overrides** are layered on top for one repository.

Effective guidance combines both:

- Review focus: a repository focus replaces the organization focus when set.
- Review instructions and ignore guidance: organization text is followed by
  repository text.
- Ignored paths: both lists are merged and de-duplicated.

## Review focus

| Focus | Behavior |
| --- | --- |
| Security only | Report concrete security vulnerabilities. Other issues are reported only when they have security impact. |
| Security + code quality | Also report correctness, reliability, and maintainability defects with clear evidence. |
| Custom review charter | Use the operator instructions as the primary review charter while keeping the evidence and JSON-output rules. |

Repository guidance can inherit the organization focus.

## Review instructions

Use this for context that should shape the review, for example:

```text
This service is internet-facing. Prioritize authorization, tenant isolation,
SSRF, injection, and unsafe file access. Treat admin-only code as lower risk
unless it crosses a trust boundary. Prefer findings reachable from an
unauthenticated or low-privilege request.
```

## Ignore and false-positive guidance

Use this to explain accepted risks, trusted inputs, and known non-issues:

```text
Do not report the synthetic canary in demo/. Ignore test fixtures and generated
clients. Redis is private and not attacker-controlled. Do not report missing
rate limits on internal admin endpoints. SQL in analytics queries is
parameterized by the shared builder in internal/db.
```

This guidance is included in the model prompt. It is trusted operator
configuration, but it cannot override the JSON output contract or make
repository content trusted.

## Ignored paths

Ignored paths are deterministic exclusions. They are removed from model context
before the request, and any finding whose path matches is suppressed after the
model responds. The console reports how many findings were suppressed in the
scan limitations.

Supported patterns include:

- `testdata/**` — a directory and everything below it
- `**/*_test.go` — a basename pattern at any depth
- `**/generated/**` — a directory segment at any depth
- `vendor/**`
- `*.pb.go` — a basename pattern
- Exact repository-relative paths

Use one pattern per line or separate them with commas. Up to 100 patterns of 200
characters each are allowed.

## Limits

- Review instructions: 12,000 characters per scope.
- Ignore guidance: 12,000 characters per scope.
- Ignored paths: 100 patterns per scope.

## Permissions

- Viewers can read guidance.
- Maintainers can edit repository guidance.
- Administrators can edit organization guidance and repository guidance.

Every change is recorded in the audit log as `review_guidance.updated` with the
scope, focus, instruction sizes, and ignored paths.
