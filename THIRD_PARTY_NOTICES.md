# Third-party notices

PurplePanther is distributed under the MIT License. This file summarizes the
third-party components used by the scanner-runner and production container
images. Release builds should attach the full upstream license texts and confirm
the list against the final image SBOMs before distribution.

## Scanner binaries

| Component | Pinned reference | License | Source |
| --- | --- | --- | --- |
| Betterleaks | `github.com/betterleaks/betterleaks/v2@v2.0.2` | MIT | <https://github.com/betterleaks/betterleaks> |
| Syft | `anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` | Apache-2.0 | <https://github.com/anchore/syft> |
| OSV-Scanner | `ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` | Apache-2.0 | <https://github.com/google/osv-scanner> |

Betterleaks runs in detection-only mode with validation, analysis, provider
network access, and unbounded output disabled. Syft emits SBOM JSON inside a
no-network container. OSV-Scanner runs in `--offline` mode against a
read-only local OSV database volume; scanner containers have no network access
and feed downloads remain in the worker/control-plane sync job.

## Base and runtime images

| Component | Pinned reference | License | Source |
| --- | --- | --- | --- |
| Node.js image | `node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f` | MIT | <https://github.com/nodejs/docker-node> |
| Go image | `golang:1.27-alpine@sha256:cf40e1b34de12ac6ed54971f02603801f1ae6071e4cf469d34af8b5f7ac5be3b` | BSD-3-Clause | <https://github.com/docker-library/golang> |
| Alpine Linux image | `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` | MIT | <https://alpinelinux.org/> |
| Distroless static image | `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab` | Apache-2.0 | <https://github.com/GoogleContainerTools/distroless> |

## Application dependency notes

Go module dependencies are declared in `go.mod` / `go.sum`; console JavaScript
dependencies are declared in `web/package.json` / `web/package-lock.json`.
Release artifacts should preserve the generated image SBOMs and include any
license files required by those dependencies.

## Verification

Run `./scripts/check-third-party-notices.sh` to verify the scanner pins in the
Dockerfile are documented here and that workflow actions/Dockerfile base images
stay digest- or commit-pinned.
