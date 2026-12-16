# syntax=docker/dockerfile:1.7
ARG SYFT_IMAGE=anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
ARG OSV_IMAGE=ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine@sha256:cf40e1b34de12ac6ed54971f02603801f1ae6071e4cf469d34af8b5f7ac5be3b AS build
ARG VERSION=dev
ARG COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X github.com/purplepanther/purplepanther/internal/version.Version=${VERSION} -X github.com/purplepanther/purplepanther/internal/version.Commit=${COMMIT}" \
    -o /out/purplepanther ./cmd/purplepanther

FROM golang:1.27-alpine@sha256:cf40e1b34de12ac6ed54971f02603801f1ae6071e4cf469d34af8b5f7ac5be3b AS betterleaks
ARG BETTERLEAKS_VERSION=v2.0.2
RUN GOBIN=/out go install \
    -ldflags "-X github.com/betterleaks/betterleaks/v2/version.Version=${BETTERLEAKS_VERSION} -X github.com/betterleaks/betterleaks/v2/version.DefaultMsg=${BETTERLEAKS_VERSION}" \
    github.com/betterleaks/betterleaks/v2@${BETTERLEAKS_VERSION}

FROM ${SYFT_IMAGE} AS scanner-syft

FROM ${OSV_IMAGE} AS scanner-osv
USER 65534:65534

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS scanner-betterleaks
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
WORKDIR /workspace
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/betterleaks"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS server
WORKDIR /app
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
COPY --from=web /src/web/dist /app/web
ENV PURPLEPANTHER_WEB_DIR=/app/web
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["serve"]

# Production worker: no Docker socket, no scanner binaries. Scans are executed
# by scanner-runner in ephemeral, hardened containers.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS worker
RUN apk add --no-cache ca-certificates tzdata git
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["worker"]

# Local development fallback image with scanner binaries for local mode.
FROM worker AS worker-dev
RUN apk add --no-cache git
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
COPY --from=scanner-syft /syft /usr/local/bin/syft
COPY --from=scanner-osv /osv-scanner /usr/local/bin/osv-scanner

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS runner
RUN apk add --no-cache ca-certificates docker-cli
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["runner"]
