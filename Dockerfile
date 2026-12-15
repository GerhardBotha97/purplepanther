# syntax=docker/dockerfile:1.7

FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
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

FROM golang:1.27-alpine AS betterleaks
ARG BETTERLEAKS_VERSION=v2.0.0-rc.21
RUN GOBIN=/out go install github.com/betterleaks/betterleaks/v2@${BETTERLEAKS_VERSION}

FROM gcr.io/distroless/static-debian12:nonroot AS server
WORKDIR /app
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
COPY --from=web /src/web/dist /app/web
ENV PURPLEPANTHER_WEB_DIR=/app/web
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["serve"]

FROM alpine:3.22 AS worker
RUN apk add --no-cache ca-certificates docker-cli git tzdata
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["worker"]

FROM alpine:3.22 AS runner
RUN apk add --no-cache ca-certificates docker-cli
COPY --from=build /out/purplepanther /usr/local/bin/purplepanther
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/purplepanther"]
CMD ["runner"]
