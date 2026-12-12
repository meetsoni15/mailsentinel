# syntax=docker/dockerfile:1.7

FROM golang:1.26-alpine AS builder

WORKDIR /src

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
ENV CGO_ENABLED=0

RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" -o /out/mailsentinel-api ./cmd/api \
 && go build -trimpath -ldflags="-s -w" -o /out/mailsentinel-worker ./cmd/worker \
 && go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/mailsentinel ./cmd/cli

FROM alpine:3.21 AS runtime

RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -g 10001 -S mailsentinel \
 && adduser -u 10001 -S -G mailsentinel -h /nonexistent -s /sbin/nologin mailsentinel

COPY --from=builder /out/mailsentinel-api /usr/local/bin/mailsentinel-api
COPY --from=builder /out/mailsentinel-worker /usr/local/bin/mailsentinel-worker
COPY --from=builder /out/mailsentinel /usr/local/bin/mailsentinel

USER 10001:10001

EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["wget", "-qO-", "http://127.0.0.1:8080/api/v1/health"]

ENTRYPOINT ["/usr/local/bin/mailsentinel-api"]
