# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS builder

ARG VERSION=v0.2.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# Pure Go build — no C toolchain needed (modernc.org/sqlite).
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X netio.dns-server/internal/buildinfo.Version=${VERSION}" \
      -o /out/netio.dns-server ./cmd/netio.dns-server

# --- Runtime ---
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata libcap-utils \
 && addgroup -S netio && adduser -S -G netio -H -h /data netio \
 && mkdir -p /data /data/zones /data/logs && chown -R netio:netio /data

COPY --from=builder /out/netio.dns-server /usr/local/bin/netio.dns-server
# Allow the unprivileged user to bind port 53.
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/netio.dns-server

USER netio
VOLUME /data

# DNS (UDP+TCP), web UI/API, metrics, DoH, DoT
EXPOSE 53/udp 53/tcp 8080 9090 443 853

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["netio.dns-server"]
CMD ["-data-dir", "/data", "-zones-dir", "/data/zones", "-log-dir", "/data/logs", \
     "-listen-udp", ":53", "-listen-tcp", ":53", "-http", ":8080", "-metrics", ":9090"]
