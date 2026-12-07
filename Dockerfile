# Stage 1: Build — uses full Go toolchain, produces statically linked binaries
FROM golang:1.26-alpine AS builder

ARG VERSION=dev
ARG BUILD_TIME=unknown

WORKDIR /build

# Cache dependency downloads separately from source compilation
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Prepare writable certificate storage directory for UID 65534 (CertMagic / XDG_DATA_HOME)
RUN mkdir -p /data && chown 65534:65534 /data

# Build two statically linked binaries with version metadata and trimmed build paths
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X 'github.com/Cyber-Def/postq-tunnel/internal/version.Version=${VERSION}' -X 'github.com/Cyber-Def/postq-tunnel/internal/version.BuildTime=${BUILD_TIME}'" \
    -o /build/qtunnel ./cmd/server/main.go

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X 'github.com/Cyber-Def/postq-tunnel/internal/version.Version=${VERSION}' -X 'github.com/Cyber-Def/postq-tunnel/internal/version.BuildTime=${BUILD_TIME}'" \
    -o /build/qtun ./cmd/qtun/main.go

# Stage 2: Runtime — minimal scratch image, no OS, no shell, minimal attack surface
FROM scratch

# Copy CA certificates for ACME/Let's Encrypt TLS and outbound HTTPS
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Writable storage directory for CertMagic ACME state/certificates (mount a volume here in production)
COPY --from=builder --chown=65534:65534 /data /data
ENV HOME=/data
ENV XDG_DATA_HOME=/data

# Copy both binaries
COPY --from=builder /build/qtunnel /qtunnel
COPY --from=builder /build/qtun /qtun

# Run as non-root (UID 65534 = nobody).
# Note: in production HTTPS mode (:80/:443), grant CAP_NET_BIND_SERVICE in Compose/Kubernetes.
USER 65534:65534

# Document exposed ports (actual binding is configured at runtime)
EXPOSE 80 443 8080 4443 9090

ENTRYPOINT ["/qtunnel"]
