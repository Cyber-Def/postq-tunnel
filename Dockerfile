# Stage 1: Build — runs natively on BUILDPLATFORM for fast multi-arch cross-compilation (no QEMU)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG BUILD_TIME=unknown

WORKDIR /build

# Cache dependency downloads separately from source compilation
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Prepare writable certificate storage directory for UID 65534 (CertMagic / XDG_DATA_HOME)
RUN mkdir -p /data && chown 65534:65534 /data

# Build both statically linked binaries (qtun and qtunnel) in a single pass
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags="-s -w -X 'github.com/Cyber-Def/postq-tunnel/v2/internal/version.Version=${VERSION}' -X 'github.com/Cyber-Def/postq-tunnel/v2/internal/version.BuildTime=${BUILD_TIME}'" \
    -o /out/ ./cmd/...

# Stage 2: Runtime — minimal scratch image, no OS, no shell, minimal attack surface
FROM scratch

# Copy CA certificates for ACME/Let's Encrypt TLS and outbound HTTPS
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Writable storage directory for CertMagic ACME state/certificates (mount a volume here in production)
COPY --from=builder --chown=65534:65534 /data /data
ENV HOME=/data
ENV XDG_DATA_HOME=/data

# Copy both binaries (/qtun and /qtunnel)
COPY --from=builder /out/ /

# Run as non-root (UID 65534 = nobody).
# Note: in production HTTPS mode (:80/:443), grant CAP_NET_BIND_SERVICE in Compose/Kubernetes.
USER 65534:65534

# Document exposed ports (actual binding is configured at runtime)
EXPOSE 80 443 8080 4443 9090

ENTRYPOINT ["/qtunnel"]
