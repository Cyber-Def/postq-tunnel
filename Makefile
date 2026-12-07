OS := $(shell uname)

# Path to Go compiler (can be overridden)
GO ?= go
GOPATH_BIN := $(shell $(GO) env GOPATH)/bin

# Version info injection
VERSION := $(shell cat VERSION 2>/dev/null || echo dev)
BUILD_TIME := $(shell date -u '+%Y-%m-%d_%H:%M:%S')
LDFLAGS := -s -w -X 'github.com/Cyber-Def/postq-tunnel/internal/version.Version=$(VERSION)' -X 'github.com/Cyber-Def/postq-tunnel/internal/version.BuildTime=$(BUILD_TIME)'

BINARY_CLIENT := release/qtun
BINARY_SERVER := release/qtunnel

GO_SOURCES := $(shell find ./cmd ./internal ./pkg -name '*.go' -type f) go.mod go.sum VERSION

.PHONY: all release clean rebuild check-go test vet fuzz lint vuln fmt e2e ci install-hooks

all: check-go release

# Main target – builds both binaries
release: $(BINARY_CLIENT) $(BINARY_SERVER)

# Build client binary
$(BINARY_CLIENT): $(GO_SOURCES)
	@mkdir -p release
	GOOS=$$( $(GO) env GOOS ) GOARCH=$$( $(GO) env GOARCH ) \
	    $(GO) build -ldflags="$(LDFLAGS)" -trimpath -o $(BINARY_CLIENT) ./cmd/qtun/main.go
ifeq ($(OS),Darwin)
	codesign -s - -f $(BINARY_CLIENT)
endif

# Build server binary
$(BINARY_SERVER): $(GO_SOURCES)
	@mkdir -p release
	GOOS=$$( $(GO) env GOOS ) GOARCH=$$( $(GO) env GOARCH ) \
	    $(GO) build -ldflags="$(LDFLAGS)" -trimpath -o $(BINARY_SERVER) ./cmd/server/main.go
ifeq ($(OS),Darwin)
	codesign -s - -f $(BINARY_SERVER)
endif

# Run go vet
vet: check-go
	$(GO) vet ./...

# Run unit and integration tests with race detector
test: check-go
	$(GO) test -v -race ./...

# Run fuzz tests locally (5s per target)
fuzz: check-go
	$(GO) test -fuzz=FuzzReadHandshake -fuzztime=5s ./internal/core/
	$(GO) test -fuzz=FuzzWriteReadRoundtrip -fuzztime=5s ./internal/core/

# Run golangci-lint (v2)
lint: check-go
	@PATH="$(GOPATH_BIN):$$PATH" command -v golangci-lint >/dev/null 2>&1 || { echo "Error: golangci-lint not found. Install with 'brew install golangci-lint'."; exit 1; }
	@PATH="$(GOPATH_BIN):$$PATH" golangci-lint run

# Run govulncheck vulnerability scan
vuln: check-go
	@PATH="$(GOPATH_BIN):$$PATH" command -v govulncheck >/dev/null 2>&1 || { echo "Error: govulncheck not found. Install with 'go install golang.org/x/vuln/cmd/govulncheck@latest'."; exit 1; }
	@PATH="$(GOPATH_BIN):$$PATH" govulncheck ./...

# Format all Go files
fmt:
	gofmt -s -w .

# Run end-to-end test script
e2e: check-go
	./scripts/e2e_test.sh

# Run full local CI pipeline matching GitHub Actions
ci: check-go
	./scripts/ci_local.sh

# Install git pre-push hook to run local CI checks automatically before git push
install-hooks:
	@mkdir -p .git/hooks
	@printf '#!/usr/bin/env bash\nset -euo pipefail\nexec ./scripts/ci_local.sh\n' > .git/hooks/pre-push
	@chmod +x .git/hooks/pre-push
	@echo "✅ Installed .git/hooks/pre-push (runs 'make ci' before every push; bypass with --no-verify)."

# Clean generated files
clean:
	@rm -rf release bin

rebuild: clean release

check-go:
	@command -v $(GO) >/dev/null 2>&1 || { echo "Error: Go compiler not found. Install with 'brew install go' or set GO variable."; exit 1; }
