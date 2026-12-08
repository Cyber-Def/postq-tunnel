# Path to Go compiler (can be overridden)
GO ?= go
GOPATH_BIN := $(shell $(GO) env GOPATH)/bin

BIN_DIR := bin

.PHONY: all build release clean rebuild check-go test vet fuzz lint vuln fmt e2e ci install-hooks

all: check-go build

# Build both binaries (qtun and qtunnel) into bin/ with embedded VCS build info
build: check-go
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/ ./cmd/...

# Alias kept for backwards compatibility
release: build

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
	@rm -rf $(BIN_DIR) dist release

rebuild: clean build

check-go:
	@command -v $(GO) >/dev/null 2>&1 || { echo "Error: Go compiler not found. Install with 'brew install go' or set GO variable."; exit 1; }
