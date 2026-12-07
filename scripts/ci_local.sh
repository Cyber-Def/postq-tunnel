#!/usr/bin/env bash
set -euo pipefail

# Local mirror of .github/workflows/ci.yml.
# Run via `make ci` or automatically from .git/hooks/pre-push (`make install-hooks`).

GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="${GOPATH_BIN}:${PATH}"

echo "==> [1/7] Checking gofmt..."
UNFORMATTED=$(gofmt -l .)
if [ -n "$UNFORMATTED" ]; then
    echo "Unformatted Go files found (run 'make fmt'):"
    echo "$UNFORMATTED"
    exit 1
fi

echo "==> [2/7] Checking go.mod / go.sum tidiness..."
if ! go mod tidy -diff; then
    echo "go.mod or go.sum is not tidy — run 'go mod tidy'."
    exit 1
fi

echo "==> [3/7] Running go vet..."
go vet ./...

echo "==> [4/7] Running unit & integration tests (-race)..."
go test -race ./...

echo "==> [5/7] Running fuzz tests (5s each)..."
go test -fuzz=FuzzReadHandshake -fuzztime=5s ./internal/core/
go test -fuzz=FuzzWriteReadRoundtrip -fuzztime=5s ./internal/core/

echo "==> [6/7] Running golangci-lint & govulncheck..."
if command -v golangci-lint >/dev/null 2>&1; then
    golangci-lint run
else
    echo "❌ golangci-lint not found. Install it once with:"
    echo "   brew install golangci-lint"
    exit 1
fi

CURRENT_GO_MINOR="$(go env GOVERSION | sed -E 's/^(go[0-9]+\.[0-9]+).*/\1/')"
NEED_REBUILD_VULN=0
if ! command -v govulncheck >/dev/null 2>&1; then
    NEED_REBUILD_VULN=1
else
    VULN_GO_MINOR="$(go version -m "$(command -v govulncheck)" 2>/dev/null | head -n 1 | awk '{print $NF}' | sed -E 's/^(go[0-9]+\.[0-9]+).*/\1/')"
    if [ -n "$VULN_GO_MINOR" ] && [ "$VULN_GO_MINOR" != "$CURRENT_GO_MINOR" ]; then
        echo "govulncheck was built with ${VULN_GO_MINOR}, but Go is ${CURRENT_GO_MINOR}; rebuilding govulncheck..."
        NEED_REBUILD_VULN=1
    fi
fi

if [ "$NEED_REBUILD_VULN" -eq 1 ]; then
    if ! go install golang.org/x/vuln/cmd/govulncheck@latest; then
        echo "❌ Failed to install/rebuild govulncheck for ${CURRENT_GO_MINOR}. Run:"
        echo "   go install golang.org/x/vuln/cmd/govulncheck@latest"
        exit 1
    fi
fi
govulncheck ./...

echo "==> [7/7] Running E2E protocol test..."
./scripts/e2e_test.sh

echo "✅ All local CI checks passed."
