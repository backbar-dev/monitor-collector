.PHONY: test lint vuln ci build measure

# Unit tests against the fixtures in testdata/.
test:
	go vet ./...
	GOOS=linux go vet ./...
	go test -race ./...

STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0
lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "Run gofmt -w ." >&2; exit 1; }
	GOTOOLCHAIN=$$(go env GOVERSION) go run $(STATICCHECK) ./...
	@! grep -rn --include='*.go' -E '"(os/exec|net/http|github.com/docker[^"]*)"' . || { echo "The collector runs no programs and uses no HTTP or Docker client." >&2; exit 1; }
	@test "$$(go list -m all | wc -l | tr -d ' ')" = 1 || { echo "The collector uses the standard library only." >&2; exit 1; }

# Vulnerability discovery. CI runs it on main daily and on demand, never on
# a pull request or a push, and a failure blocks the next release.
vuln:
	GOTOOLCHAIN=$$(go env GOVERSION) go run $(GOVULNCHECK) ./...

# What every pull request must pass, and what to run before a push.
ci: lint test build

# The release recipe: VERSION=0.5.0 make build reproduces a published
# release's binaries byte for byte with the same Go toolchain.
VERSION ?= dev
LDFLAGS := -s -w -X github.com/backbar-dev/monitor-collector/internal/collect.Version=$(VERSION)
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o bin/monitor-collector-linux-amd64 ./cmd/monitor-collector
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o bin/monitor-collector-linux-arm64 ./cmd/monitor-collector

# The collector's own cost on a real Linux kernel (needs Docker). Pass
# RESULTS=<path to a full results.xml> to parse a real scan.
measure:
	scripts/measure.sh $(RESULTS)
