# GNU make. Run "make" or "make help" to list the targets.

.DEFAULT_GOAL := help

BIN       := bin/h1ctl
MAIN      := ./cmd/h1ctl
DIST      := dist
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

# Version metadata matches what GoReleaser stamps: the tag without its "v",
# the full commit SHA and the commit date in UTC. Outside a git checkout the
# values fall back to dev, none and unknown. Using the commit date instead of
# the build time keeps rebuilds reproducible.
VERSION ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//'),dev)
COMMIT  ?= $(or $(shell git rev-parse --verify --quiet HEAD 2>/dev/null),none)
DATE    ?= $(or $(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ 2>/dev/null),unknown)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

# Each fuzz target as <FuzzName>:<package>.
FUZZ_TARGETS := FuzzSanitize:./internal/sanitize FuzzPolicyEval:./internal/policy FuzzAuditChain:./internal/audit
FUZZTIME     ?= 10s

STATICCHECK ?= staticcheck
GOVULNCHECK ?= govulncheck
GORELEASER  ?= goreleaser

.PHONY: help build test race fuzz lint vuln cross-build snapshot-update docs check verify release-snapshot clean

help: ## List the targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-z][a-z-]*:.*## / { printf "  %-17s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build bin/h1ctl (CGO_ENABLED=0, -trimpath, version from git)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) $(MAIN)

test: ## Run the unit tests
	go test ./...

# The race detector needs cgo on Linux, so CGO_ENABLED is left alone here.
race: ## Run the unit tests with the race detector
	go test -race ./...

fuzz: ## Run each fuzz target for FUZZTIME (default 10s)
	@set -e; for t in $(FUZZ_TARGETS); do \
		name=$${t%%:*}; pkg=$${t#*:}; \
		echo "== $$name in $$pkg for $(FUZZTIME)"; \
		go test -run '^$$' -fuzz "^$$name\$$" -fuzztime $(FUZZTIME) $$pkg; \
	done

lint: ## Check gofmt, then run go vet and staticcheck
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then echo "gofmt needed on:"; echo "$$unformatted"; exit 1; fi
	go vet ./...
	$(STATICCHECK) ./...

vuln: ## Scan dependencies and the standard library with govulncheck
	$(GOVULNCHECK) ./...

cross-build: ## Build all six release targets into dist/
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; \
		if [ "$$os" = windows ]; then ext=.exe; fi; \
		out=$(DIST)/h1ctl_$${os}_$${arch}$$ext; \
		echo "$$os/$$arch -> $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o $$out $(MAIN); \
	done

snapshot-update: ## Regenerate the TUI golden files
	go test ./internal/tui -run Golden -update

docs: ## Regenerate the generated tables in README.md
	go test ./internal/docgen -run README -update

check: lint test vuln ## Run lint, test and vuln

# The full pre-release gate: every check a release must pass, in one command.
verify: ## Run the release gate: race tests, fuzz smoke, vet, staticcheck, govulncheck, cross-build, smoke test
	go test -race ./...
	go test -run '^$$' -fuzz '^FuzzSanitize$$' -fuzztime 5s ./internal/sanitize
	go vet ./...
	$(STATICCHECK) ./...
	$(GOVULNCHECK) ./...
	$(MAKE) cross-build
	$(MAKE) build
	./$(BIN) version
	./$(BIN) tools > /dev/null
	./$(BIN) guide > /dev/null
	./$(BIN) --help > /dev/null

# Signing needs the release workflow's OIDC identity and SBOMs need syft, so a
# local snapshot skips both.
release-snapshot: ## Build a local release into dist/ without publishing or signing
	$(GORELEASER) release --snapshot --clean --skip=sign,sbom

clean: ## Remove bin/ and dist/
	rm -rf bin $(DIST)
