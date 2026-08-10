# TermTunnel build tooling.
#
# Produces static (CGO_ENABLED=0) binaries in bin/ for the host platform, or
# cross-compiles into dist/ for every PLATFORMS target. Termux / PRoot Debian
# are covered by linux/arm64 (and linux/amd64 on emulated devices).

GO          ?= go
CGO_ENABLED ?= 0
export CGO_ENABLED

VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)

BIN_DIR     := bin
DIST_DIR    := dist
PLATFORMS   := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: build build-all test test-integration vet fmt clean

build:          ## Build client + relay for the host GOOS/GOARCH
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/termtunnel ./cmd/termtunnel
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/termtunnel-relay ./cmd/termtunnel-relay

build-all:      ## Cross-compile both binaries for every PLATFORMS entry
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		ext=$$([ "$$os" = windows ] && echo .exe || echo ""); \
		mkdir -p $(DIST_DIR); \
		GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/termtunnel-$$os-$$arch$$ext ./cmd/termtunnel; \
		GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/termtunnel-relay-$$os-$$arch$$ext ./cmd/termtunnel-relay; \
	done

test:           ## Run unit tests
	$(GO) test ./...

test-integration: ## Run localhost tunnel integration tests (build tag: integration)
	$(GO) test -tags=integration -count=1 ./test/...

vet:            ## Static analysis
	$(GO) vet ./...

fmt:            ## Format all Go sources
	gofmt -l -w .

clean:          ## Remove build artifacts
	rm -rf $(BIN_DIR) $(DIST_DIR)