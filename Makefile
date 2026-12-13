.PHONY: all build build-cli build-api build-worker build-cshared test test-race test-cover test-sdks lint fmt vet clean fuzz deps tidy vuln help

# Variables
BINARY_DIR  := bin
CLI_BINARY  := $(BINARY_DIR)/mailsentinel
API_BINARY  := $(BINARY_DIR)/mailsentinel-api
WORKER_BIN  := $(BINARY_DIR)/mailsentinel-worker
VERSION     := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME  := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS     := -ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)"
GO          := go
GOTEST      := $(GO) test
GOVET       := $(GO) vet
GOBUILD     := $(GO) build
GOMOD       := $(GO) mod
GOFMT       := gofmt

# Default target
all: lint test build

# Build targets
build: build-cli build-api build-worker

build-cli:
	@echo "==> Building CLI..."
	@mkdir -p $(BINARY_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(CLI_BINARY) ./cmd/cli

build-api:
	@echo "==> Building API server..."
	@mkdir -p $(BINARY_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(API_BINARY) ./cmd/api

build-worker:
	@echo "==> Building worker..."
	@mkdir -p $(BINARY_DIR)
	$(GOBUILD) $(LDFLAGS) -o $(WORKER_BIN) ./cmd/worker

build-cshared:
	@echo "==> Building C-Shared library..."
	@mkdir -p $(BINARY_DIR)
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		CGO_ENABLED=1 $(GOBUILD) -buildmode=c-shared -ldflags "-s -w -X main.Version=$(VERSION) -extldflags=-Wl,-install_name,@rpath/libmailsentinel.dylib" -o $(BINARY_DIR)/libmailsentinel.dylib ./cmd/cshared; \
	else \
		CGO_ENABLED=1 $(GOBUILD) -buildmode=c-shared -ldflags "-s -w -X main.Version=$(VERSION)" -o $(BINARY_DIR)/libmailsentinel.so ./cmd/cshared; \
	fi

test-sdks: build-cshared
	@echo "==> Running SDK verification tests..."
	PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v
	node --test sdks/node/test/scanner.test.mjs
	ruby sdks/ruby/test/scanner_test.rb
	DYLD_LIBRARY_PATH=$(CURDIR)/$(BINARY_DIR) LD_LIBRARY_PATH=$(CURDIR)/$(BINARY_DIR) cargo test --manifest-path sdks/rust/Cargo.toml

# Test targets
test:
	@echo "==> Running tests..."
	$(GOTEST) ./... -count=1

test-race:
	@echo "==> Running tests with race detector..."
	$(GOTEST) -race ./... -count=1

test-cover:
	@echo "==> Running tests with coverage..."
	$(GOTEST) -race -coverprofile=coverage.txt -covermode=atomic ./...
	$(GO) tool cover -html=coverage.txt -o coverage.html
	@echo "Coverage report: coverage.html"

test-short:
	@echo "==> Running short tests..."
	$(GOTEST) -short ./... -count=1

# Fuzz tests
fuzz:
	@echo "==> Running fuzz tests (15s each)..."
	$(GOTEST) -fuzz=FuzzParseEmail -fuzztime=15s ./pkg/mailsentinel/
	$(GOTEST) -fuzz=FuzzParseSPFRecord -fuzztime=15s ./pkg/mailsentinel/
	$(GOTEST) -fuzz=FuzzParseDMARCTags -fuzztime=15s ./pkg/mailsentinel/

# Code quality
lint:
	@echo "==> Running linter..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed, running go vet instead"; \
		$(GOVET) ./...; \
	fi

fmt:
	@echo "==> Formatting code..."
	$(GOFMT) -w -s .
	@if command -v goimports >/dev/null 2>&1; then \
		goimports -w -local github.com/meetsoni15/mailsentinel .; \
	fi

vet:
	@echo "==> Running go vet..."
	$(GOVET) ./...

# Dependencies
deps:
	@echo "==> Downloading dependencies..."
	$(GOMOD) download

tidy:
	@echo "==> Tidying modules..."
	$(GOMOD) tidy

vuln:
	@echo "==> Checking for vulnerabilities..."
	@if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck ./...; \
	else \
		echo "govulncheck not installed: go install golang.org/x/vuln/cmd/govulncheck@latest"; \
	fi

# Clean
clean:
	@echo "==> Cleaning..."
	rm -rf $(BINARY_DIR) coverage.txt coverage.html

# Development helpers
dev-api: build-api
	@echo "==> Starting API server..."
	./$(API_BINARY)

dev-worker: build-worker
	@echo "==> Starting worker..."
	./$(WORKER_BIN)

# Docker
docker-build:
	@echo "==> Building Docker image..."
	docker build -t mailsentinel:$(VERSION) .

docker-compose-up:
	docker compose up -d

docker-compose-down:
	docker compose down

# Database
migrate-up:
	@echo "==> Running migrations..."
	$(GO) run ./cmd/api migrate up

migrate-down:
	@echo "==> Rolling back last migration..."
	$(GO) run ./cmd/api migrate down

# Help
help:
	@echo "MailSentinel Build Targets:"
	@echo ""
	@echo "  build          Build all binaries"
	@echo "  build-cli      Build CLI binary"
	@echo "  build-api      Build API server binary"
	@echo "  build-worker   Build worker binary"
	@echo "  test           Run tests"
	@echo "  test-race      Run tests with race detector"
	@echo "  test-cover     Run tests with coverage report"
	@echo "  test-short     Run short tests only"
	@echo "  fuzz           Run fuzz tests (30s each)"
	@echo "  lint           Run golangci-lint"
	@echo "  fmt            Format code"
	@echo "  vet            Run go vet"
	@echo "  deps           Download dependencies"
	@echo "  tidy           Tidy go modules"
	@echo "  vuln           Check for vulnerabilities"
	@echo "  clean          Remove build artifacts"
	@echo "  docker-build   Build Docker image"
	@echo "  help           Show this help"
