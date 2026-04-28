.PHONY: build test lint clean fmt vet install deps

# Variables
APP_NAME=secscan
BUILD_DIR=./bin
CMD_PATH=./cmd/secscan
GOCMD=go
GOFLAGS=-v
LDFLAGS=-s -w

# Build the binary
build:
	$(GOCMD) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(APP_NAME) $(CMD_PATH)

# Build for current platform
build-local:
	$(GOCMD) build $(GOFLAGS) -o $(BUILD_DIR)/$(APP_NAME) $(CMD_PATH)

# Build for multiple platforms
build-all: build-linux build-windows build-macos

build-linux:
	GOOS=linux GOARCH=amd64 $(GOCMD) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(APP_NAME)-linux-amd64 $(CMD_PATH)

build-windows:
	GOOS=windows GOARCH=amd64 $(GOCMD) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(APP_NAME)-windows-amd64.exe $(CMD_PATH)

build-macos:
	GOOS=darwin GOARCH=amd64 $(GOCMD) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(APP_NAME)-darwin-amd64 $(CMD_PATH)

build-macos-arm:
	GOOS=darwin GOARCH=arm64 $(GOCMD) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(APP_NAME)-darwin-arm64 $(CMD_PATH)

# Run tests
test:
	$(GOCMD) test -race -cover ./...

# Run tests with coverage report
test-coverage:
	$(GOCMD) test -race -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

# Run linter
lint:
	golangci-lint run ./...

# Format code
fmt:
	$(GOCMD) fmt ./...

# Run go vet
vet:
	$(GOCMD) vet ./...

# Install dependencies
deps:
	$(GOCMD) mod download
	$(GOCMD) mod tidy

# Install the binary to GOPATH/bin
install:
	$(GOCMD) install $(GOCMD_PATH)

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html

# Run the application
run: build
	$(BUILD_DIR)/$(APP_NAME)

# Run with hot reload (requires air: go install github.com/cosmtrek/air@latest)
dev:
	air

# Generate mocks (requires mockgen: go install github.com/golang/mock/mockgen@latest)
mocks:
	mockgen -source=internal/store/store.go -destination=internal/store/mocks/mock_store.go -package=mocks
	mockgen -source=internal/scanner/scanner.go -destination=internal/scanner/mocks/mock_scanner.go -package=mocks

# Initialize the project (run once)
init: deps
	$(GOCMD) mod init secscan || true
	$(GOCMD) mod tidy

# Docker build
docker-build:
	docker build -t secscan:latest .

# Run in Docker
docker-run:
	docker run -p 8080:8080 -v $(PWD):/app secscan:latest

# Help
help:
	@echo "Available targets:"
	@echo "  build        - Build the binary for current platform"
	@echo "  build-all    - Build for Linux, Windows, macOS (amd64)"
	@echo "  test         - Run tests with race detector and coverage"
	@echo "  lint         - Run golangci-lint"
	@echo "  fmt          - Format code with go fmt"
	@echo "  vet          - Run go vet"
	@echo "  deps         - Download and tidy dependencies"
	@echo "  clean        - Remove build artifacts"
	@echo "  docker-build - Build Docker image"
