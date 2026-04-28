# Contributing to SecScan

Thank you for considering contributing to SecScan! This document provides guidelines for contributing to the project.

## Code of Conduct

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md) (if available).

## How Can I Contribute?

### Reporting Bugs

- Check if the bug has already been reported in [Issues](https://github.com/yourusername/secscan/issues)
- Use the bug report template when creating a new issue
- Include detailed steps to reproduce the bug
- Include your environment details (OS, Go version, MongoDB version)

### Suggesting Enhancements

- Check if the enhancement has already been suggested
- Open a new issue with the enhancement label
- Clearly describe the proposed feature and its benefits
- Consider creating an OpenSpec change proposal

### Pull Requests

1. Fork the repository
2. Create a new branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Add tests for your changes
5. Ensure all tests pass (`go test -race -cover ./...`)
6. Commit your changes (`git commit -m 'Add some feature'`)
7. Push to the branch (`git push origin feature/my-feature`)
8. Open a Pull Request

## Development Setup

### Prerequisites

- Go 1.22+
- MongoDB 7.x (for testing)
- Node.js (for frontend scanning tests)

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/secscan.git
cd secscan

# Install dependencies
go mod download

# Build the binary
go build -o secscan ./cmd/secscan

# Run tests
go test -race -cover ./...

# Start local development server
./secscan serve --port 8080
```

## Coding Standards

### Go Code Style

- Follow the [Go Code Review Comments](https://github.com/golang/go/wiki/CodeReviewComments)
- Use `gofmt` or `goimports` to format your code
- Run `golangci-lint run ./...` before submitting
- Document all exported functions and types

### Testing

- Write unit tests for all new code
- Aim for > 80% test coverage
- Include both positive and negative test cases
- Use table-driven tests where appropriate

Example:
```go
func TestSomething(t *testing.T) {
    tests := []struct {
        name string
        input string
        want string
    }{
        {"valid", "input", "expected"},
        {"invalid", "bad", "error"},
    }
    
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            got := Something(tt.input)
            if got != tt.want {
                t.Errorf("Something(%s) = %s, want %s", tt.input, got, tt.want)
            }
        })
    }
}
```

### Adding New Rules

1. Create a new YAML file in `rules/<scanner>/` directory
2. Follow the rule format (see `docs/rule-format.md`)
3. Add unit tests for the rule
4. Update documentation if needed

Example rule:
```yaml
- id: "custom-001"
  scanner: "frontend"
  title: "Custom Rule"
  severity: "medium"
  pattern:
    type: "regex"
    value: "suspiciousPattern\\s*\\(.*\\)"
  remediation: "Avoid using suspiciousPattern()."
```

## Project Structure

```
secscan/
├── cmd/secscan/          # CLI commands (cobra)
├── internal/              # Internal packages
│   ├── api/            # REST API
│   ├── scanner/        # Scanner implementations
│   ├── rules/          # Rule engine
│   ├── store/          # MongoDB persistence
│   └── report/         # Report generators
├── pkg/models/           # Shared data models
├── rules/                # Built-in YAML rules
└── docs/                 # Additional documentation
```

## Commit Messages

Follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
feat: add new scanner for GraphQL
fix: resolve MongoDB connection timeout
docs: update API documentation
test: add unit tests for rule engine
refactor: simplify orchestrator logic
```

## Review Process

1. A maintainer will review your PR
2. Address any feedback or requested changes
3. Once approved, your PR will be merged

## Community

- Join our discussions in [GitHub Discussions](https://github.com/yourusername/secscan/discussions)
- Report security vulnerabilities to security@secscan.dev (not via public issues!)

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
