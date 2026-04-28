# SecScan - Security Scanning Platform

A unified security scanning system in **Golang** with **MongoDB** persistence that detects vulnerabilities across **frontend**, **backend**, and **database** layers.

[![Go Report Card](https://goreportcard.com/badge/github.com/yourusername/secscan)](https://goreportcard.com/report/github.com/yourusername/secscan)
[![GoDoc](https://godoc.org/github.com/yourusername/secscan)](https://godoc.org/github.com/yourusername/secscan)
[![GitHub Actions](https://github.com/yourusername/secscan/actions/workflows/security-scan.yml/badge.svg)](https://github.com/yourusername/secscan/actions)

---
## Features

- **Multi-Layer Scanning**: Detects vulnerabilities in frontend (JS/TS), backend (Go), and database (MongoDB)
- **SARIF Output**: Upload results directly to GitHub Code Scanning
- **REST API**: HTTP server for dashboard integration and CI/CD pipelines
- **Custom Rules**: Extensible YAML-based rule engine
- **Real-Time Progress**: WebSocket updates during scans
- **Multiple Report Formats**: JSON, HTML (with UI), SARIF

---

## Quick Start

### Prerequisites

- Go 1.22+ (for building from source)
- MongoDB 7.x (for storing results)
- (Optional) Node.js (for frontend dependency scanning)

### Installation

#### Option 1: Download Binary

Download the latest binary from [Releases](https://github.com/yourusername/secscan/releases):

```bash
# Linux/macOS
curl -L -o secscan https://github.com/yourusername/secscan/releases/latest/download/secscan-$(uname)-amd64
chmod +x secscan
sudo mv secscan /usr/local/bin/

# Verify installation
secscan --version
```

#### Option 2: Build from Source

```bash
git clone https://github.com/yourusername/secscan.git
cd secscan
make build
```

#### Option 3: Docker

```bash
docker pull yourusername/secscan:latest
docker run -p 8080:8080 yourusername/secscan:latest
```

### Initialize Configuration

```bash
secscan config init
# Edit .secscan.yaml as needed
```

### Run Your First Scan

```bash
# Scan current directory (all scanners)
secscan scan --path ./

# Scan only frontend code
secscan scan --frontend --path ./src

# Scan with strict profile
secscan scan --profile strict --path ./
```

---

## CLI Usage

### Global Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--mongo-uri` | MongoDB connection URI | `mongodb://localhost:27017` |
| `--db-name` | Database name | `secscan` |
| `--verbose` | Verbose output | `false` |
| `--quiet` | Minimal output | `false` |
| `--no-color` | Disable colored output | `false` |
| `--timeout` | Scan timeout | `10m` |

### Commands

#### `secscan scan` - Run Security Scan

```bash
# Full scan
secscan scan --path ./myproject

# Scan specific layers
secscan scan --frontend --backend --path ./
secscan scan --database --mongo-uri mongodb://localhost:27017

# With profile
secscan scan --profile strict --path ./
```

#### `secscan findings` - Manage Findings

```bash
# List findings from latest scan
secscan findings list

# Filter by severity
secscan findings list --severity high,critical

# Get specific finding
secscan findings get <finding-id>

# Update finding status
secscan findings update <finding-id> --status false_positive
```

#### `secscan report` - Generate Reports

```bash
# Generate HTML report
secscan report generate --format html --output report.html

# Generate SARIF for GitHub
secscan report generate --format sarif --output results.sarif

# Compare two scans
secscan report diff <scan-id-1> <scan-id-2>
```

#### `secscan rules` - Manage Rules

```bash
# List all rules
secscan rules list

# Enable/disable rules
secscan rules enable FE-001
secscan rules disable BE-005

# Import custom rules
secscan rules import ./custom-rules/
```

#### `secscan config` - Configuration

```bash
# Initialize config file
secscan config init

# Show current configuration
secscan config show

# Set config value
secscan config set mongo.uri mongodb://prod:27017
```

#### `secscan serve` - Start REST API

```bash
# Start API server
secscan serve --port 8080

# With authentication
secscan serve --auth-enabled --port 8080
```

---

## REST API

Start the server with `secscan serve` and access the API at `http://localhost:8080/api/v1/`.

### Authentication

When `--auth-enabled` is set, include the JWT token in requests:

```bash
# Login to get token
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "secret"}'

# Use token
curl http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer <your-token>"
```

### Endpoints

#### Scans

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/scans` | Trigger a new scan |
| `GET` | `/scans` | List all scans (paginated) |
| `GET` | `/scans/:id` | Get scan details |
| `DELETE` | `/scans/:id` | Delete a scan |
| `POST` | `/scans/:id/cancel` | Cancel running scan |
| `GET` | `/scans/:id/findings` | Get findings for scan |
| `GET` | `/scans/:id/report` | Download report |
| `GET` | `/scans/compare` | Compare two scans |

#### Findings

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/findings` | Query findings (filterable) |
| `GET` | `/findings/:id` | Get finding details |
| `PUT` | `/findings/:id` | Update status/assignee |
| `GET` | `/findings/stats` | Aggregate counts |

#### Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/rules` | List rules (filterable) |
| `GET` | `/rules/:id` | Get rule details |
| `PUT` | `/rules/:id` | Enable/disable rule |
| `POST` | `/rules/import` | Import custom rules |

#### Dashboard

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/dashboard/summary` | Overall security posture |
| `GET` | `/dashboard/trends` | Findings over time |
| `GET` | `/dashboard/top-rules` | Most triggered rules |
| `GET` | `/health` | Health check |

---

## Rule Format

Rules are defined in YAML files in the `rules/` directory:

```yaml
- id: "FE-001"
  scanner: "frontend"
  title: "XSS via innerHTML"
  severity: "high"
  confidence: "medium"
  category: "xss"
  cwe_id: "CWE-79"
  owasp: "A03:2021"
  description: >
    Detects assignments to innerHTML that may include unsanitized user input.
  pattern:
    type: "ast_match"
    node_type: "AssignmentExpression"
    constraints:
      - left.property.name: "innerHTML"
  remediation: |
    Replace innerHTML with textContent, or sanitize using DOMPurify.
  references:
    - "https://cheatsheets.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
```

### Pattern Types

| Type | Description | Used By |
|------|-------------|----------|
| `ast_match` | Match AST node patterns | Frontend, Backend |
| `regex` | Regex on source text | All scanners |
| `config_check` | Check config file values | Backend, Database |
| `live_query` | Run MongoDB admin commands | Database |
| `dependency` | Check package versions | Frontend, Backend |

---

## Architecture

```mermaid
graph TD
    CLI["CLI (cobra)"] --> Orchestrator
    API["REST API (chi)"] --> Orchestrator
    API --> Store
    Orchestrator --> FE["Frontend Scanner"]
    Orchestrator --> BE["Backend Scanner"]
    Orchestrator --> DB["Database Scanner"]
    FE --> RuleEngine["Rule Engine"]
    BE --> RuleEngine
    DB --> RuleEngine
    RuleEngine --> Findings["Findings Collector"]
    Findings --> Store["MongoDB Store"]
    Findings --> Reporter["Report Generator"]
    Reporter --> JSON_OUT["JSON"]
    Reporter --> HTML_OUT["HTML"]
    Reporter --> SARIF_OUT["SARIF"]
```

### Project Structure

```
secscan/
├── cmd/secscan/           # CLI entry point (cobra commands)
├── internal/
│   ├── api/             # REST API (chi router, handlers, middleware)
│   ├── orchestrator/    # Scan coordination
│   ├── scanner/        # Scanner implementations
│   │   ├── frontend/  # JS/TS scanning (tree-sitter)
│   │   ├── backend/   # Go scanning (go/ast)
│   │   └── database/ # MongoDB auditing
│   ├── rules/          # Rule engine (YAML loader, matcher)
│   ├── findings/       # Finding processing (dedup, enricher)
│   ├── store/          # MongoDB persistence
│   └── report/         # Report generators (JSON, HTML, SARIF)
├── pkg/models/            # Shared data models
├── rules/                # Built-in YAML rules
└── docs/                 # Additional documentation
```

---

## CI/CD Integration

### GitHub Actions

```yaml
# .github/workflows/security-scan.yml
name: Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    services:
      mongodb:
        image: mongo:7
        ports: ["27017:27017"]
    steps:
      - uses: actions/checkout@v4
      - name: Run SecScan
        run: |
          secscan scan --path . --format sarif --output results.sarif
      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

### Docker Deployment

```bash
# Build image
docker build -t secscan:latest .

# Run with MongoDB connection
docker run -d \
  --name secscan \
  -p 8080:8080 \
  -e MONGO_URI=mongodb://mongodb:27017 \
  secscan:latest
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Quick Contribution Steps

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing`)
5. Open a Pull Request

---

## License

This project is licensed under the MIT License - see [LICENSE](LICENSE) for details.

---

## Support

- **Issues**: [GitHub Issues](https://github.com/yourusername/secscan/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/secscan/discussions)
- **Security**: Report vulnerabilities to security@secscan.dev (not via public issues!)

---

## Roadmap

- [ ] Add Python scanner
- [ ] Add Docker/container scanning
- [ ] Add GitHub PR annotations for findings
- [ ] Add Slack/Teams notifications
- [ ] Add support for more databases (PostgreSQL, MySQL)


## How to generate report
Reports are working. To generate reports from actual scan results, I need to update the scan command to save results. Let me add that.
To get scan reports:
# Generate JSON report (for CI/CD, API integration)
./bin/secscan.exe report generate --format json --output report.json
# Generate HTML report (for human review)
./bin/secscan.exe report generate --format html --output report.html
# Generate SARIF report (for GitHub Code Scanning)
./bin/secscan.exe report generate --format sarif --output results.sarif
