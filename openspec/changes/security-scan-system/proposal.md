# SecScan — Security Scanning Platform Specification

> A unified security scanning system in **Golang** with **MongoDB** persistence that detects vulnerabilities across **frontend**, **backend**, and **database** layers.

---

## 1. Executive Summary

SecScan is a CLI-first security scanning tool that performs Static Application Security Testing (SAST), dependency analysis (SCA), and configuration auditing across three domains:

| Domain       | Target                        | Key Checks                                         |
| ------------ | ----------------------------- | -------------------------------------------------- |
| **Frontend** | JS/TS/HTML/CSS source code    | XSS, insecure dependencies, secrets, CSP issues    |
| **Backend**  | Go source code & configs      | Injection, insecure crypto, auth flaws, misconfigs |
| **Database** | MongoDB instance & query code | Auth settings, encryption, injection, RBAC         |

Results are stored in MongoDB for historical tracking, trend analysis, and compliance reporting.

---

## 2. High-Level Architecture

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

### Core Components

| Component              | Responsibility                                       |
| ---------------------- | ---------------------------------------------------- |
| **CLI**                | User-facing commands via `cobra`                     |
| **REST API**           | HTTP server for dashboard/tool integration via `chi` |
| **Orchestrator**       | Coordinates scanners, manages concurrency            |
| **Scanner Modules**    | Domain-specific vulnerability detection              |
| **Rule Engine**        | Loads/evaluates YAML-defined rules                   |
| **Findings Collector** | Deduplicates and enriches findings                   |
| **MongoDB Store**      | Persists scans, findings, configs                    |
| **Report Generator**   | Outputs JSON / HTML / SARIF reports                  |

---

## 3. Technology Stack

| Layer               | Technology                       | Rationale                           |
| ------------------- | -------------------------------- | ----------------------------------- |
| Language            | Go 1.22+                         | Fast, concurrent, single binary     |
| CLI Framework       | `cobra` + `viper`                | Industry standard for Go CLIs       |
| Database            | MongoDB 7.x                      | Flexible schema for varied findings |
| MongoDB Driver      | `go.mongodb.org/mongo-driver/v2` | Official driver                     |
| AST Parsing (Go)    | `go/ast`, `go/parser`            | Stdlib Go source analysis           |
| JS/TS Parsing       | Tree-sitter via `go-tree-sitter` | Fast, accurate JS/TS parsing        |
| YAML Rules          | `gopkg.in/yaml.v3`               | Rule definitions                    |
| HTTP (optional API) | `net/http` + `chi` router        | Lightweight REST API                |
| WebSocket           | `gorilla/websocket`              | Real-time scan progress             |
| Auth (API)          | JWT via `golang-jwt/jwt/v5`      | API authentication                  |
| Logging             | `slog` (stdlib)                  | Structured logging                  |
| Testing             | `testing` + `testify`            | Standard + assertions               |

---

## 4. Scanner Modules

### 4.1 Frontend Scanner

**Target**: JavaScript, TypeScript, HTML, CSS files

#### Detection Categories

| ID     | Category                       | Examples                                                                          |
| ------ | ------------------------------ | --------------------------------------------------------------------------------- |
| FE-001 | **XSS (Cross-Site Scripting)** | `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]` |
| FE-002 | **Insecure Dependencies**      | Known CVEs in `package.json` / `yarn.lock` via advisory DB lookup                 |
| FE-003 | **Hardcoded Secrets**          | API keys, tokens, passwords in source files                                       |
| FE-004 | **Insecure Communication**     | HTTP URLs, missing CSP headers, mixed content                                     |
| FE-005 | **Client-Side Storage**        | Sensitive data in `localStorage`/`sessionStorage`/cookies without flags           |
| FE-006 | **Eval Usage**                 | `eval()`, `Function()`, `setTimeout(string)`                                      |
| FE-007 | **Prototype Pollution**        | Unsafe deep merge, `__proto__` access                                             |
| FE-008 | **Open Redirects**             | Unvalidated `window.location` assignments from user input                         |
| FE-009 | **Insecure Iframe**            | Missing `sandbox`, permissive `allow` attributes                                  |
| FE-010 | **Missing Security Headers**   | Absent `X-Frame-Options`, `X-Content-Type-Options` in meta tags                   |

#### Scanning Approach

1. **File Discovery** — Walk directory tree, filter by extension (`.js`, `.ts`, `.jsx`, `.tsx`, `.html`, `.vue`, `.svelte`)
2. **AST Parsing** — Use Tree-sitter to build syntax trees for JS/TS files
3. **Pattern Matching** — Apply rules against AST nodes (sink detection)
4. **Taint Tracking (basic)** — Track user-input sources (`window.location`, `document.URL`, form inputs) to dangerous sinks
5. **Dependency Scan** — Parse `package.json` + lockfiles, query vulnerability advisory APIs
6. **Secret Detection** — Regex + entropy analysis on string literals

---

### 4.2 Backend Scanner

**Target**: Go source code and configuration files

#### Detection Categories

| ID     | Category                     | Examples                                                                  |
| ------ | ---------------------------- | ------------------------------------------------------------------------- |
| BE-001 | **SQL/NoSQL Injection**      | String concatenation in queries, unsanitized user input in `bson` filters |
| BE-002 | **Command Injection**        | `exec.Command` with user-controlled args                                  |
| BE-003 | **Path Traversal**           | `os.Open` / `filepath.Join` with unsanitized input                        |
| BE-004 | **Insecure Crypto**          | MD5/SHA1 for passwords, weak key sizes, ECB mode                          |
| BE-005 | **Hardcoded Credentials**    | Passwords, keys, tokens in source code                                    |
| BE-006 | **Insecure TLS**             | `InsecureSkipVerify: true`, TLS < 1.2                                     |
| BE-007 | **Error Exposure**           | Stack traces / internal errors returned to clients                        |
| BE-008 | **Missing Auth Checks**      | HTTP handlers without auth middleware                                     |
| BE-009 | **Race Conditions**          | Shared state access without mutex/sync                                    |
| BE-010 | **Dependency Vulns**         | Known CVEs in `go.sum` modules                                            |
| BE-011 | **SSRF**                     | Unvalidated URLs in `http.Get` / `http.Post`                              |
| BE-012 | **Insecure Deserialization** | `encoding/gob`, `json.Unmarshal` into `interface{}`                       |

#### Scanning Approach

1. **Go AST Parsing** — Use `go/parser` and `go/ast` for deep code analysis
2. **Call Graph Analysis** — Trace function calls to identify data flow from HTTP handlers to dangerous operations
3. **Config File Scan** — Parse `.env`, `.yaml`, `.json` config files for hardcoded secrets and insecure settings
4. **Dependency Scan** — Parse `go.mod` / `go.sum`, check against Go vulnerability database (`vuln.go.dev`)
5. **Pattern Rules** — Match known insecure patterns (e.g., `tls.Config{InsecureSkipVerify: true}`)

---

### 4.3 Database Scanner

**Target**: MongoDB instance (live connection) + query code in source files

#### Detection Categories

| ID     | Category                         | Examples                                                              |
| ------ | -------------------------------- | --------------------------------------------------------------------- |
| DB-001 | **Authentication Disabled**      | MongoDB running without `--auth`                                      |
| DB-002 | **Default/Weak Credentials**     | Default admin accounts, weak passwords                                |
| DB-003 | **Excessive Privileges**         | Users with `root` or `dbAdmin` on all databases                       |
| DB-004 | **No Encryption at Rest**        | WiredTiger encryption not enabled                                     |
| DB-005 | **No TLS/SSL**                   | Connections without TLS enforcement                                   |
| DB-006 | **Network Exposure**             | Binding to `0.0.0.0`, no IP whitelist                                 |
| DB-007 | **NoSQL Injection**              | `$where`, `$regex` with user input, operator injection (`$gt`, `$ne`) |
| DB-008 | **Audit Logging Disabled**       | No audit log configuration                                            |
| DB-009 | **Scripting Enabled**            | Server-side JS execution enabled                                      |
| DB-010 | **Missing Index on Auth Fields** | No index on frequently queried auth-related fields                    |
| DB-011 | **Unencrypted Backups**          | Backup configs without encryption                                     |
| DB-012 | **Outdated Version**             | MongoDB version with known CVEs                                       |

#### Scanning Approach

1. **Live Connection Audit** — Connect to MongoDB, inspect `serverStatus`, `getCmdLineOpts`, user roles, TLS config
2. **Configuration Analysis** — Parse `mongod.conf` for security settings
3. **Schema Inspection** — Check collections for sensitive field patterns (email, password, SSN) without field-level encryption
4. **Code Analysis** — Scan Go source for NoSQL injection patterns in MongoDB driver calls
5. **Version Check** — Compare running version against known CVE databases

---

## 5. Data Models (MongoDB Collections)

### 5.1 `scans` Collection

```json
{
  "_id": "ObjectId",
  "scan_id": "uuid-string",
  "started_at": "ISODate",
  "completed_at": "ISODate",
  "status": "running | completed | failed | cancelled",
  "scan_type": ["frontend", "backend", "database"],
  "target": {
    "path": "/path/to/project",
    "branch": "main",
    "commit_hash": "abc123"
  },
  "profile": "default | strict | quick",
  "config": {
    "exclude_paths": ["vendor/", "node_modules/"],
    "severity_threshold": "medium",
    "custom_rules_path": "/path/to/rules"
  },
  "summary": {
    "total_findings": 42,
    "critical": 2,
    "high": 8,
    "medium": 15,
    "low": 12,
    "info": 5
  },
  "duration_ms": 15320,
  "scanner_version": "1.0.0"
}
```

### 5.2 `findings` Collection

```json
{
  "_id": "ObjectId",
  "finding_id": "uuid-string",
  "scan_id": "uuid-string (ref to scans)",
  "scanner": "frontend | backend | database",
  "rule_id": "FE-001",
  "title": "Cross-Site Scripting via innerHTML",
  "description": "User-controlled input flows into innerHTML without sanitization",
  "severity": "critical | high | medium | low | info",
  "confidence": "high | medium | low",
  "category": "xss",
  "cwe_id": "CWE-79",
  "owasp_category": "A03:2021-Injection",
  "location": {
    "file": "src/components/Comment.tsx",
    "start_line": 45,
    "end_line": 45,
    "column": 12,
    "snippet": "el.innerHTML = userInput;"
  },
  "remediation": {
    "description": "Use textContent instead of innerHTML, or sanitize with DOMPurify",
    "reference_urls": ["https://owasp.org/www-community/attacks/xss/"]
  },
  "metadata": {
    "first_seen": "ISODate",
    "last_seen": "ISODate",
    "status": "open | resolved | false_positive | accepted_risk",
    "assignee": "",
    "tags": ["sprint-12", "auth-module"]
  },
  "fingerprint": "sha256-hash-for-dedup"
}
```

### 5.3 `rules` Collection

```json
{
  "_id": "ObjectId",
  "rule_id": "FE-001",
  "scanner": "frontend",
  "title": "innerHTML XSS",
  "description": "Detects usage of innerHTML with potentially tainted data",
  "severity": "high",
  "category": "xss",
  "cwe_id": "CWE-79",
  "enabled": true,
  "pattern": {
    "type": "ast_match | regex | config_check",
    "value": "MemberExpression[property.name='innerHTML']",
    "language": "javascript"
  },
  "remediation": "Use textContent or sanitize input with DOMPurify",
  "references": ["https://owasp.org/..."],
  "created_at": "ISODate",
  "updated_at": "ISODate"
}
```

### 5.4 `scan_configs` Collection

```json
{
  "_id": "ObjectId",
  "profile_name": "default",
  "description": "Standard scan profile",
  "scanners_enabled": ["frontend", "backend", "database"],
  "severity_threshold": "low",
  "exclude_patterns": ["*_test.go", "**/__tests__/**"],
  "max_concurrent_files": 10,
  "timeout_seconds": 600,
  "custom_rules": [],
  "created_at": "ISODate"
}
```

### MongoDB Indexes

```javascript
// scans
db.scans.createIndex({ scan_id: 1 }, { unique: true });
db.scans.createIndex({ started_at: -1 });
db.scans.createIndex({ status: 1 });

// findings
db.findings.createIndex({ finding_id: 1 }, { unique: true });
db.findings.createIndex({ scan_id: 1 });
db.findings.createIndex({ severity: 1, scanner: 1 });
db.findings.createIndex({ fingerprint: 1 });
db.findings.createIndex({ rule_id: 1 });
db.findings.createIndex({ "metadata.status": 1 });

// rules
db.rules.createIndex({ rule_id: 1 }, { unique: true });
db.rules.createIndex({ scanner: 1, enabled: 1 });
```

---

## 6. Rule Engine

Rules are defined in YAML for easy customization:

```yaml
# rules/frontend/xss.yaml
- id: FE-001
  title: innerHTML XSS
  scanner: frontend
  severity: high
  confidence: medium
  category: xss
  cwe: CWE-79
  owasp: "A03:2021"
  description: >
    Detects assignments to innerHTML that may include unsanitized user input.
  pattern:
    type: ast_match
    node_type: AssignmentExpression
    constraints:
      - left.type: MemberExpression
      - left.property.name: innerHTML
  remediation: |
    Replace innerHTML with textContent, or sanitize using DOMPurify:
      import DOMPurify from 'dompurify';
      el.innerHTML = DOMPurify.sanitize(userInput);
  references:
    - https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
```

### Rule Types

| Type           | Description                                 | Used By           |
| -------------- | ------------------------------------------- | ----------------- |
| `ast_match`    | Match AST node patterns                     | Frontend, Backend |
| `regex`        | Regex on source text                        | All scanners      |
| `config_check` | Check config file values                    | Backend, Database |
| `live_query`   | Run MongoDB admin commands                  | Database          |
| `dependency`   | Check package versions against advisory DBs | Frontend, Backend |

---

## 7. CLI Design

Built with `cobra`. All commands follow the pattern `secscan <command> [flags]`.

### Commands

```
secscan scan                    # Run a full scan (all scanners)
secscan scan --frontend         # Frontend only
secscan scan --backend          # Backend only
secscan scan --database         # Database only
secscan scan --profile strict   # Use a named profile
secscan scan --path ./myproject # Target directory

secscan findings list           # List findings from latest scan
secscan findings list --severity high,critical
secscan findings list --scanner frontend
secscan findings get <id>       # Get finding details
secscan findings update <id> --status false_positive

secscan report generate         # Generate report from latest scan
secscan report generate --format html --output report.html
secscan report generate --format sarif
secscan report diff <scan1> <scan2>  # Compare two scans

secscan rules list              # List all rules
secscan rules enable <rule-id>
secscan rules disable <rule-id>
secscan rules import ./custom-rules/

secscan config init             # Create .secscan.yaml in project
secscan config show             # Show active configuration
secscan config set <key> <val>

secscan history                 # Show scan history
secscan history --limit 10
secscan trends                  # Show vulnerability trends over time

secscan serve                   # Start REST API server
secscan serve --port 8080       # Custom port
secscan serve --auth-enabled    # Enable JWT authentication
```

### Global Flags

```
--mongo-uri string    MongoDB connection URI (default: mongodb://localhost:27017)
--db-name string      Database name (default: secscan)
--verbose             Verbose output
--quiet               Minimal output (exit code only)
--no-color            Disable colored output
--timeout duration    Scan timeout (default: 10m)
```

### Configuration File (`.secscan.yaml`)

```yaml
mongo:
  uri: "mongodb://localhost:27017"
  database: "secscan"

scan:
  profile: default
  exclude:
    - "vendor/"
    - "node_modules/"
    - "*.test.*"
  severity_threshold: low
  max_concurrent: 8

frontend:
  enabled: true
  extensions: [".js", ".ts", ".jsx", ".tsx", ".html", ".vue"]
  framework: "react" # react | angular | vue | svelte | auto

backend:
  enabled: true
  go_module_path: "./go.mod"

database:
  enabled: true
  connection_uri: "mongodb://localhost:27017"
  check_live: true
  config_path: "/etc/mongod.conf"

reporting:
  default_format: json
  output_dir: "./secscan-reports"

server:
  port: 8080
  host: "0.0.0.0"
  auth:
    enabled: true
    jwt_secret: "${SECSCAN_JWT_SECRET}"
    token_expiry: "24h"
  cors:
    allowed_origins: ["http://localhost:3000"]
    allowed_methods: ["GET", "POST", "PUT", "DELETE"]
  rate_limit:
    requests_per_minute: 60
```

---

## 8. REST API Design

Started via `secscan serve`. Built with `chi` router and standard `net/http`.

### Base URL

```
http://localhost:8080/api/v1
```

### Authentication

All endpoints require a Bearer JWT token when `server.auth.enabled = true`.

```
Authorization: Bearer <jwt-token>
```

| Endpoint        | Method | Description                  |
| --------------- | ------ | ---------------------------- |
| `/auth/login`   | POST   | Authenticate and receive JWT |
| `/auth/refresh` | POST   | Refresh an expiring token    |

### Scan Endpoints

| Endpoint              | Method | Description                          |
| --------------------- | ------ | ------------------------------------ |
| `/scans`              | POST   | Trigger a new scan                   |
| `/scans`              | GET    | List all scans (paginated)           |
| `/scans/:id`          | GET    | Get scan details + summary           |
| `/scans/:id`          | DELETE | Delete a scan and its findings       |
| `/scans/:id/cancel`   | POST   | Cancel a running scan                |
| `/scans/:id/findings` | GET    | Get findings for a scan              |
| `/scans/:id/report`   | GET    | Download report (format query param) |
| `/scans/compare`      | GET    | Diff two scans (`?scan1=X&scan2=Y`)  |

#### POST `/scans` — Request Body

```json
{
  "target": {
    "path": "/path/to/project",
    "branch": "main"
  },
  "scanners": ["frontend", "backend", "database"],
  "profile": "default",
  "config": {
    "exclude_paths": ["vendor/"],
    "severity_threshold": "medium"
  }
}
```

#### POST `/scans` — Response `202 Accepted`

```json
{
  "scan_id": "a1b2c3d4-...",
  "status": "running",
  "ws_url": "/api/v1/ws/scans/a1b2c3d4-.../progress"
}
```

### Findings Endpoints

| Endpoint          | Method | Description                          |
| ----------------- | ------ | ------------------------------------ |
| `/findings`       | GET    | Query findings across scans          |
| `/findings/:id`   | GET    | Get single finding detail            |
| `/findings/:id`   | PUT    | Update status/assignee/tags          |
| `/findings/stats` | GET    | Aggregate counts by severity/scanner |

#### GET `/findings` — Query Parameters

| Param      | Type   | Example                         |
| ---------- | ------ | ------------------------------- |
| `severity` | string | `critical,high`                 |
| `scanner`  | string | `frontend`                      |
| `status`   | string | `open`                          |
| `rule_id`  | string | `FE-001`                        |
| `page`     | int    | `1`                             |
| `limit`    | int    | `50`                            |
| `sort`     | string | `-severity` (prefix `-` = desc) |

### Rules Endpoints

| Endpoint        | Method | Description                 |
| --------------- | ------ | --------------------------- |
| `/rules`        | GET    | List all rules (filterable) |
| `/rules/:id`    | GET    | Get rule details            |
| `/rules/:id`    | PUT    | Enable/disable a rule       |
| `/rules/import` | POST   | Upload custom YAML rules    |

### Dashboard / Stats Endpoints

| Endpoint               | Method | Description              |
| ---------------------- | ------ | ------------------------ |
| `/dashboard/summary`   | GET    | Overall security posture |
| `/dashboard/trends`    | GET    | Findings over time       |
| `/dashboard/top-rules` | GET    | Most triggered rules     |
| `/health`              | GET    | Server health check      |

#### GET `/dashboard/summary` — Response

```json
{
  "total_scans": 128,
  "total_findings": 1042,
  "open_findings": 312,
  "by_severity": { "critical": 8, "high": 45, "medium": 120, "low": 139 },
  "by_scanner": { "frontend": 98, "backend": 142, "database": 72 },
  "last_scan": { "scan_id": "...", "completed_at": "2026-04-28T10:00:00Z" }
}
```

### WebSocket — Real-Time Scan Progress

```
ws://localhost:8080/api/v1/ws/scans/:id/progress
```

Pushes JSON frames during a scan:

```json
{"type": "progress", "scanner": "frontend", "files_scanned": 42, "total_files": 150}
{"type": "finding",  "severity": "high", "rule_id": "FE-001", "file": "src/app.tsx"}
{"type": "scanner_complete", "scanner": "frontend", "findings_count": 12}
{"type": "complete", "scan_id": "...", "summary": {"critical": 2, "high": 8}}
```

### Error Response Format

All errors follow a consistent structure:

```json
{
  "error": {
    "code": "SCAN_NOT_FOUND",
    "message": "Scan with ID 'xyz' does not exist",
    "status": 404
  }
}
```

### Rate Limiting

Configurable via `server.rate_limit.requests_per_minute`. Returns `429 Too Many Requests` with `Retry-After` header when exceeded.

---

## 8. Project Structure

```
secscan/
├── cmd/
│   └── secscan/
│       ├── main.go                 # Entry point
│       ├── root.go                 # Root cobra command
│       ├── scan.go                 # scan command
│       ├── findings.go             # findings commands
│       ├── report.go               # report commands
│       ├── rules.go                # rules commands
│       ├── config.go               # config commands
│       ├── history.go              # history commands
│       └── serve.go                # serve command (REST API)
│
├── internal/
│   ├── api/
│   │   ├── server.go               # HTTP server setup & middleware
│   │   ├── router.go               # chi route definitions
│   │   ├── handlers/
│   │   │   ├── scans.go            # Scan CRUD handlers
│   │   │   ├── findings.go         # Finding query/update handlers
│   │   │   ├── rules.go            # Rule management handlers
│   │   │   ├── dashboard.go        # Dashboard/stats handlers
│   │   │   └── auth.go             # Login/refresh handlers
│   │   ├── middleware/
│   │   │   ├── auth.go             # JWT validation middleware
│   │   │   ├── ratelimit.go        # Rate limiting middleware
│   │   │   ├── cors.go             # CORS middleware
│   │   │   └── logging.go         # Request logging middleware
│   │   └── ws/
│   │       └── progress.go         # WebSocket scan progress
│   │
│   ├── orchestrator/
│   │   └── orchestrator.go         # Scan coordination & concurrency
│   │
│   ├── scanner/
│   │   ├── scanner.go              # Scanner interface
│   │   ├── frontend/
│   │   │   ├── scanner.go          # Frontend scanner impl
│   │   │   ├── xss.go              # XSS detection
│   │   │   ├── secrets.go          # Secret detection
│   │   │   ├── dependencies.go     # SCA for npm
│   │   │   └── parser.go           # JS/TS AST parser (tree-sitter)
│   │   ├── backend/
│   │   │   ├── scanner.go          # Backend scanner impl
│   │   │   ├── injection.go        # Injection detection
│   │   │   ├── crypto.go           # Insecure crypto checks
│   │   │   ├── tls.go              # TLS misconfiguration
│   │   │   └── dependencies.go     # Go module vuln check
│   │   └── database/
│   │       ├── scanner.go          # Database scanner impl
│   │       ├── auth.go             # Auth & RBAC checks
│   │       ├── network.go          # Network exposure checks
│   │       ├── encryption.go       # Encryption checks
│   │       └── injection.go        # NoSQL injection in code
│   │
│   ├── rules/
│   │   ├── engine.go               # Rule loading & evaluation
│   │   ├── loader.go               # YAML rule parser
│   │   └── matcher.go              # Pattern matching logic
│   │
│   ├── findings/
│   │   ├── collector.go            # Finding aggregation & dedup
│   │   ├── enricher.go             # CWE/OWASP enrichment
│   │   └── fingerprint.go          # Finding fingerprinting
│   │
│   ├── store/
│   │   ├── mongo.go                # MongoDB client & connection
│   │   ├── scans.go                # Scan CRUD operations
│   │   ├── findings.go             # Finding CRUD operations
│   │   ├── rules.go                # Rule CRUD operations
│   │   └── migrations.go           # Index creation & schema setup
│   │
│   ├── report/
│   │   ├── generator.go            # Report generation interface
│   │   ├── json.go                 # JSON report
│   │   ├── html.go                 # HTML report with template
│   │   ├── sarif.go                # SARIF format (GitHub/IDE)
│   │   └── templates/
│   │       └── report.html.tmpl    # HTML report template
│   │
│   └── config/
│       ├── config.go               # Config struct & loading
│       └── defaults.go             # Default values
│
├── pkg/
│   └── models/
│       ├── scan.go                 # Scan model
│       ├── finding.go              # Finding model
│       ├── rule.go                 # Rule model
│       └── severity.go             # Severity enum
│
├── rules/                          # Built-in YAML rules
│   ├── frontend/
│   │   ├── xss.yaml
│   │   ├── secrets.yaml
│   │   └── insecure_patterns.yaml
│   ├── backend/
│   │   ├── injection.yaml
│   │   ├── crypto.yaml
│   │   └── tls.yaml
│   └── database/
│       ├── auth.yaml
│       ├── network.yaml
│       └── encryption.yaml
│
├── go.mod
├── go.sum
├── Makefile
├── Dockerfile
├── .secscan.yaml.example
└── README.md
```

---

## 9. Core Interfaces

```go
// Scanner is the interface all scanner modules implement.
type Scanner interface {
    Name() string
    Scan(ctx context.Context, target ScanTarget, rules []Rule) ([]Finding, error)
    SupportedRuleTypes() []RuleType
}

// ScanTarget defines what to scan.
type ScanTarget struct {
    Path       string
    Branch     string
    CommitHash string
    MongoURI   string  // For database scanner
    ConfigPath string  // For database scanner
}

// Orchestrator coordinates all scanners.
type Orchestrator interface {
    RunScan(ctx context.Context, cfg ScanConfig) (*ScanResult, error)
    GetStatus(scanID string) (*ScanStatus, error)
    Cancel(scanID string) error
}

// Store is the persistence interface.
type Store interface {
    SaveScan(ctx context.Context, scan *Scan) error
    GetScan(ctx context.Context, scanID string) (*Scan, error)
    SaveFindings(ctx context.Context, findings []Finding) error
    QueryFindings(ctx context.Context, filter FindingFilter) ([]Finding, error)
    UpdateFindingStatus(ctx context.Context, id string, status string) error
}

// ReportGenerator creates output reports.
type ReportGenerator interface {
    Generate(ctx context.Context, scan *Scan, findings []Finding) ([]byte, error)
    Format() string
}

// APIServer exposes the REST API.
type APIServer interface {
    Start(ctx context.Context, addr string) error
    Shutdown(ctx context.Context) error
}
```

---

## 10. Scan Workflow

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Orchestrator
    participant Scanner
    participant RuleEngine
    participant Store
    participant Reporter

    User->>CLI: secscan scan --path ./project
    CLI->>Orchestrator: RunScan(config)
    Orchestrator->>Store: Create Scan record (status: running)

    par Frontend Scan
        Orchestrator->>Scanner: FrontendScanner.Scan()
        Scanner->>RuleEngine: LoadRules("frontend")
        Scanner->>Scanner: Parse files (Tree-sitter)
        Scanner->>Scanner: Apply rules & detect
        Scanner-->>Orchestrator: []Finding
    and Backend Scan
        Orchestrator->>Scanner: BackendScanner.Scan()
        Scanner->>RuleEngine: LoadRules("backend")
        Scanner->>Scanner: Parse Go AST
        Scanner->>Scanner: Apply rules & detect
        Scanner-->>Orchestrator: []Finding
    and Database Scan
        Orchestrator->>Scanner: DatabaseScanner.Scan()
        Scanner->>RuleEngine: LoadRules("database")
        Scanner->>Scanner: Connect & audit MongoDB
        Scanner->>Scanner: Apply rules & detect
        Scanner-->>Orchestrator: []Finding
    end

    Orchestrator->>Orchestrator: Deduplicate & enrich
    Orchestrator->>Store: Save findings
    Orchestrator->>Store: Update scan (status: completed)
    Orchestrator->>Reporter: Generate report
    Reporter-->>CLI: Report output
    CLI-->>User: Display results + report file
```

---

## 11. CI/CD Integration

### GitHub Actions Example

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    services:
      mongodb:
        image: mongo:7
        ports:
          - 27017:27017
    steps:
      - uses: actions/checkout@v4
      - name: Run SecScan
        run: |
          secscan scan --path . \
            --format sarif \
            --output results.sarif \
            --severity-threshold medium
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 12. Non-Functional Requirements

| Requirement             | Target                                                |
| ----------------------- | ----------------------------------------------------- |
| **Performance**         | Scan 100K LOC project in < 60 seconds                 |
| **Concurrency**         | Parallel file processing (configurable worker pool)   |
| **Memory**              | < 512MB RAM for typical projects                      |
| **Binary Size**         | Single static binary, < 50MB                          |
| **Cross-Platform**      | Linux, macOS, Windows                                 |
| **Extensibility**       | Custom rules via YAML, plugin-ready scanner interface |
| **False Positive Rate** | < 15% with default rules                              |
| **Output Formats**      | JSON, HTML, SARIF, table (stdout)                     |

---

## 13. Verification Plan

### Automated Tests

- Unit tests for each scanner module with fixture files containing known vulnerabilities
- Integration tests with a local MongoDB instance
- Rule engine tests validating YAML rule loading and pattern matching
- CLI end-to-end tests using test projects with planted vulnerabilities
- `go test ./... -race -cover` with target coverage > 80%

### Manual Verification

- Run against real-world open-source Go + JS projects
- Compare findings against known CVE lists
- Validate SARIF output imports correctly into GitHub Code Scanning
- Test HTML report renders correctly in browsers

---

## Open Questions

> [!IMPORTANT]
> **Scope of live database scanning** — Should the tool require direct MongoDB credentials for live audits, or should it only analyze config files and query code statically? Live scanning provides deeper insights but needs careful permission handling.

> [!IMPORTANT]
> **Advisory database source** — For dependency vulnerability lookups, should we use:
>
> - Go: `vuln.go.dev` (official) vs OSV.dev
> - JS: npm audit API vs GitHub Advisory Database vs OSV.dev
> - Or a unified source like OSV.dev for both?

> [!WARNING]
> **Tree-sitter CGo dependency** — Using Tree-sitter for JS/TS parsing requires CGo. This complicates cross-compilation. Alternative: use a pure-Go regex/pattern approach (less accurate but simpler). Which approach do you prefer?
