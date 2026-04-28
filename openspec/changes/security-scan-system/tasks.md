## 1. Project Setup

- [x] 1.1 Initialize Go module `secscan` with `go mod init`
- [x] 1.2 Create project directory structure as defined in proposal (cmd, internal, pkg, rules)
- [x] 1.3 Add dependencies: cobra, viper, chi, mongo-driver/v2, go-tree-sitter, golang-jwt, testify, slog
- [x] 1.4 Create `.secscan.yaml.example` with default configuration
- [x] 1.5 Create `Makefile` with build, test, lint targets

## 2. Core Models and Interfaces

- [x] 2.1 Define `Scan`, `Finding`, `Rule`, `Severity` types in `pkg/models/`
- [x] 2.2 Define `Scanner` interface in `internal/scanner/scanner.go`
- [x] 2.3 Define `Orchestrator` interface in `internal/orchestrator/orchestrator.go`
- [x] 2.4 Define `Store` interface in `internal/store/`
- [x] 2.5 Define `ReportGenerator` interface in `internal/report/generator.go`
- [x] 2.6 Define `APIServer` interface in `internal/api/server.go`
- [x] 2.7 Define `ScanTarget`, `ScanConfig`, `ScanResult`, `ScanStatus` types

## 3. Configuration Management

- [x] 3.1 Implement `Config` struct with all sections (mongo, scan, frontend, backend, database, reporting, server) in `internal/config/config.go`
- [x] 3.2 Implement config loading from `.secscan.yaml` using viper in `internal/config/config.go`
- [x] 3.3 Implement config merging from env vars, flags, and config file
- [x] 3.4 Implement default values in `internal/config/defaults.go`
- [x] 3.5 Create `secscan config init` command to generate default config file

## 4. MongoDB Store Implementation

- [x] 4.1 Implement `MongoStore` struct with MongoDB client in `internal/store/mongo.go`
- [x] 4.2 Implement `Connect()` and `Ping()` methods for MongoDB connection
- [x] 4.3 Implement `SaveScan()` and `GetScan()` in `internal/store/scans.go`
- [x] 4.4 Implement `UpdateScan()` for status updates and summary
- [x] 4.5 Implement `SaveFindings()` (bulk insert) in `internal/store/findings.go`
- [x] 4.6 Implement `QueryFindings()` with filters and pagination
- [x] 4.7 Implement `UpdateFindingStatus()` and `GetFinding()`
- [x] 4.8 Implement `SaveRule()`, `GetRule()`, `ListRules()`, `UpdateRule()` in `internal/store/rules.go`
- [x] 4.9 Implement `CreateIndexes()` in `internal/store/migrations.go` for all collections
- [x] 4.10 Implement `DeleteScan()` with cascade delete of findings

## 5. Rule Engine Implementation

- [x] 5.1 Define `Rule` struct with YAML tags in `internal/rules/engine.go`
- [x] 5.2 Implement `RuleLoader` to parse YAML rule files from `rules/` directory
- [x] 5.3 Implement `RuleEngine` with `LoadRules(scannerType)` method
- [x] 5.4 Implement `ast_match` pattern matcher for Tree-sitter AST (frontend)
- [x] 5.5 Implement `ast_match` pattern matcher for go/ast (backend)
- [x] 5.6 Implement `regex` pattern matcher for source and config files
- [x] 5.7 Implement `config_check` pattern matcher for config file validation
- [x] 5.8 Implement `live_query` pattern matcher for MongoDB commands (database scanner)
- [x] 5.9 Implement `dependency` pattern matcher for vulnerability advisory lookups
- [x] 5.10 Implement confidence scoring and rule enabled/disabled check

## 6. Findings Processing

- [x] 6.1 Implement `FindingsCollector` in `internal/findings/collector.go` for aggregating findings
- [x] 6.2 Implement finding deduplication using fingerprint hash (SHA256 of rule_id + location)
- [x] 6.3 Implement `FingerprintGenerator` in `internal/findings/fingerprint.go`
- [x] 6.4 Implement `FindingsEnricher` in `internal/findings/enricher.go` for CWE/OWASP mapping
- [x] 6.5 Implement `first_seen` and `last_seen` logic for existing findings

## 7. Frontend Scanner Implementation

- [x] 7.1 Implement `FrontendScanner` struct that implements `Scanner` interface
- [x] 7.2 Implement file discovery for frontend files (.js, .ts, .jsx, .tsx, .html, .vue, .svelte)
- [x] 7.3 Integrate Tree-sitter for JS/TS parsing using `go-tree-sitter`
- [x] 7.4 Implement XSS detection (FE-001): detect innerHTML, document.write, dangerouslySetInnerHTML
- [x] 7.5 Implement insecure dependencies detection (FE-002): parse package.json/yarn.lock, check advisory DB
- [x] 7.6 Implement hardcoded secrets detection (FE-003): regex + entropy analysis
- [x] 7.7 Implement insecure communication detection (FE-004): HTTP URLs, missing CSP
- [x] 7.8 Implement client-side storage detection (FE-005): localStorage/sessionStorage/cookies
- [x] 7.9 Implement eval usage detection (FE-006): eval(), Function(), setTimeout(string)
- [x] 7.10 Implement prototype pollution detection (FE-007): unsafe deep merge, __proto__ access
- [x] 7.11 Implement open redirect detection (FE-008): unvalidated window.location
- [x] 7.12 Implement insecure iframe detection (FE-009): missing sandbox, permissive allow
- [x] 7.13 Implement missing security headers detection (FE-010): X-Frame-Options, X-Content-Type-Options

## 8. Backend Scanner Implementation

- [x] 8.1 Implement `BackendScanner` struct that implements `Scanner` interface
- [x] 8.2 Implement Go source file discovery (.go files)
- [x] 8.3 Integrate Go AST parsing using `go/parser` and `go/ast`
- [x] 8.4 Implement SQL/NoSQL injection detection (BE-001): string concat in queries, unsanitized bson filters
- [x] 8.5 Implement command injection detection (BE-002): exec.Command with user input
- [x] 8.6 Implement path traversal detection (BE-003): os.Open/filepath.Join with unsanitized input
- [x] 8.7 Implement insecure crypto detection (BE-004): MD5, SHA1, weak key sizes, ECB mode
- [x] 8.8 Implement hardcoded credentials detection (BE-005): passwords, keys, tokens in code/.env
- [x] 8.9 Implement insecure TLS detection (BE-006): InsecureSkipVerify, TLS < 1.2
- [x] 8.10 Implement error exposure detection (BE-007): stack traces returned to clients
- [x] 8.11 Implement missing auth checks detection (BE-008): HTTP handlers without auth middleware
- [x] 8.12 Implement race condition detection (BE-009): unsynchronized shared state access
- [x] 8.13 Implement dependency vulnerability detection (BE-010): parse go.mod/go.sum, check vuln.go.dev
- [x] 8.14 Implement SSRF detection (BE-011): unvalidated URLs in http.Get/Post
- [x] 8.15 Implement insecure deserialization detection (BE-012): encoding/gob, json.Unmarshal to interface{}

## 9. Database Scanner Implementation

- [x] 9.1 Implement `DatabaseScanner` struct that implements `Scanner` interface
- [x] 9.2 Implement live MongoDB connection audit: connect and run serverStatus, getCmdLineOpts
- [x] 9.3 Implement auth check (DB-001): detect if authorization is not enabled
- [x] 9.4 Implement default/weak credentials check (DB-002): check for default admin, weak passwords
- [x] 9.5 Implement excessive privileges check (DB-003): detect root/dbAdmin on all databases
- [x] 9.6 Implement encryption at rest check (DB-004): check WiredTiger encryption config
- [x] 9.7 Implement TLS check (DB-005): verify TLS enforcement in config
- [x] 9.8 Implement network exposure check (DB-006): detect bind to 0.0.0.0 without whitelist
- [x] 9.9 Implement NoSQL injection detection in code (DB-007): $where, $regex, operator injection
- [x] 9.10 Implement audit logging check (DB-008): verify auditLog configuration
- [x] 9.11 Implement scripting enabled check (DB-009): check javascriptEnabled config
- [x] 9.12 Implement missing index check (DB-010): detect no index on auth fields
- [x] 9.13 Implement unencrypted backup check (DB-011): verify backup encryption settings
- [x] 9.14 Implement outdated version check (DB-012): compare version against CVE database
- [x] 9.15 Implement mongod.conf parsing for static configuration analysis

## 10. Orchestrator Implementation

- [x] 10.1 Implement `DefaultOrchestrator` struct that implements `Orchestrator` interface
- [x] 10.2 Implement `RunScan()` method to coordinate scanners concurrently using goroutines
- [x] 10.3 Implement scan lifecycle management: create record, update status, handle completion
- [x] 10.4 Implement timeout handling: cancel scan context after configured timeout
- [x] 10.5 Implement finding deduplication: call FindingsCollector after scanners complete
- [x] 10.6 Implement finding enrichment: call FindingsEnricher before saving
- [x] 10.7 Implement WebSocket progress updates for REST API mode
- [x] 10.8 Implement configurable worker pool for concurrent file processing
- [x] 10.9 Implement scan cancellation via context cancellation
- [x] 10.10 Implement error handling: log scanner errors, continue with other scanners

## 11. CLI Implementation (Cobra)

- [x] 11.1 Implement root command in `cmd/secscan/root.go` with global flags (--mongo-uri, --verbose, etc.)
- [x] 11.2 Implement `scan` command in `cmd/secscan/scan.go` with --frontend, --backend, --database, --profile flags
- [x] 11.3 Implement `findings list` command to display findings from latest scan
- [x] 11.4 Implement `findings get` and `findings update` commands
- [x] 11.5 Implement `report generate` command with --format and --output flags
- [x] 11.6 Implement `report diff` command to compare two scans
- [x] 11.7 Implement `rules list`, `rules enable/disable`, `rules import` commands
- [x] 11.8 Implement `config init`, `config show`, `config set` commands
- [x] 11.9 Implement `history` and `trends` commands
- [x] 11.10 Implement `serve` command to start REST API server

## 12. REST API Implementation (Chi)

- [x] 12.1 Implement HTTP server setup in `internal/api/server.go` with chi router
- [x] 12.2 Define all routes in `internal/api/router.go` (scans, findings, rules, dashboard)
- [x] 12.3 Implement scan handlers: POST /scans, GET /scans, GET /scans/:id, DELETE /scans/:id
- [x] 12.4 Implement scan control handlers: POST /scans/:id/cancel, GET /scans/:id/findings, GET /scans/:id/report
- [x] 12.5 Implement findings handlers: GET /findings, GET /findings/:id, PUT /findings/:id, GET /findings/stats
- [x] 12.6 Implement rules handlers: GET /rules, GET /rules/:id, PUT /rules/:id, POST /rules/import
- [x] 12.7 Implement dashboard handlers: GET /dashboard/summary, /trends, /top-rules
- [x] 12.8 Implement auth handlers: POST /auth/login, POST /auth/refresh
- [x] 12.9 Implement health check endpoint: GET /health
- [x] 12.10 Implement compare scans endpoint: GET /scans/compare

## 13. API Middleware

- [x] 13.1 Implement JWT auth middleware in `internal/api/middleware/auth.go`
- [x] 13.2 Implement rate limiting middleware in `internal/api/middleware/ratelimit.go`
- [x] 13.3 Implement CORS middleware in `internal/api/middleware/cors.go`
- [x] 13.4 Implement request logging middleware in `internal/api/middleware/logging.go`
- [x] 13.5 Implement error response formatting in consistent JSON structure

## 14. WebSocket for Real-Time Progress

- [x] 14.1 Implement WebSocket upgrade in `internal/api/ws/progress.go`
- [x] 14.2 Implement progress frame structure (progress, finding, scanner_complete, complete)
- [x] 14.3 Integrate WebSocket progress updates with Orchestrator
- [x] 14.4 Handle WebSocket client disconnect gracefully

## 15. Report Generation

- [x] 15.1 Implement JSON report generator in `internal/report/json.go`
- [x] 15.2 Implement HTML report generator in `internal/report/html.go` with Go template
- [x] 15.3 Create `report.html.tmpl` template with severity badges and filtering UI
- [x] 15.4 Implement SARIF report generator in `internal/report/sarif.go` (SARIF 2.1.0 format)
- [x] 15.5 Map SecScan severity levels to SARIF result levels correctly
- [x] 15.6 Include rule information in SARIF output (id, shortDescription, help URI)

## 16. Built-in Rules (YAML)

- [x] 16.1 Create frontend rules: `rules/frontend/xss.yaml` (FE-001 to FE-010)
- [x] 16.2 Create frontend rules: `rules/frontend/secrets.yaml` (API keys, AWS credentials)
- [x] 16.3 Create frontend rules: `rules/frontend/insecure_patterns.yaml` (eval, prototype pollution)
- [x] 16.4 Create backend rules: `rules/backend/injection.yaml` (BE-001 to BE-003)
- [x] 16.5 Create backend rules: `rules/backend/crypto.yaml` (BE-004, BE-006)
- [x] 16.6 Create backend rules: `rules/backend/tls.yaml` (BE-005, BE-007, BE-008)
- [x] 16.7 Create database rules: `rules/database/auth.yaml` (DB-001 to DB-003)
- [x] 16.8 Create database rules: `rules/database/network.yaml` (DB-005, DB-006, DB-009)
- [x] 16.9 Create database rules: `rules/database/encryption.yaml` (DB-004, DB-008, DB-010 to DB-012)

## 17. Testing

- [x] 17.1 Write unit tests for store layer (scans, findings, rules) with mock MongoDB
- [x] 17.2 Write unit tests for rule engine: YAML loading, pattern matching (ast_match, regex, config_check)
- [x] 17.3 Write unit tests for frontend scanner with fixture files containing known vulnerabilities
- [x] 17.4 Write unit tests for backend scanner with Go test files containing known vulnerabilities
- [x] 17.5 Write unit tests for database scanner with mock MongoDB responses
- [x] 17.6 Write unit tests for orchestrator: concurrent execution, timeout, cancellation
- [ ] 17.7 Write unit tests for CLI commands with test cobra instances
- [ ] 17.8 Write integration tests for REST API endpoints with httptest
- [ ] 17.9 Write end-to-end test: scan a test project and verify findings
- [ ] 17.10 Achieve > 80% test coverage with `go test -race -cover ./...`

## 18. CI/CD and Documentation

- [x] 18.1 Create GitHub Actions workflow for security scanning (`.github/workflows/security-scan.yml`)
- [x] 18.2 Create Dockerfile for containerized deployment
- [x] 18.3 Create `README.md` with installation, usage, and examples
- [ ] 18.4 Document CLI commands and flags in README
- [ ] 18.5 Document REST API endpoints with example requests/responses
- [ ] 18.6 Document rule YAML format and how to create custom rules
- [ ] 18.7 Add `CONTRIBUTING.md` for open-source contributions
- [ ] 18.8 Create example `.secscan.yaml` configuration file

## 19. Final Verification

- [ ] 19.1 Run `go build` and verify binary compiles for current platform
- [ ] 19.2 Run `secscan scan --path ./test-project` and verify scan completes
- [ ] 19.3 Run `secscan serve` and test REST API endpoints with curl
- [ ] 19.4 Generate HTML report and verify it renders correctly in browser
- [ ] 19.5 Generate SARIF report and upload to GitHub Code Scanning to verify format
- [ ] 19.6 Run `go test ./... -race -cover` and verify > 80% coverage
- [ ] 19.7 Test against real-world open source Go + JS projects and compare findings
- [ ] 19.8 Verify all 42 detection rules (FE-001 to FE-010, BE-001 to BE-012, DB-001 to DB-012) work correctly
