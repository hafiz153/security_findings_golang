## Context

SecScan addresses the need for a unified, developer-friendly security scanning tool that can detect vulnerabilities across frontend, backend, and database layers in modern applications. Currently, development teams often rely on disparate tools for different layers (e.g., ESLint plugins for frontend, gosec for Go, manual MongoDB audits), leading to fragmented security reporting and missed cross-layer vulnerabilities.

The system is designed as a CLI-first tool with optional REST API, targeting Go developers who want fast, accurate security scanning with minimal setup. The tool produces machine-readable output (JSON, SARIF) for CI/CD integration while also providing human-readable HTML reports.

**Current State**: Greenfield project with no existing code. The proposal defines a comprehensive specification.

**Constraints**:
- Must be implementable in Go 1.22+ with standard libraries where possible
- Single binary distribution (minimal external runtime dependencies)
- Must support Windows, macOS, and Linux
- MongoDB 7.x as the only external service dependency
- Cross-compilation must work (CGo consideration for tree-sitter)

**Stakeholders**:
- Developers (primary users via CLI)
- Security teams (consumers of reports and API)
- DevOps teams (CI/CD integration users)

---

## Goals / Non-Goals

**Goals:**
- Provide accurate static analysis for JavaScript/TypeScript and Go source code
- Detect common vulnerability patterns across frontend, backend, and database layers
- Store scan results in MongoDB for historical tracking and trend analysis
- Support extensible rule definitions via YAML for easy customization
- Output reports in JSON, HTML, and SARIF formats
- Enable CI/CD integration via GitHub Actions (SARIF upload)
- Provide real-time scan progress via WebSocket when using REST API

**Non-Goals:**
- Dynamic/application runtime security testing (DAST)
- Container or infrastructure scanning (Docker, Kubernetes)
- Runtime protection or WAF capabilities
- Multi-tenant SaaS platform (single-tenant deployment only)
- Real-time file watching or IDE plugins (initially)
- Language support beyond Go and JavaScript/TypeScript (Python, Java, etc. deferred)

---

## Decisions

### 1. Scanner Architecture: Interface-Based Plugin Design

**Decision**: Define a `Scanner` interface that all scanner modules implement, with the `Orchestrator` coordinating concurrent execution.

**Rationale**:
- Clean separation of concerns between scanner domains
- Easy to add new scanners (e.g., Python scanner) without modifying orchestrator
- Enables testing each scanner in isolation with mock implementations
- Alternatives considered: Monolithic scanner with switch/case per language → rejected due to poor maintainability

### 2. Frontend Parsing: Tree-sitter vs Pure Go Regex

**Decision**: Use Tree-sitter via `go-tree-sitter` for JavaScript/TypeScript AST parsing.

**Rationale**:
- Tree-sitter provides accurate, fast AST parsing for JS/TS with support for modern syntax
- AST-based detection is more accurate than regex (fewer false positives)
- Supports multiple JS frameworks and syntax variations
- Alternatives considered:
  - Pure Go regex approach → Rejected: high false positive rate, cannot handle nested structures
  - `go/ast` equivalent for JS → Does not exist in pure Go
  - Babel/ESLint as external process → Rejected: adds Node.js dependency

**Trade-off**: Requires CGo for compilation, complicating cross-compilation. Mitigation: provide pre-built binaries for common platforms.

### 3. Backend Parsing: Go Standard Library `go/ast`

**Decision**: Use Go's standard `go/ast` and `go/parser` packages for backend scanning.

**Rationale**:
- No external dependencies required
- Fully understands Go syntax and semantics
- Fast parsing, well-documented
- CGo not required (unlike Tree-sitter)
- Alternatives considered: `golangci-lint` internals → heavier dependency, overkill for single-purpose scanner

### 4. Database Scanning: Live Connection + Static Analysis

**Decision**: Support both live MongoDB connection audits and static analysis of Go code for NoSQL injection.

**Rationale**:
- Live connection provides accurate configuration state (auth enabled, TLS, roles)
- Static analysis catches NoSQL injection vulnerabilities in source code
- Covers both "infrastructure" and "code" aspects of database security
- Alternatives considered: Live-only → misses code vulnerabilities; Static-only → misses runtime misconfigurations

**Open Question**: Requires MongoDB credentials for live scanning. May need Vault integration or secure credential handling.

### 5. Rule Engine: YAML with Multi-Pattern Support

**Decision**: Define rules in YAML with support for `ast_match`, `regex`, `config_check`, `live_query`, and `dependency` pattern types.

**Rationale**:
- YAML is human-readable and widely adopted for security rules (Semgrep, OWASP ZAP)
- Multiple pattern types accommodate different scanning needs
- Rules can be loaded dynamically without recompiling
- Alternatives considered:
  - Hardcoded rules in Go → inflexible, requires recompilation for rule updates
  - JSON rules → less readable than YAML

### 6. Persistence: MongoDB with BSON Documents

**Decision**: Use MongoDB 7.x with `go.mongodb.org/mongo-driver/v2` for all persistence needs.

**Rationale**:
- Flexible schema accommodates varied finding structures across scanners
- Native support for JSON-like documents matches report output format
- Indexing capabilities support efficient queries on severity, scanner, status
- Built-in TTL and aggregation for trends dashboard
- Alternatives considered:
  - SQLite → schema rigidity, less suitable for JSON-like data
  - PostgreSQL with JSONB → heavier setup, team preference for MongoDB

### 7. CLI Framework: Cobra + Viper

**Decision**: Use `cobra` for CLI commands and `viper` for configuration management.

**Rationale**:
- Cobra is the de facto standard for Go CLIs (used by kubectl, docker, hugo)
- Viper provides seamless config file, env var, and flag merging
- Both are well-documented and widely adopted
- Alternatives considered: `urfave/cli` → less feature-rich for complex subcommands

### 8. REST API: Chi Router with Standard `net/http`

**Decision**: Use `chi` as a lightweight HTTP router with Go's standard `net/http`.

**Rationale**:
- Chi is minimal, fast, and compatible with standard `net/http` interfaces
- Middleware ecosystem (CORS, logging) available
- Not a full framework (avoiding bloat like Gin or Echo)
- Alternatives considered: `gin` → heavier, `fiber` → non-standard `net/http` compatibility

### 9. Reporting: Multiple Output Formats via Interface

**Decision**: Define a `ReportGenerator` interface with implementations for JSON, HTML, and SARIF.

**Rationale**:
- SARIF is required for GitHub Code Scanning integration
- HTML provides human-readable reports for local review
- JSON enables programmatic consumption and CI/CD pipelines
- Easy to add new formats (e.g., PDF, CSV) via new interface implementations

### 10. Authentication (API): JWT with Configurable Secret

**Decision**: Use JWT tokens via `golang-jwt/jwt/v5` for API authentication, with secret loaded from env var or config.

**Rationale**:
- Stateless authentication suitable for REST API
- JWT is widely understood and has good library support
- Secret can be loaded from env var `${SECSCAN_JWT_SECRET}` for security
- Alternatives considered: Session-based auth → requires server-side state; API keys → less standards-compliant

---

## Risks / Trade-offs

### Risk: CGo Dependency for Tree-sitter
**Risk**: Using `go-tree-sitter` requires CGo, which complicates cross-compilation and may fail on systems without a C compiler.
**Mitigation**: 
- Provide pre-built binaries for common platforms (Linux x86_64, macOS arm64/x64, Windows x64)
- Document CGo requirements for users building from source
- Consider fallback regex-based scanning if Tree-sitter unavailable (future enhancement)

### Risk: False Positive Rate
**Risk**: Static analysis may produce false positives, especially for XSS and injection detection.
**Mitigation**: 
- Target < 15% false positive rate with default rules
- Implement confidence scoring (high/medium/low)
- Allow users to mark findings as `false_positive` or `accepted_risk`
- Provide remediation guidance to help users validate findings

### Risk: MongoDB Dependency for Tool Usage
**Risk**: Users must have MongoDB running to use the tool (for storing findings).
**Mitigation**: 
- Support `--no-store` flag for CLI usage without MongoDB (stdout only)
- Provide Docker Compose setup for easy local MongoDB
- Document MongoDB installation for all platforms

### Risk: Advisory Database Availability
**Risk**: Dependency vulnerability lookups require external advisory APIs (OSV.dev, vuln.go.dev) which may be unavailable.
**Mitigation**: 
- Cache advisory data locally when available
- Graceful degradation: skip dependency checks if API unavailable, warn user
- Support offline mode with bundled advisory data (quarterly updates)

### Risk: Performance on Large Codebases
**Risk**: Scanning 100K+ LOC projects may exceed the 60-second target.
**Mitigation**: 
- Use worker pools for concurrent file processing
- Stream results to MongoDB rather than holding all in memory
- Configurable `max_concurrent_files` to control resource usage
- Profile and optimize hot paths (AST parsing, rule matching)

### Risk: Rule Quality and Coverage
**Risk**: Built-in rules may not cover all vulnerability patterns or may have inaccurate patterns.
**Mitigation**: 
- Start with high-impact, well-defined rules (OWASP Top 10)
- Allow users to import custom rules via `secscan rules import`
- Open-source the rules for community contributions
- Regularly update rules based on new CVE patterns

### Trade-off: Live Database Scanning vs Static-Only
**Decision**: Support both live and static database scanning.
**Trade-off**: Live scanning provides deeper insights but requires credentials and network access to MongoDB instances. Static-only is safer but misses runtime misconfigurations.
**Mitigation**: Make live scanning opt-in via `--database-check-live` flag, default to static analysis only.

---

## Migration Plan

As this is a greenfield project, no migration is required. However, the following deployment steps are recommended:

### Initial Deployment Steps
1. **Build binary**: `make build` (compiles for current platform) or `make build-all` (cross-compiles for all platforms)
2. **MongoDB setup**: Install MongoDB 7.x locally or via Docker: `docker run -d -p 27017:27017 mongo:7`
3. **Initialize config**: Run `secscan config init` to create `.secscan.yaml` in project directory
4. **Verify connection**: Run `secscan scan --path . --dry-run` to test MongoDB connectivity without storing results
5. **First scan**: Run `secscan scan --path ./myproject` to perform a full scan

### Rollback Strategy
Since this is a read-only scanning tool:
- No changes are made to the target codebase (read-only file access)
- MongoDB stores findings separately; uninstalling the tool does not affect the codebase
- To remove all data: `secscan config show` to find MongoDB URI, then drop the `secscan` database

### Future Migration Considerations
- **Rule format changes**: Version the YAML rule schema; provide migration tool for custom rules
- **MongoDB schema changes**: Use `migrations.go` with versioned schema updates
- **Config file changes**: Viper supports deprecated keys with warnings

---

## Open Questions

### 1. Live Database Scanning Permissions
**Question**: Should the tool require direct MongoDB credentials for live audits, or should it only analyze config files and query code statically?

**Considerations**:
- Live scanning provides deeper insights (actual auth settings, user roles, TLS config)
- Requires `clusterAdmin` or similar privileges on target MongoDB
- Credential handling needs to be secure (not logged, not stored in config in plaintext)

**Recommendation**: Make live scanning opt-in with a flag. When enabled, document required privileges and secure credential passing (env vars, not config files).

### 2. Advisory Database Source
**Question**: For dependency vulnerability lookups, which advisory database should we use?

**Options**:
- **Go**: `vuln.go.dev` (official Go vulnerability database) - **Recommended**
- **JS**: OSV.dev (unified, supports multiple ecosystems) - **Recommended**
- Alternative: GitHub Advisory Database, npm audit API

**Recommendation**: Use OSV.dev as a unified source for both Go and JS dependencies. It aggregates from multiple sources and has a clean API.

### 3. Tree-sitter CGo Dependency
**Question**: Using Tree-sitter for JS/TS parsing requires CGo. Should we accept this dependency or use a pure-Go alternative?

**Options**:
1. **Accept CGo** (recommended) - accurate parsing, well-maintained Tree-sitter, provide pre-built binaries
2. **Pure-Go regex/pattern approach** - simpler build, but higher false positive rate, less accurate
3. **Call external Node.js tools** (eslint, etc.) - adds Node.js dependency, not self-contained

**Recommendation**: Option 1 - Accept CGo dependency. The accuracy benefits outweigh the build complexity. Provide clear documentation and pre-built binaries.

### 4. WebSocket for CLI
**Question**: Should the CLI also support WebSocket progress updates (currently only REST API)?

**Consideration**: CLI users may want real-time progress for long scans.

**Recommendation**: Implement a simple progress bar in CLI using callbacks from the orchestrator, without requiring WebSocket. WebSocket is only needed for REST API clients.

---

## Success Criteria

The design will be considered successfully implemented when:

1. All three scanner modules (frontend, backend, database) implement the `Scanner` interface
2. Rule engine can load and evaluate YAML rules of all defined types (`ast_match`, `regex`, `config_check`, `live_query`, `dependency`)
3. MongoDB persistence layer supports all required collections with proper indexes
4. CLI commands work as specified with `cobra`
5. REST API provides all specified endpoints with JWT auth middleware
6. Reports generate correctly in JSON, HTML, and SARIF formats
7. Unit test coverage > 80% for all packages
8. End-to-end test scans a test project with known vulnerabilities and detects them accurately
