## ADDED Requirements

### Requirement: Detect SQL/NoSQL injection in Go code
The backend scanner SHALL detect potential SQL injection and NoSQL injection vulnerabilities in Go source code caused by string concatenation or unsanitized user input in database queries.

#### Scenario: Detect string concatenation in MongoDB query
- **WHEN** the scanner encounters `collection.Find(ctx, bson.M{"user": userInput})` where `userInput` is unsanitized
- **THEN** the scanner SHALL report a finding with rule_id `BE-001`, severity `critical`, and category `injection`

#### Scenario: Detect SQL injection with fmt.Sprintf
- **WHEN** the scanner encounters `db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userInput))`
- **THEN** the scanner SHALL report a finding with rule_id `BE-001`, severity `critical`, and category `injection`

### Requirement: Detect command injection in Go code
The backend scanner SHALL detect command injection vulnerabilities where user-controlled input is passed to `exec.Command` or similar functions without validation.

#### Scenario: Detect exec.Command with user input
- **WHEN** the scanner encounters `exec.Command("ls", userProvidedArg).Run()`
- **THEN** the scanner SHALL report a finding with rule_id `BE-002`, severity `high`, and category `command-injection`

### Requirement: Detect path traversal in Go code
The backend scanner SHALL detect path traversal vulnerabilities where user input is used in file operations without proper sanitization.

#### Scenario: Detect unsanitized filepath.Join
- **WHEN** the scanner encounters `os.Open(filepath.Join("/uploads", userFilename))` without input validation
- **THEN** the scanner SHALL report a finding with rule_id `BE-003`, severity `high`, and category `path-traversal`

### Requirement: Detect insecure cryptographic practices
The backend scanner SHALL detect usage of insecure cryptographic algorithms (MD5, SHA1) and weak key sizes in Go code.

#### Scenario: Detect MD5 for password hashing
- **WHEN** the scanner encounters `md5.Sum([]byte(password))` used for password hashing
- **THEN** the scanner SHALL report a finding with rule_id `BE-004`, severity `high`, and category `crypto`

#### Scenario: Detect weak RSA key size
- **WHEN** the scanner encounters `rsa.GenerateKey(rand.Reader, 1024)`
- **THEN** the scanner SHALL report a finding with rule_id `BE-004`, severity `medium`, and category `crypto`

### Requirement: Detect hardcoded credentials in Go code
The backend scanner SHALL detect hardcoded passwords, API keys, tokens, and other credentials in Go source code and configuration files.

#### Scenario: Detect hardcoded password in Go code
- **WHEN** the scanner encounters `const password = "supersecret123"` in Go source
- **THEN** the scanner SHALL report a finding with rule_id `BE-005`, severity `critical`, and category `secret`

#### Scenario: Detect credentials in .env file
- **WHEN** the scanner encounters a `.env` file with `DB_PASSWORD=secret123`
- **THEN** the scanner SHALL report a finding with rule_id `BE-005`, severity `high`, and category `secret`

### Requirement: Detect insecure TLS configuration
The backend scanner SHALL detect insecure TLS configurations in Go code, including `InsecureSkipVerify: true` and TLS versions below 1.2.

#### Scenario: Detect InsecureSkipVerify
- **WHEN** the scanner encounters `tls.Config{InsecureSkipVerify: true}`
- **THEN** the scanner SHALL report a finding with rule_id `BE-006`, severity `high`, and category `tls`

#### Scenario: Detect TLS version below 1.2
- **WHEN** the scanner encounters `tls.Config{MinVersion: tls.VersionTLS10}`
- **THEN** the scanner SHALL report a finding with rule_id `BE-006`, severity `medium`, and category `tls`

### Requirement: Detect error exposure in HTTP responses
The backend scanner SHALL detect cases where internal error details (stack traces, internal errors) are returned to clients in HTTP responses.

#### Scenario: Detect stack trace in HTTP response
- **WHEN** the scanner encounters `fmt.Fprintf(w, "%v", err)` where `err` is an internal error
- **THEN** the scanner SHALL report a finding with rule_id `BE-007`, severity `medium`, and category `error-exposure`

### Requirement: Detect missing authentication checks
The backend scanner SHALL detect HTTP handlers that lack authentication middleware or authorization checks.

#### Scenario: Detect unprotected HTTP handler
- **WHEN** the scanner encounters an HTTP handler registered without auth middleware
- **THEN** the scanner SHALL report a finding with rule_id `BE-008`, severity `high`, and category `auth-missing`

### Requirement: Detect race conditions in Go code
The backend scanner SHALL detect potential race conditions in Go code where shared state is accessed without proper synchronization (mutex, channels).

#### Scenario: Detect unsynchronized map access
- **WHEN** the scanner encounters concurrent writes to a `map` without `sync.Mutex` or `sync.RWMutex`
- **THEN** the scanner SHALL report a finding with rule_id `BE-009`, severity `medium`, and category `race-condition`

### Requirement: Detect dependency vulnerabilities in Go modules
The backend scanner SHALL identify Go dependencies with known vulnerabilities by parsing `go.mod` and `go.sum` and checking against Go vulnerability database.

#### Scenario: Detect vulnerable Go module
- **WHEN** the scanner parses `go.mod` and finds a dependency with a known CVE (e.g., `github.com/gin-gonic/gin@v1.7.0` with CVE-2023-xxxx)
- **THEN** the scanner SHALL report a finding with rule_id `BE-010`, severity based on CVE score, and category `dependency`

### Requirement: Detect SSRF vulnerabilities in Go code
The backend scanner SHALL detect Server-Side Request Forgery (SSRF) vulnerabilities where user-controlled URLs are passed to HTTP client requests without validation.

#### Scenario: Detect unvalidated URL in http.Get
- **WHEN** the scanner encounters `http.Get(userProvidedURL)` without URL validation
- **THEN** the scanner SHALL report a finding with rule_id `BE-011`, severity `high`, and category `ssrf`

### Requirement: Detect insecure deserialization in Go code
The backend scanner SHALL detect insecure deserialization patterns where untrusted data is deserialized without validation.

#### Scenario: Detect encoding/gob deserialization of untrusted data
- **WHEN** the scanner encounters `gob.NewDecoder(r).Decode(&data)` where `r` is from untrusted source
- **THEN** the scanner SHALL report a finding with rule_id `BE-012`, severity `medium`, and category `deserialization`

### Requirement: Backend scanner uses Go AST parsing
The backend scanner SHALL use Go's standard `go/parser` and `go/ast` packages to parse Go source code into AST for analysis.

#### Scenario: Parse valid Go file with go/ast
- **WHEN** the scanner processes a valid `.go` file
- **THEN** the scanner SHALL successfully parse the file into an AST using `go/parser` and traverse nodes for rule evaluation

#### Scenario: Handle Go parsing errors gracefully
- **WHEN** the scanner encounters a Go file with syntax errors
- **THEN** the scanner SHALL log a warning, skip the file, and continue scanning other files

### Requirement: Backend scanner performs call graph analysis
The backend scanner SHALL perform basic call graph analysis to trace data flow from HTTP handlers to dangerous operations (e.g., database queries, command execution).

#### Scenario: Trace user input from HTTP handler to database query
- **WHEN** the scanner encounters an HTTP handler that passes `r.URL.Query().Get("id")` to a database query function
- **THEN** the scanner SHALL trace the data flow and report a finding if the input reaches a dangerous sink without sanitization
