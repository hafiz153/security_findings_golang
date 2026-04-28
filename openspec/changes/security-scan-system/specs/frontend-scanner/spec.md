## ADDED Requirements

### Requirement: Detect XSS vulnerabilities in frontend code
The frontend scanner SHALL detect Cross-Site Scripting (XSS) vulnerabilities caused by unsafe assignment to `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, and similar sinks without proper sanitization.

#### Scenario: Detect innerHTML XSS in JavaScript
- **WHEN** the scanner encounters a JavaScript file with `element.innerHTML = userInput`
- **THEN** the scanner SHALL report a finding with rule_id `FE-001`, severity `high`, and category `xss`

#### Scenario: Detect React dangerouslySetInnerHTML
- **WHEN** the scanner encounters JSX with `<div dangerouslySetInnerHTML={{__html: userInput}}>`
- **THEN** the scanner SHALL report a finding with rule_id `FE-001`, severity `high`, and category `xss`

#### Scenario: Safe innerHTML usage with sanitization
- **WHEN** the scanner encounters `element.innerHTML = DOMPurify.sanitize(userInput)`
- **THEN** the scanner SHALL NOT report a finding (sanitization detected)

### Requirement: Detect insecure dependencies in frontend projects
The frontend scanner SHALL identify frontend dependencies with known vulnerabilities by parsing `package.json` and lock files and checking against vulnerability advisory databases.

#### Scenario: Detect vulnerable npm package
- **WHEN** the scanner parses `package.json` and finds a dependency with a known CVE (e.g., `lodash@4.17.15` with prototype pollution CVE)
- **THEN** the scanner SHALL report a finding with rule_id `FE-002`, severity based on CVE score, and category `dependency`

#### Scenario: Parse yarn.lock for vulnerabilities
- **WHEN** the scanner encounters a `yarn.lock` file and finds vulnerable package versions
- **THEN** the scanner SHALL report findings for each vulnerable dependency found

### Requirement: Detect hardcoded secrets in frontend source
The frontend scanner SHALL detect hardcoded API keys, tokens, passwords, and other secrets in frontend source code using regex patterns and entropy analysis.

#### Scenario: Detect hardcoded API key
- **WHEN** the scanner encounters a JavaScript file with `const API_KEY = "sk_live_1234567890abcdef"`
- **THEN** the scanner SHALL report a finding with rule_id `FE-003`, severity `critical`, and category `secret`

#### Scenario: Detect hardcoded AWS credentials
- **WHEN** the scanner encounters `const accessKeyId = "AKIAIOSFODNN7EXAMPLE"` in source code
- **THEN** the scanner SHALL report a finding with rule_id `FE-003`, severity `critical`, and category `secret`

### Requirement: Detect insecure communication in frontend code
The frontend scanner SHALL detect usage of insecure communication protocols (HTTP URLs, missing CSP headers) in frontend code and HTML files.

#### Scenario: Detect HTTP URL in JavaScript
- **WHEN** the scanner encounters `fetch("http://api.example.com/data")` in source code
- **THEN** the scanner SHALL report a finding with rule_id `FE-004`, severity `medium`, and category `insecure-communication`

#### Scenario: Detect missing CSP meta tag in HTML
- **WHEN** the scanner encounters an HTML file without a Content-Security-Policy meta tag or header
- **THEN** the scanner SHALL report a finding with rule_id `FE-010`, severity `medium`, and category `missing-headers`

### Requirement: Detect insecure client-side storage
The frontend scanner SHALL detect sensitive data stored in `localStorage`, `sessionStorage`, or cookies without proper security flags.

#### Scenario: Detect sensitive data in localStorage
- **WHEN** the scanner encounters `localStorage.setItem("password", userPassword)` in source code
- **THEN** the scanner SHALL report a finding with rule_id `FE-005`, severity `high`, and category `storage`

### Requirement: Detect eval usage in frontend code
The frontend scanner SHALL detect usage of `eval()`, `new Function()`, and `setTimeout()`/`setInterval()` with string arguments, which can lead to code injection.

#### Scenario: Detect eval() usage
- **WHEN** the scanner encounters `eval(userInput)` in JavaScript code
- **THEN** the scanner SHALL report a finding with rule_id `FE-006`, severity `high`, and category `eval-usage`

#### Scenario: Detect setTimeout with string argument
- **WHEN** the scanner encounters `setTimeout("alert('xss')", 1000)` in source code
- **THEN** the scanner SHALL report a finding with rule_id `FE-006`, severity `medium`, and category `eval-usage`

### Requirement: Detect prototype pollution vulnerabilities
The frontend scanner SHALL detect patterns that may lead to prototype pollution, such as unsafe deep merge operations or direct `__proto__` access.

#### Scenario: Detect unsafe deep merge
- **WHEN** the scanner encounters a deep merge function that doesn't check for `__proto__` or `constructor.prototype`
- **THEN** the scanner SHALL report a finding with rule_id `FE-007`, severity `medium`, and category `prototype-pollution`

### Requirement: Detect open redirects in frontend code
The frontend scanner SHALL detect unvalidated `window.location` assignments from user-controlled input that could lead to open redirects.

#### Scenario: Detect unvalidated window.location assignment
- **WHEN** the scanner encounters `window.location.href = userProvidedURL` without validation
- **THEN** the scanner SHALL report a finding with rule_id `FE-008`, severity `medium`, and category `open-redirect`

### Requirement: Detect insecure iframe usage
The frontend scanner SHALL detect iframes missing `sandbox` attribute or with overly permissive `allow` attributes.

#### Scenario: Detect iframe without sandbox
- **WHEN** the scanner encounters `<iframe src="https://example.com"></iframe>` without a `sandbox` attribute
- **THEN** the scanner SHALL report a finding with rule_id `FE-009`, severity `low`, and category `insecure-iframe`

### Requirement: Frontend scanner file discovery
The frontend scanner SHALL discover and scan files with extensions `.js`, `.ts`, `.jsx`, `.tsx`, `.html`, `.vue`, `.svelte` while respecting exclude patterns from configuration.

#### Scenario: Scan only supported file types
- **WHEN** the scanner is configured to scan a directory with `.js`, `.ts`, `.html`, `.css`, and `.png` files
- **THEN** the scanner SHALL only process `.js`, `.ts`, `.jsx`, `.tsx`, `.html`, `.vue`, `.svelte` files and skip `.css` and `.png` files

#### Scenario: Respect exclude patterns
- **WHEN** the scanner is configured with exclude pattern `node_modules/**`
- **THEN** the scanner SHALL skip all files under `node_modules/` directory

### Requirement: Frontend scanner uses Tree-sitter for AST parsing
The frontend scanner SHALL use Tree-sitter via `go-tree-sitter` to parse JavaScript and TypeScript files into AST for accurate pattern matching.

#### Scenario: Parse valid JavaScript file with Tree-sitter
- **WHEN** the scanner processes a valid `.js` file
- **THEN** the scanner SHALL successfully parse the file into an AST using Tree-sitter and extract nodes for rule evaluation

#### Scenario: Handle Tree-sitter parsing errors gracefully
- **WHEN** the scanner encounters a JavaScript file with syntax errors
- **THEN** the scanner SHALL log a warning, skip the file, and continue scanning other files
