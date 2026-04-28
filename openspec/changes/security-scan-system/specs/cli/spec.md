## ADDED Requirements

### Requirement: CLI scan command runs security scan
The CLI SHALL provide a `scan` command that runs security scans on a target directory or MongoDB instance.

#### Scenario: Run full scan on current directory
- **WHEN** user runs `secscan scan --path ./myproject`
- **THEN** the CLI SHALL trigger a scan with all enabled scanners (frontend, backend, database) and output results

#### Scenario: Run frontend-only scan
- **WHEN** user runs `secscan scan --frontend --path ./myproject`
- **THEN** the CLI SHALL run only the frontend scanner and skip backend and database scanners

#### Scenario: Run with custom profile
- **WHEN** user runs `secscan scan --profile strict --path ./myproject`
- **THEN** the CLI SHALL use the "strict" scan profile with stricter rules and lower severity threshold

### Requirement: CLI findings command lists findings
The CLI SHALL provide commands to list, view, and update findings from completed scans.

#### Scenario: List findings from latest scan
- **WHEN** user runs `secscan findings list`
- **THEN** the CLI SHALL display findings from the most recent scan, filtered by default settings

#### Scenario: List findings with severity filter
- **WHEN** user runs `secscan findings list --severity high,critical`
- **THEN** the CLI SHALL display only findings with severity `high` or `critical`

#### Scenario: Get specific finding details
- **WHEN** user runs `secscan findings get <finding-id>`
- **THEN** the CLI SHALL display full details of the specified finding including description, location, and remediation

#### Scenario: Update finding status
- **WHEN** user runs `secscan findings update <finding-id> --status false_positive`
- **THEN** the CLI SHALL update the finding's status to `false_positive` in the MongoDB store

### Requirement: CLI report command generates reports
The CLI SHALL provide a `report` command to generate reports from scan results in various formats.

#### Scenario: Generate HTML report
- **WHEN** user runs `secscan report generate --format html --output report.html`
- **THEN** the CLI SHALL generate an HTML report from the latest scan and save to `report.html`

#### Scenario: Generate SARIF report for GitHub
- **WHEN** user runs `secscan report generate --format sarif`
- **THEN** the CLI SHALL generate a SARIF-formatted report suitable for GitHub Code Scanning upload

#### Scenario: Compare two scans
- **WHEN** user runs `secscan report diff <scan-id-1> <scan-id-2>`
- **THEN** the CLI SHALL generate a diff report showing new, fixed, and persistent findings between the two scans

### Requirement: CLI rules command manages rules
The CLI SHALL provide commands to list, enable, disable, and import scanning rules.

#### Scenario: List all rules
- **WHEN** user runs `secscan rules list`
- **THEN** the CLI SHALL display all available rules with their status (enabled/disabled) and severity

#### Scenario: Enable a rule
- **WHEN** user runs `secscan rules enable FE-001`
- **THEN** the CLI SHALL enable rule `FE-001` in the MongoDB store

#### Scenario: Import custom rules
- **WHEN** user runs `secscan rules import ./custom-rules/`
- **THEN** the CLI SHALL load all YAML rule files from the directory and import them into the MongoDB store

### Requirement: CLI config command manages configuration
The CLI SHALL provide commands to initialize, view, and modify configuration.

#### Scenario: Initialize config file
- **WHEN** user runs `secscan config init`
- **THEN** the CLI SHALL create a `.secscan.yaml` file in the current directory with default values

#### Scenario: Show active configuration
- **WHEN** user runs `secscan config show`
- **THEN** the CLI SHALL display the merged configuration from config file, environment variables, and flags

#### Scenario: Set config value
- **WHEN** user runs `secscan config set mongo.uri mongodb://prod:27017`
- **THEN** the CLI SHALL update the `.secscan.yaml` file with the new MongoDB URI

### Requirement: CLI history command shows scan history
The CLI SHALL provide commands to view scan history and vulnerability trends.

#### Scenario: Show scan history
- **WHEN** user runs `secscan history --limit 10`
- **THEN** the CLI SHALL display the last 10 scans with their status, findings count, and duration

#### Scenario: Show vulnerability trends
- **WHEN** user runs `secscan trends`
- **THEN** the CLI SHALL display a trend chart or summary showing findings over time by severity

### Requirement: CLI serve command starts REST API server
The CLI SHALL provide a `serve` command to start the REST API server for dashboard and tool integration.

#### Scenario: Start server on default port
- **WHEN** user runs `secscan serve`
- **THEN** the CLI SHALL start the REST API server on port 8080

#### Scenario: Start server with custom port and auth
- **WHEN** user runs `secscan serve --port 9090 --auth-enabled`
- **THEN** the CLI SHALL start the REST API server on port 9090 with JWT authentication enabled

### Requirement: CLI supports global flags
The CLI SHALL support global flags for MongoDB connection, output verbosity, and timeout.

#### Scenario: Use custom MongoDB URI
- **WHEN** user runs `secscan --mongo-uri mongodb://remote:27017 scan`
- **THEN** the CLI SHALL use the specified MongoDB URI instead of the default

#### Scenario: Run with verbose output
- **WHEN** user runs `secscan --verbose scan`
- **THEN** the CLI SHALL output detailed debug information during the scan

#### Scenario: Set scan timeout
- **WHEN** user runs `secscan --timeout 5m scan`
- **THEN** the CLI SHALL terminate the scan if it exceeds 5 minutes

### Requirement: CLI built with cobra and viper
The CLI SHALL be built using `cobra` for commands and `viper` for configuration management.

#### Scenario: Cobra command structure
- **WHEN** the CLI is executed with `--help`
- **THEN** the CLI SHALL display all available commands and their descriptions using cobra's help system

#### Scenario: Viper config merging
- **WHEN** the CLI loads configuration from `.secscan.yaml`, environment variables, and command-line flags
- **THEN** the CLI SHALL merge all sources with proper precedence using viper
