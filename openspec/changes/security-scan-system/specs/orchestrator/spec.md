## ADDED Requirements

### Requirement: Orchestrator coordinates multiple scanners
The orchestrator SHALL coordinate execution of multiple scanner modules (frontend, backend, database) concurrently and aggregate their results.

#### Scenario: Run all scanners concurrently
- **WHEN** a scan is triggered with all scanners enabled
- **THEN** the orchestrator SHALL run frontend, backend, and database scanners concurrently using goroutines

#### Scenario: Handle scanner completion
- **WHEN** a scanner completes its scan
- **THEN** the orchestrator SHALL collect its findings and update the scan progress

#### Scenario: Handle scanner error
- **WHEN** a scanner encounters an error during scanning
- **THEN** the orchestrator SHALL log the error, continue with other scanners, and include error in scan summary

### Requirement: Orchestrator manages scan lifecycle
The orchestrator SHALL manage the scan lifecycle including creating scan records, updating status, and handling cancellation.

#### Scenario: Create scan record on start
- **WHEN** a new scan is triggered
- **THEN** the orchestrator SHALL create a scan record in MongoDB with status `running` and return the `scan_id`

#### Scenario: Update scan status on completion
- **WHEN** all scanners complete successfully
- **THEN** the orchestrator SHALL update the scan record with status `completed`, `completed_at` timestamp, and summary counts

#### Scenario: Handle scan cancellation
- **WHEN** a cancel request is received for a running scan
- **THEN** the orchestrator SHALL cancel all running scanners via context cancellation and update scan status to `cancelled`

#### Scenario: Handle scan failure
- **WHEN** a fatal error occurs during scanning
- **THEN** the orchestrator SHALL update the scan record with status `failed` and include error message

### Requirement: Orchestrator implements timeout
The orchestrator SHALL enforce a configurable timeout for scans and terminate scanners that exceed the timeout.

#### Scenario: Scan timeout
- **WHEN** a scan exceeds the configured timeout (default 10 minutes)
- **THEN** the orchestrator SHALL cancel the scan context, terminate all scanners, and update status to `cancelled`

### Requirement: Orchestrator deduplicates findings
The orchestrator SHALL deduplicate findings from multiple scanners based on fingerprint hash to avoid duplicate entries.

#### Scenario: Deduplicate same finding from different scanners
- **WHEN** two scanners report the same finding (same fingerprint)
- **THEN** the orchestrator SHALL keep only one instance of the finding and merge metadata if needed

### Requirement: Orchestrator enriches findings
The orchestrator SHALL enrich findings with additional metadata such as CWE/OWASP references, first/last seen dates, and status.

#### Scenario: Enrich finding with CWE reference
- **WHEN** a finding is created with a `rule_id` that has a CWE mapping
- **THEN** the orchestrator SHALL populate the `cwe_id` and `owasp_category` fields in the finding

#### Scenario: Set first/last seen dates
- **WHEN** a finding is new (first time seen)
- **THEN** the orchestrator SHALL set both `first_seen` and `last_seen` to current time

#### Scenario: Update last seen for existing finding
- **WHEN** a finding with the same fingerprint already exists in the database
- **THEN** the orchestrator SHALL update `last_seen` to current time and keep the existing `first_seen`

### Requirement: Orchestrator sends real-time progress updates
The orchestrator SHALL send real-time progress updates via WebSocket when available (REST API mode).

#### Scenario: Send progress update via WebSocket
- **WHEN** a scanner completes scanning a file or reports a finding
- **THEN** the orchestrator SHALL push a JSON frame to the WebSocket clients with progress information

#### Scenario: Send completion message via WebSocket
- **WHEN** all scanners complete
- **THEN** the orchestrator SHALL push a `complete` message with scan summary to WebSocket clients

### Requirement: Orchestrator implements Scanner interface
The orchestrator SHALL work with any scanner that implements the `Scanner` interface, allowing new scanners to be added without modifying the orchestrator.

#### Scenario: Add new scanner type
- **WHEN** a new scanner (e.g., PythonScanner) implements the `Scanner` interface
- **THEN** the orchestrator SHALL be able to run this scanner by adding it to the scanner registry

### Requirement: Orchestrator uses configurable worker pool
The orchestrator SHALL use a configurable worker pool for concurrent file processing within each scanner.

#### Scenario: Respect max_concurrent_files config
- **WHEN** scanning with `max_concurrent_files: 8` in config
- **THEN** the orchestrator SHALL limit concurrent file processing to 8 files at a time per scanner
