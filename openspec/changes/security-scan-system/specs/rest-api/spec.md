## ADDED Requirements

### Requirement: REST API serves scan endpoints
The REST API SHALL provide endpoints to trigger, list, view, cancel, and delete scans.

#### Scenario: Trigger new scan via POST /scans
- **WHEN** a client sends `POST /api/v1/scans` with a valid scan request body
- **THEN** the API SHALL create a new scan, return `202 Accepted` with scan_id and WebSocket URL for progress

#### Scenario: List all scans via GET /scans
- **WHEN** a client sends `GET /api/v1/scans` with optional pagination parameters
- **THEN** the API SHALL return a paginated list of scans with summary information

#### Scenario: Get scan details via GET /scans/:id
- **WHEN** a client sends `GET /api/v1/scans/{scan_id}`
- **THEN** the API SHALL return full scan details including status, summary, and configuration

#### Scenario: Cancel running scan via POST /scans/:id/cancel
- **WHEN** a client sends `POST /api/v1/scans/{scan_id}/cancel`
- **THEN** the API SHALL cancel the running scan and update its status to `cancelled`

#### Scenario: Delete scan via DELETE /scans/:id
- **WHEN** a client sends `DELETE /api/v1/scans/{scan_id}`
- **THEN** the API SHALL delete the scan and all its associated findings from the store

#### Scenario: Get findings for a scan via GET /scans/:id/findings
- **WHEN** a client sends `GET /api/v1/scans/{scan_id}/findings`
- **THEN** the API SHALL return all findings associated with the specified scan

#### Scenario: Download scan report via GET /scans/:id/report
- **WHEN** a client sends `GET /api/v1/scans/{scan_id}/report?format=html`
- **THEN** the API SHALL generate and return a report in the specified format (JSON, HTML, SARIF)

#### Scenario: Compare two scans via GET /scans/compare
- **WHEN** a client sends `GET /api/v1/scans/compare?scan1={id1}&scan2={id2}`
- **THEN** the API SHALL return a diff report showing differences between the two scans

### Requirement: REST API serves findings endpoints
The REST API SHALL provide endpoints to query, view, and update findings.

#### Scenario: Query findings via GET /findings
- **WHEN** a client sends `GET /api/v1/findings` with optional filters (severity, scanner, status, rule_id)
- **THEN** the API SHALL return filtered findings with pagination support

#### Scenario: Get finding details via GET /findings/:id
- **WHEN** a client sends `GET /api/v1/findings/{finding_id}`
- **THEN** the API SHALL return full details of the specified finding

#### Scenario: Update finding via PUT /findings/:id
- **WHEN** a client sends `PUT /api/v1/findings/{finding_id}` with status, assignee, or tags in the body
- **THEN** the API SHALL update the finding with the provided fields

#### Scenario: Get finding statistics via GET /findings/stats
- **WHEN** a client sends `GET /api/v1/findings/stats`
- **THEN** the API SHALL return aggregate counts by severity, scanner, and status

### Requirement: REST API serves rules endpoints
The REST API SHALL provide endpoints to list, view, and update scanning rules.

#### Scenario: List rules via GET /rules
- **WHEN** a client sends `GET /api/v1/rules` with optional filters (scanner, enabled)
- **THEN** the API SHALL return a list of rules matching the filters

#### Scenario: Get rule details via GET /rules/:id
- **WHEN** a client sends `GET /api/v1/rules/{rule_id}`
- **THEN** the API SHALL return full details of the specified rule

#### Scenario: Enable/disable rule via PUT /rules/:id
- **WHEN** a client sends `PUT /api/v1/rules/{rule_id}` with `enabled: true/false` in the body
- **THEN** the API SHALL update the rule's enabled status

#### Scenario: Import custom rules via POST /rules/import
- **WHEN** a client sends `POST /api/v1/rules/import` with YAML rule files
- **THEN** the API SHALL parse and import the rules into the store

### Requirement: REST API serves dashboard endpoints
The REST API SHALL provide endpoints for dashboard summary, trends, and top rules.

#### Scenario: Get dashboard summary via GET /dashboard/summary
- **WHEN** a client sends `GET /api/v1/dashboard/summary`
- **THEN** the API SHALL return overall statistics including total scans, findings by severity/scanner, and last scan info

#### Scenario: Get trends via GET /dashboard/trends
- **WHEN** a client sends `GET /api/v1/dashboard/trends`
- **THEN** the API SHALL return findings counts over time for trend analysis

#### Scenario: Get top rules via GET /dashboard/top-rules
- **WHEN** a client sends `GET /api/v1/dashboard/top-rules`
- **THEN** the API SHALL return the most frequently triggered rules

#### Scenario: Health check via GET /health
- **WHEN** a client sends `GET /api/v1/health`
- **THEN** the API SHALL return health status of the server and MongoDB connection

### Requirement: REST API provides authentication endpoints
The REST API SHALL provide endpoints for JWT authentication (login, refresh) when auth is enabled.

#### Scenario: Login via POST /auth/login
- **WHEN** a client sends `POST /api/v1/auth/login` with valid credentials
- **THEN** the API SHALL return a JWT token and refresh token

#### Scenario: Refresh token via POST /auth/refresh
- **WHEN** a client sends `POST /api/v1/auth/refresh` with a valid refresh token
- **THEN** the API SHALL return a new JWT token

### Requirement: REST API supports WebSocket for real-time progress
The REST API SHALL provide a WebSocket endpoint for real-time scan progress updates.

#### Scenario: Subscribe to scan progress via WebSocket
- **WHEN** a client connects to `ws://host/api/v1/ws/scans/{scan_id}/progress`
- **THEN** the API SHALL push JSON frames with progress updates, findings, and completion status

### Requirement: REST API uses chi router
The REST API SHALL use the `chi` router for HTTP routing and middleware management.

#### Scenario: Chi route registration
- **WHEN** the API server starts
- **THEN** the API SHALL register all routes using chi's routing methods (Get, Post, Put, Delete)

### Requirement: REST API handles errors consistently
The REST API SHALL return consistent error responses in a standard format.

#### Scenario: Return error for non-existent scan
- **WHEN** a client requests a scan that does not exist
- **THEN** the API SHALL return `404 Not Found` with error code `SCAN_NOT_FOUND` and descriptive message

#### Scenario: Return validation error for invalid input
- **WHEN** a client sends a request with invalid body (e.g., missing required fields)
- **THEN** the API SHALL return `400 Bad Request` with error code `VALIDATION_ERROR` and details

### Requirement: REST API implements rate limiting
The REST API SHALL implement rate limiting based on configuration to prevent abuse.

#### Scenario: Rate limit exceeded
- **WHEN** a client exceeds the configured `requests_per_minute` limit
- **THEN** the API SHALL return `429 Too Many Requests` with `Retry-After` header

### Requirement: REST API implements CORS middleware
The REST API SHALL implement CORS middleware to control cross-origin requests from configured origins.

#### Scenario: Valid CORS request
- **WHEN** a client sends a request from an allowed origin
- **THEN** the API SHALL include appropriate CORS headers in the response

#### Scenario: Invalid CORS request
- **WHEN** a client sends a request from a non-allowed origin
- **THEN** the API SHALL reject the request or omit CORS headers based on configuration
