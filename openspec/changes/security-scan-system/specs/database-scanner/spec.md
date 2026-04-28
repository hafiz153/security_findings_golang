## ADDED Requirements

### Requirement: Detect disabled authentication in MongoDB
The database scanner SHALL detect when MongoDB is running without authentication enabled (`--auth` flag or `authorization: enabled` config).

#### Scenario: Detect MongoDB running without auth
- **WHEN** the scanner connects to MongoDB and finds `security.authorization` is not enabled
- **THEN** the scanner SHALL report a finding with rule_id `DB-001`, severity `critical`, and category `auth-disabled`

### Requirement: Detect default or weak credentials
The database scanner SHALL detect default admin accounts or weak passwords in MongoDB user accounts.

#### Scenario: Detect default admin user with weak password
- **WHEN** the scanner finds a user `admin` with password `admin` or `password`
- **THEN** the scanner SHALL report a finding with rule_id `DB-002`, severity `critical`, and category `weak-credentials`

### Requirement: Detect excessive privileges in MongoDB roles
The database scanner SHALL detect MongoDB users with excessive privileges such as `root` or `dbAdmin` on all databases.

#### Scenario: Detect user with root role
- **WHEN** the scanner finds a user with role `root` on any database
- **THEN** the scanner SHALL report a finding with rule_id `DB-003`, severity `high`, and category `excessive-privileges`

### Requirement: Detect missing encryption at rest
The database scanner SHALL detect when MongoDB WiredTiger encryption is not enabled.

#### Scenario: Detect no encryption at rest
- **WHEN** the scanner checks MongoDB configuration and finds `security.encryptionKeyFile` is not set
- **THEN** the scanner SHALL report a finding with rule_id `DB-004`, severity `high`, and category `encryption-missing`

### Requirement: Detect missing TLS/SSL configuration
The database scanner SHALL detect when MongoDB connections are not enforced with TLS/SSL.

#### Scenario: Detect TLS not required
- **WHEN** the scanner checks MongoDB configuration and finds `net.tls.mode` is not set to `requireTLS`
- **THEN** the scanner SHALL report a finding with rule_id `DB-005`, severity `high`, and category `tls-missing`

### Requirement: Detect network exposure
The database scanner SHALL detect when MongoDB is bound to `0.0.0.0` without IP whitelisting.

#### Scenario: Detect bind to all interfaces
- **WHEN** the scanner checks MongoDB configuration and finds `net.bindIp` is `0.0.0.0` without firewall rules
- **THEN** the scanner SHALL report a finding with rule_id `DB-006`, severity `medium`, and category `network-exposure`

### Requirement: Detect NoSQL injection vulnerabilities in code
The database scanner SHALL detect NoSQL injection patterns in Go source code where user input flows into MongoDB queries.

#### Scenario: Detect $where injection
- **WHEN** the scanner encounters `collection.Find(ctx, bson.M{"$where": userInput})`
- **THEN** the scanner SHALL report a finding with rule_id `DB-007`, severity `critical`, and category `nosql-injection`

#### Scenario: Detect operator injection
- **WHEN** the scanner encounters `collection.Find(ctx, bson.M{"field": bson.M{"$gt": userInput}})` without validation
- **THEN** the scanner SHALL report a finding with rule_id `DB-007`, severity `high`, and category `nosql-injection`

### Requirement: Detect disabled audit logging
The database scanner SHALL detect when MongoDB audit logging is not enabled.

#### Scenario: Detect audit log disabled
- **WHEN** the scanner checks MongoDB configuration and finds `auditLog` is not configured
- **THEN** the scanner SHALL report a finding with rule_id `DB-008`, severity `medium`, and category `audit-disabled`

### Requirement: Detect scripting enabled
The database scanner SHALL detect when MongoDB server-side JavaScript execution is enabled.

#### Scenario: Detect scripting enabled
- **WHEN** the scanner checks MongoDB configuration and finds `security.javascriptEnabled` is `true`
- **THEN** the scanner SHALL report a finding with rule_id `DB-009`, severity `medium`, and category `scripting-enabled`

### Requirement: Detect missing indexes on auth fields
The database scanner SHALL detect when frequently queried authentication-related fields lack proper indexes.

#### Scenario: Detect no index on username field
- **WHEN** the scanner inspects a users collection and finds no index on `username` or `email` field
- **THEN** the scanner SHALL report a finding with rule_id `DB-010`, severity `low`, and category `missing-index`

### Requirement: Detect unencrypted backups
The database scanner SHALL detect when MongoDB backup configurations do not use encryption.

#### Scenario: Detect unencrypted backup config
- **WHEN** the scanner checks backup configuration and finds no encryption settings
- **THEN** the scanner SHALL report a finding with rule_id `DB-011`, severity `medium`, and category `unencrypted-backup`

### Requirement: Detect outdated MongoDB version
The database scanner SHALL detect when the running MongoDB version has known CVEs.

#### Scenario: Detect MongoDB version with known CVE
- **WHEN** the scanner checks MongoDB version and finds it matches a version with known CVEs
- **THEN** the scanner SHALL report a finding with rule_id `DB-012`, severity based on CVE score, and category `outdated-version`

### Requirement: Database scanner performs live connection audit
The database scanner SHALL connect to MongoDB and inspect `serverStatus`, `getCmdLineOpts`, user roles, and TLS configuration for live auditing.

#### Scenario: Successfully connect and audit MongoDB
- **WHEN** the scanner is configured with a valid MongoDB URI
- **THEN** the scanner SHALL connect, run audit commands, and report findings based on the configuration

#### Scenario: Handle connection failure gracefully
- **WHEN** the scanner cannot connect to MongoDB (wrong URI, network error)
- **THEN** the scanner SHALL log an error, skip live audit, and continue with static analysis if available

### Requirement: Database scanner analyzes mongod.conf
The database scanner SHALL parse `mongod.conf` configuration file to check for security settings.

#### Scenario: Parse mongod.conf for security settings
- **WHEN** the scanner is provided a path to `mongod.conf`
- **THEN** the scanner SHALL parse the YAML config and report findings for insecure settings
