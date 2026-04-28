## ADDED Requirements

### Requirement: Store connects to MongoDB
The store SHALL establish and manage connections to MongoDB using the configured URI and database name.

#### Scenario: Successful MongoDB connection
- **WHEN** the store initializes with a valid MongoDB URI `mongodb://localhost:27017`
- **THEN** the store SHALL connect to MongoDB and ping the database to verify connectivity

#### Scenario: Handle connection failure
- **WHEN** the store cannot connect to MongoDB (wrong URI, network error)
- **THEN** the store SHALL return an error and log the connection failure

#### Scenario: Use configured database name
- **WHEN** the store is configured with database name `secscan`
- **THEN** the store SHALL use the `secscan` database for all collections

### Requirement: Store persists scan records
The store SHALL provide CRUD operations for scan records in the `scans` collection.

#### Scenario: Save new scan record
- **WHEN** a scan starts with scan details (target, config, etc.)
- **THEN** the store SHALL insert a new document into the `scans` collection with status `running`

#### Scenario: Update scan record
- **WHEN** a scan completes or fails
- **THEN** the store SHALL update the scan document with `completed_at`, `status`, and `summary` fields

#### Scenario: Get scan by ID
- **WHEN** a request is made to retrieve scan with ID `abc123`
- **THEN** the store SHALL return the scan document or an error if not found

#### Scenario: List scans with pagination
- **WHEN** a request is made to list scans with `page=1` and `limit=10`
- **THEN** the store SHALL return up to 10 scan records sorted by `started_at` descending

#### Scenario: Delete scan and findings
- **WHEN** a request is made to delete scan with ID `abc123`
- **THEN** the store SHALL delete the scan document and all associated findings from `findings` collection

### Requirement: Store persists findings
The store SHALL provide CRUD operations for findings in the `findings` collection.

#### Scenario: Save multiple findings
- **WHEN** a scan completes with 42 findings
- **THEN** the store SHALL insert all findings into the `findings` collection with reference to the scan_id

#### Scenario: Query findings with filters
- **WHEN** a request is made to query findings with filters (severity=`high`, scanner=`frontend`)
- **THEN** the store SHALL return findings matching all specified filters with pagination support

#### Scenario: Update finding status
- **WHEN** a request is made to update finding `id-123` with status `false_positive`
- **THEN** the store SHALL update the finding's `metadata.status` field and return the updated document

#### Scenario: Get finding by ID
- **WHEN** a request is made to retrieve finding with ID `id-123`
- **THEN** the store SHALL return the finding document or an error if not found

#### Scenario: Get findings statistics
- **WHEN** a request is made for finding statistics
- **THEN** the store SHALL return aggregate counts grouped by severity, scanner, and status

### Requirement: Store manages rules
The store SHALL provide CRUD operations for rules in the `rules` collection.

#### Scenario: Save rule
- **WHEN** a new rule is imported or created
- **THEN** the store SHALL insert or update the rule in the `rules` collection

#### Scenario: List rules with filters
- **WHEN** a request is made to list rules with filter `scanner=frontend` and `enabled=true`
- **THEN** the store SHALL return rules matching the filters

#### Scenario: Enable/disable rule
- **WHEN** a request is made to update rule `FE-001` with `enabled=false`
- **THEN** the store SHALL update the rule's `enabled` field

### Requirement: Store creates indexes on initialization
The store SHALL create required indexes on collections during initialization for performance.

#### Scenario: Create indexes on scans collection
- **WHEN** the store initializes
- **THEN** the store SHALL create indexes on `scan_id` (unique), `started_at`, and `status` fields

#### Scenario: Create indexes on findings collection
- **WHEN** the store initializes
- **THEN** the store SHALL create indexes on `finding_id` (unique), `scan_id`, `severity`, `scanner`, `fingerprint`, and `metadata.status`

#### Scenario: Create indexes on rules collection
- **WHEN** the store initializes
- **THEN** the store SHALL create indexes on `rule_id` (unique) and `scanner`

### Requirement: Store uses MongoDB Go driver v2
The store SHALL use the official MongoDB Go driver `go.mongodb.org/mongo-driver/v2` for all database operations.

#### Scenario: Use driver v2 for all operations
- **WHEN** performing any database operation (insert, find, update, delete)
- **THEN** the store SHALL use the v2 driver API (`mongo.NewClient`, `client.Database()`, `coll.InsertOne()`, etc.)

### Requirement: Store handles MongoDB errors gracefully
The store SHALL handle MongoDB errors (connection lost, timeout, duplicate key) gracefully and return appropriate error messages.

#### Scenario: Handle duplicate key error
- **WHEN** inserting a document with a duplicate unique key (e.g., duplicate `scan_id`)
- **THEN** the store SHALL return an error indicating the duplicate key with the field name

#### Scenario: Handle timeout error
- **WHEN** a database operation exceeds the configured timeout
- **THEN** the store SHALL return a timeout error and log the slow operation

### Requirement: Store implements Store interface
The store SHALL implement the `Store` interface defined in the core interfaces, allowing it to be replaced with mock implementations for testing.

#### Scenario: Implement all Store interface methods
- **WHEN** the store is used via the `Store` interface
- **THEN** the store SHALL provide implementations for `SaveScan`, `GetScan`, `SaveFindings`, `QueryFindings`, `UpdateFindingStatus`, and other interface methods
