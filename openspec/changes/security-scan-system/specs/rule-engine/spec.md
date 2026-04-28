## ADDED Requirements

### Requirement: Load rules from YAML files
The rule engine SHALL load scanning rules from YAML files in the `rules/` directory, organized by scanner type (frontend, backend, database).

#### Scenario: Load frontend rules from YAML
- **WHEN** the rule engine initializes with scanner type `frontend`
- **THEN** the engine SHALL load all YAML files from `rules/frontend/` directory

#### Scenario: Parse valid YAML rule
- **WHEN** the rule engine encounters a valid YAML file with rule definitions
- **THEN** the engine SHALL parse it into `Rule` structs with `id`, `scanner`, `title`, `severity`, `pattern`, `remediation`, and `references`

### Requirement: Support multiple rule pattern types
The rule engine SHALL support multiple pattern types: `ast_match`, `regex`, `config_check`, `live_query`, and `dependency`.

#### Scenario: Evaluate ast_match pattern
- **WHEN** a rule has `pattern.type: ast_match` with node constraints
- **THEN** the engine SHALL match the pattern against AST nodes using the specified constraints (e.g., `left.property.name: innerHTML`)

#### Scenario: Evaluate regex pattern
- **WHEN** a rule has `pattern.type: regex` with a regex value
- **THEN** the engine SHALL match the regex against source file contents or config file values

#### Scenario: Evaluate config_check pattern
- **WHEN** a rule has `pattern.type: config_check` for backend or database scanner
- **THEN** the engine SHALL check the configuration file for the specified key-value condition

#### Scenario: Evaluate live_query pattern
- **WHEN** a rule has `pattern.type: live_query` for database scanner
- **THEN** the engine SHALL execute the MongoDB command and evaluate the result

#### Scenario: Evaluate dependency pattern
- **WHEN** a rule has `pattern.type: dependency` for frontend or backend scanner
- **THEN** the engine SHALL check package versions against vulnerability advisory databases

### Requirement: Match rules against AST nodes
The rule engine SHALL match `ast_match` rules against AST nodes for frontend (Tree-sitter) and backend (go/ast) scanners.

#### Scenario: Match AST node for frontend scanner
- **WHEN** a frontend rule specifies `pattern.type: ast_match` with Tree-sitter node constraints
- **THEN** the engine SHALL traverse the Tree-sitter AST and match nodes that satisfy all constraints

#### Scenario: Match AST node for backend scanner
- **WHEN** a backend rule specifies `pattern.type: ast_match` with go/ast node constraints
- **THEN** the engine SHALL traverse the Go AST and match nodes that satisfy all constraints

### Requirement: Rule engine supports rule enable/disable
The rule engine SHALL check the `enabled` flag for each rule and skip disabled rules during scanning.

#### Scenario: Skip disabled rule
- **WHEN** a rule has `enabled: false` in its YAML definition
- **THEN** the rule engine SHALL NOT evaluate this rule against any files or configurations

### Requirement: Rule engine calculates confidence scores
The rule engine SHALL assign confidence scores (`high`, `medium`, `low`) to findings based on rule definition and match quality.

#### Scenario: Assign confidence from rule definition
- **WHEN** a rule specifies `confidence: high`
- **THEN** all findings from this rule SHALL have `confidence: high`

#### Scenario: Adjust confidence based on context
- **WHEN** a match has additional validating context (e.g., sanitization function present nearby)
- **THEN** the rule engine MAY adjust the confidence score accordingly

### Requirement: Rule engine is extensible with new pattern types
The rule engine SHALL be designed to allow adding new pattern types without modifying core engine code.

#### Scenario: Add new pattern type
- **WHEN** a new pattern type (e.g., `semantic_match`) needs to be supported
- **THEN** a developer SHALL be able to add a new matcher implementation that satisfies the pattern matcher interface

### Requirement: Rule loader parses YAML with validation
The rule loader SHALL parse YAML rule files and validate required fields (`id`, `scanner`, `title`, `severity`, `pattern`).

#### Scenario: Skip invalid rule YAML
- **WHEN** a YAML rule file is missing required fields
- **THEN** the rule loader SHALL log a warning, skip the invalid rule, and continue loading other rules

#### Scenario: Handle YAML parse errors
- **WHEN** a YAML rule file has invalid YAML syntax
- **THEN** the rule loader SHALL log an error, skip the file, and continue loading other rules
