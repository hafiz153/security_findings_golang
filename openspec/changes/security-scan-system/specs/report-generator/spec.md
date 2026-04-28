## ADDED Requirements

### Requirement: Generate JSON report
The report generator SHALL generate scan reports in JSON format containing all findings with full details.

#### Scenario: Generate JSON report from scan
- **WHEN** the report generator receives a scan with findings and format is set to JSON
- **THEN** the generator SHALL output a JSON document with scan summary and array of findings

#### Scenario: JSON report includes all required fields
- **WHEN** a JSON report is generated
- **THEN** each finding SHALL include `finding_id`, `scan_id`, `scanner`, `rule_id`, `title`, `severity`, `location`, `remediation`, and `metadata`

### Requirement: Generate HTML report
The report generator SHALL generate human-readable HTML reports using templates with syntax highlighting and filtering capabilities.

#### Scenario: Generate HTML report from scan
- **WHEN** the report generator receives a scan with findings and format is set to HTML
- **THEN** the generator SHALL render an HTML page using `report.html.tmpl` template with findings grouped by severity

#### Scenario: HTML report supports filtering by severity
- **WHEN** an HTML report is viewed in a browser
- **THEN** the report SHALL provide UI controls to filter findings by severity level

### Requirement: Generate SARIF report for GitHub Code Scanning
The report generator SHALL generate reports in SARIF (Static Analysis Results Interchange Format) for integration with GitHub Code Scanning and other tools.

#### Scenario: Generate SARIF report from scan
- **WHEN** the report generator receives a scan with findings and format is set to SARIF
- **THEN** the generator SHALL output a valid SARIF 2.1.0 JSON document with tool info, rules, and results

#### Scenario: SARIF report maps severity correctly
- **WHEN** a SARIF report is generated
- **THEN** the generator SHALL map SecScan severity levels (`critical`, `high`, `medium`, `low`, `info`) to SARIF `result.level` (`error`, `warning`, `note`)

#### Scenario: SARIF report includes rule information
- **WHEN** a SARIF report is generated
- **THEN** each rule SHALL be included in `runs[0].tool.driver.rules` with `id`, `shortDescription`, `defaultConfiguration`, and `help` URI

### Requirement: Report generator implements interface
The report generator SHALL implement the `ReportGenerator` interface with `Generate(ctx, scan, findings)` method and `Format()` method.

#### Scenario: Implement ReportGenerator interface
- **WHEN** a new report format is needed (e.g., PDF, CSV)
- **THEN** a new struct SHALL implement `ReportGenerator` interface and can be registered with the system

### Requirement: HTML report uses Go templates
The HTML report generator SHALL use Go's `html/template` package with `report.html.tmpl` template file.

#### Scenario: Render HTML with template
- **WHEN** generating an HTML report
- **THEN** the generator SHALL parse `report.html.tmpl` from `internal/report/templates/` and execute it with scan and findings data

#### Scenario: Template includes severity badges
- **WHEN** an HTML report is rendered
- **THEN** the template SHALL display colored badges for each severity level (critical=red, high=orange, etc.)
