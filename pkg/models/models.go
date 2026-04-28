package models

import (
	"time"
)

// Severity represents the severity level of a finding
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ScanStatus represents the status of a scan
type ScanStatus string

const (
	ScanStatusRunning   ScanStatus = "running"
	ScanStatusCompleted ScanStatus = "completed"
	ScanStatusFailed    ScanStatus = "failed"
	ScanStatusCancelled ScanStatus = "cancelled"
)

// FindingStatus represents the status of a finding
type FindingStatus string

const (
	FindingStatusOpen         FindingStatus = "open"
	FindingStatusResolved     FindingStatus = "resolved"
	FindingStatusFalsePositive FindingStatus = "false_positive"
	FindingStatusAcceptedRisk FindingStatus = "accepted_risk"
)

// Scan represents a security scan
type Scan struct {
	ID              string         `bson:"_id,omitempty" json:"_id,omitempty"`
	ScanID          string         `bson:"scan_id" json:"scan_id"`
	StartedAt       time.Time      `bson:"started_at" json:"started_at"`
	CompletedAt     *time.Time     `bson:"completed_at,omitempty" json:"completed_at,omitempty"`
	Status          ScanStatus     `bson:"status" json:"status"`
	ScanType        []string       `bson:"scan_type" json:"scan_type"`
	Target          ScanTarget     `bson:"target" json:"target"`
	Profile         string         `bson:"profile" json:"profile"`
	Config          ScanConfig     `bson:"config" json:"config"`
	Summary         ScanSummary    `bson:"summary" json:"summary"`
	DurationMs      int64          `bson:"duration_ms" json:"duration_ms"`
	ScannerVersion  string         `bson:"scanner_version" json:"scanner_version"`
}

// ScanTarget defines what to scan
type ScanTarget struct {
	Path       string `bson:"path" json:"path"`
	Branch     string `bson:"branch,omitempty" json:"branch,omitempty"`
	CommitHash string `bson:"commit_hash,omitempty" json:"commit_hash,omitempty"`
	MongoURI   string `bson:"mongo_uri,omitempty" json:"mongo_uri,omitempty"`
	ConfigPath string `bson:"config_path,omitempty" json:"config_path,omitempty"`
	URL        string `bson:"url,omitempty" json:"url,omitempty"`
}

// ScanConfig holds scan configuration
type ScanConfig struct {
	ExcludePaths     []string `bson:"exclude_paths" json:"exclude_paths"`
	SeverityThreshold string   `bson:"severity_threshold" json:"severity_threshold"`
	CustomRulesPath  string   `bson:"custom_rules_path,omitempty" json:"custom_rules_path,omitempty"`
}

// ScanSummary provides summary statistics for a scan
type ScanSummary struct {
	TotalFindings int `bson:"total_findings" json:"total_findings"`
	Critical      int `bson:"critical" json:"critical"`
	High          int `bson:"high" json:"high"`
	Medium        int `bson:"medium" json:"medium"`
	Low           int `bson:"low" json:"low"`
	Info          int `bson:"info" json:"info"`
}

// Finding represents a security finding
type Finding struct {
	ID           string          `bson:"_id,omitempty" json:"_id,omitempty"`
	FindingID    string          `bson:"finding_id" json:"finding_id"`
	ScanID       string          `bson:"scan_id" json:"scan_id"`
	Scanner      string          `bson:"scanner" json:"scanner"`
	RuleID       string          `bson:"rule_id" json:"rule_id"`
	Title        string          `bson:"title" json:"title"`
	Description  string          `bson:"description" json:"description"`
	Severity     Severity        `bson:"severity" json:"severity"`
	Confidence   string          `bson:"confidence" json:"confidence"`
	Category     string          `bson:"category" json:"category"`
	CWEID        string          `bson:"cwe_id,omitempty" json:"cwe_id,omitempty"`
	OWASPCategory string        `bson:"owasp_category,omitempty" json:"owasp_category,omitempty"`
	Location     FindingLocation `bson:"location" json:"location"`
	Remediation  Remediation    `bson:"remediation" json:"remediation"`
	Metadata     FindingMetadata `bson:"metadata" json:"metadata"`
	Fingerprint  string          `bson:"fingerprint" json:"fingerprint"`
}

// FindingLocation represents where a finding was discovered
type FindingLocation struct {
	File       string `bson:"file" json:"file"`
	StartLine  int    `bson:"start_line" json:"start_line"`
	EndLine    int    `bson:"end_line" json:"end_line"`
	Column     int    `bson:"column,omitempty" json:"column,omitempty"`
	Snippet    string `bson:"snippet,omitempty" json:"snippet,omitempty"`
}

// Remediation provides information on how to fix the finding
type Remediation struct {
	Description    string   `bson:"description" json:"description"`
	ReferenceURLs  []string `bson:"reference_urls,omitempty" json:"reference_urls,omitempty"`
}

// FindingMetadata holds additional metadata about a finding
type FindingMetadata struct {
	FirstSeen  time.Time    `bson:"first_seen" json:"first_seen"`
	LastSeen   time.Time    `bson:"last_seen" json:"last_seen"`
	Status     FindingStatus `bson:"status" json:"status"`
	Assignee   string       `bson:"assignee,omitempty" json:"assignee,omitempty"`
	Tags       []string     `bson:"tags,omitempty" json:"tags,omitempty"`
}

// Rule represents a security rule
type Rule struct {
	ID          string      `bson:"_id,omitempty" json:"_id,omitempty"`
	RuleID      string      `bson:"rule_id" json:"rule_id"`
	Scanner     string      `bson:"scanner" json:"scanner"`
	Title       string      `bson:"title" json:"title"`
	Description string      `bson:"description" json:"description"`
	Severity    Severity    `bson:"severity" json:"severity"`
	Category    string      `bson:"category" json:"category"`
	CWEID       string      `bson:"cwe_id,omitempty" json:"cwe_id,omitempty"`
	Enabled     bool        `bson:"enabled" json:"enabled"`
	Pattern     RulePattern `bson:"pattern" json:"pattern"`
	Confidence  string      `bson:"confidence,omitempty" json:"confidence,omitempty"`
	Remediation string      `bson:"remediation,omitempty" json:"remediation,omitempty"`
	References  []string    `bson:"references,omitempty" json:"references,omitempty"`
	CreatedAt   time.Time   `bson:"created_at,omitempty" json:"created_at,omitempty"`
	UpdatedAt   time.Time   `bson:"updated_at,omitempty" json:"updated_at,omitempty"`
}

// RulePattern defines the pattern to match for a rule
type RulePattern struct {
	Type       string `bson:"type" json:"type"`
	Value      string `bson:"value,omitempty" json:"value,omitempty"`
	Language   string `bson:"language,omitempty" json:"language,omitempty"`
	NodeType   string `bson:"node_type,omitempty" json:"node_type,omitempty"`
	Constraints map[string]string `bson:"constraints,omitempty" json:"constraints,omitempty"`
}
