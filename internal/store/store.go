package store

import (
	"context"
	"secscan/pkg/models"
)

// Store is the persistence interface.
type Store interface {
	// Scan operations
	SaveScan(ctx context.Context, scan *models.Scan) error
	GetScan(ctx context.Context, scanID string) (*models.Scan, error)
	UpdateScan(ctx context.Context, scanID string, updates map[string]interface{}) error
	DeleteScan(ctx context.Context, scanID string) error
	ListScans(ctx context.Context, filter map[string]interface{}, page, limit int) ([]models.Scan, error)

	// Finding operations
	SaveFindings(ctx context.Context, findings []models.Finding) error
	GetFinding(ctx context.Context, findingID string) (*models.Finding, error)
	QueryFindings(ctx context.Context, filter models.FindingFilter) ([]models.Finding, error)
	UpdateFindingStatus(ctx context.Context, id string, status string) error
	GetFindingsStats(ctx context.Context) (map[string]int, error)

	// Rule operations
	SaveRule(ctx context.Context, rule *models.Rule) error
	GetRule(ctx context.Context, ruleID string) (*models.Rule, error)
	ListRules(ctx context.Context, filter map[string]interface{}) ([]models.Rule, error)
	UpdateRule(ctx context.Context, ruleID string, updates map[string]interface{}) error

	// Migration
	CreateIndexes(ctx context.Context) error
}

// FindingFilter defines filters for querying findings
type FindingFilter struct {
	ScanID   string
	Severity string
	Scanner  string
	Status   string
	RuleID   string
	Page     int
	Limit    int
	Sort     string // e.g., "-severity" for descending
}
