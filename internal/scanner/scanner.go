package scanner

import (
	"context"
	"secscan/pkg/models"
)

// Scanner is the interface all scanner modules implement.
type Scanner interface {
	// Name returns the scanner name (e.g., "frontend", "backend", "database")
	Name() string

	// Scan performs a security scan on the target and returns findings.
	Scan(ctx context.Context, target models.ScanTarget, rules []models.Rule) ([]models.Finding, error)

	// SupportedRuleTypes returns the rule types this scanner supports.
	SupportedRuleTypes() []string
}
