package report

import (
	"context"
	"secscan/pkg/models"
)

// ReportGenerator creates output reports.
type ReportGenerator interface {
	// Generate creates a report from scan results.
	Generate(ctx context.Context, scan *models.Scan, findings []models.Finding) ([]byte, error)

	// Format returns the format name (e.g., "json", "html", "sarif").
	Format() string
}
