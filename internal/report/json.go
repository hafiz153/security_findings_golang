package report

import (
	"encoding/json"
	"secscan/pkg/models"
)

// JSONReportGenerator generates JSON reports
type JSONReportGenerator struct{}

// NewJSONReportGenerator creates a new JSON report generator
func NewJSONReportGenerator() *JSONReportGenerator {
	return &JSONReportGenerator{}
}

// Generate creates a JSON report from scan results
func (g *JSONReportGenerator) Generate(ctx context.Context, scan *models.Scan, findings []models.Finding) ([]byte, error) {
	report := struct {
		Scan    *models.Scan    `json:"scan"`
		Findings []models.Finding `json:"findings"`
	}{
		Scan:    scan,
		Findings: findings,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return data, nil
}

// Format returns the format name
func (g *JSONReportGenerator) Format() string {
	return "json"
}
