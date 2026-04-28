package findings

import (
	"context"
	"crypto/sha256"
	"fmt"
	"secscan/pkg/models"
)

// FindingsCollector aggregates and processes findings from multiple scanners
type FindingsCollector struct {
	findings []models.Finding
	seenFingerprints map[string]bool
}

// NewFindingsCollector creates a new FindingsCollector
func NewFindingsCollector() *FindingsCollector {
	return &FindingsCollector{
		findings:        []models.Finding{},
		seenFingerprints: make(map[string]bool),
	}
}

// AddFindings adds findings from a scanner to the collector
func (fc *FindingsCollector) AddFindings(findings []models.Finding) {
	for _, f := range findings {
		// Generate fingerprint if not set
		if f.Fingerprint == "" {
			f.Fingerprint = GenerateFingerprint(f)
		}

		// Check for duplicates
		if fc.seenFingerprints[f.Fingerprint] {
			// Duplicate - skip
			continue
		}

		fc.seenFingerprints[f.Fingerprint] = true
		fc.findings = append(fc.findings, f)
	}
}

// GetFindings returns all collected findings
func (fc *FindingsCollector) GetFindings() []models.Finding {
	return fc.findings
}

// GetSummary returns a summary of findings by severity
func (fc *FindingsCollector) GetSummary() models.ScanSummary {
	summary := models.ScanSummary{
		TotalFindings: len(fc.findings),
	}

	for _, f := range fc.findings {
		switch f.Severity {
		case models.SeverityCritical:
			summary.Critical++
		case models.SeverityHigh:
			summary.High++
		case models.SeverityMedium:
			summary.Medium++
		case models.SeverityLow:
			summary.Low++
		case models.SeverityInfo:
			summary.Info++
		}
	}

	return summary
}
