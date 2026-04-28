package findings

import (
	"context"
	"secscan/pkg/models"
)

// FindingsEnricher enriches findings with additional metadata
type FindingsEnricher struct {
	cweMapping  map[string]string // rule_id -> CWE ID
	owaspMapping map[string]string // rule_id -> OWASP category
}

// NewFindingsEnricher creates a new FindingsEnricher
func NewFindingsEnricher() *FindingsEnricher {
	// Initialize with known mappings
	return &FindingsEnricher{
		cweMapping: map[string]string{
			"FE-001": "CWE-79",   // XSS
			"FE-002": "CWE-937",  // OWASP Top 10 A9 (2017) / CWE-937
			"BE-001": "CWE-89",   // SQL Injection
			"BE-002": "CWE-78",   // OS Command Injection
			"BE-003": "CWE-22",   // Path Traversal
			"BE-004": "CWE-327",  // Use of Broken/Risky Crypto
			"BE-005": "CWE-798",  // Use of Hard-coded Credentials
			"BE-006": "CWE-319",  // Cleartext Transmission
			"DB-001": "CWE-287",  // Improper Authentication
			"DB-007": "CWE-943",  // Improper Neutralization in NoSQL
		},
		owaspMapping: map[string]string{
			"FE-001": "A03:2021", // Injection
			"FE-002": "A06:2021", // Vulnerable Components
			"BE-001": "A03:2021", // Injection
			"BE-002": "A03:2021", // Injection
			"BE-003": "A01:2021", // Broken Access Control
			"BE-004": "A02:2021", // Crypto Failures
			"BE-005": "A07:2021", // ID/Auth Failures
			"DB-001": "A07:2021", // ID/Auth Failures
		},
	}
}

// Enrich enriches a finding with CWE/OWASP mappings
func (fe *FindingsEnricher) Enrich(ctx context.Context, finding *models.Finding) {
	// Add CWE ID if not already set
	if finding.CWEID == "" {
		if cweID, ok := fe.cweMapping[finding.RuleID]; ok {
			finding.CWEID = cweID
		}
	}

	// Add OWASP category if not already set
	if finding.OWASPCategory == "" {
		if owaspCat, ok := fe.owaspMapping[finding.RuleID]; ok {
			finding.OWASPCategory = owaspCat
		}
	}

	// Set first_seen and last_seen
	// In real implementation, would check if finding already exists in DB
	if finding.Metadata.FirstSeen.IsZero() {
		// This would be set to time.Now() in actual implementation
	}
	if finding.Metadata.LastSeen.IsZero() {
		// This would be set to time.Now() in actual implementation
	}
}

// EnrichBatch enriches a batch of findings
func (fe *FindingsEnricher) EnrichBatch(ctx context.Context, findings []models.Finding) []models.Finding {
	enriched := make([]models.Finding, len(findings))
	for i, f := range findings {
		fe.Enrich(ctx, &f)
		enriched[i] = f
	}
	return enriched
}
