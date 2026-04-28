package rules

import (
	"context"
	"regexp"
	"secscan/pkg/models"
)

// Matcher interface for different rule pattern types
type Matcher interface {
	Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error)
}

// AstMatcher matches AST-based rules (for frontend with Tree-sitter, backend with go/ast)
type AstMatcher struct{}

// Match implements Matcher for ast_match rules
func (m *AstMatcher) Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error) {
	// This is a placeholder - actual implementation will be in scanner packages
	// that have access to the specific AST libraries
	return []models.Finding{}, nil
}

// RegexMatcher matches regex-based rules
type RegexMatcher struct{}

// Match implements Matcher for regex rules
func (m *RegexMatcher) Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error) {
	findings := []models.Finding{}

	// Compile regex pattern
	re, err := regexp.Compile(rule.Pattern.Value)
	if err != nil {
		return nil, err
	}

	// Find all matches
	matches := re.FindAllStringIndex(content, -1)
	for _, match := range matches {
		finding := models.Finding{
			FindingID:   generateFindingID(rule.RuleID, filePath, match[0]),
			RuleID:      rule.RuleID,
			Title:       rule.Title,
			Description: rule.Description,
			Severity:    rule.Severity,
			Confidence:  rule.Confidence,
			Category:    rule.Category,
			CWEID:       rule.CWEID,
			Location: models.FindingLocation{
				File:      filePath,
				StartLine: 1, // Would need to calculate actual line number
				EndLine:   1,
				Snippet:   extractSnippet(content, match[0], match[1]),
			},
			Remediation: models.Remediation{
				Description: rule.Remediation,
			},
			Metadata: models.FindingMetadata{
				Status: models.FindingStatusOpen,
			},
			Fingerprint: generateFingerprint(rule.RuleID, filePath, match[0]),
		}
		findings = append(findings, finding)
	}

	return findings, nil
}

// ConfigCheckMatcher matches config_check rules
type ConfigCheckMatcher struct{}

// Match implements Matcher for config_check rules
func (m *ConfigCheckMatcher) Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Config check rules are evaluated differently based on the config file format
	// This is a placeholder - actual implementation will be in scanners
	return []models.Finding{}, nil
}

// LiveQueryMatcher matches live_query rules (for database scanner)
type LiveQueryMatcher struct{}

// Match implements Matcher for live_query rules
func (m *LiveQueryMatcher) Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Live query rules are executed against MongoDB
	// This is a placeholder - actual implementation will be in database scanner
	return []models.Finding{}, nil
}

// DependencyMatcher matches dependency rules
type DependencyMatcher struct{}

// Match implements Matcher for dependency rules
func (m *DependencyMatcher) Match(ctx context.Context, content string, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Dependency rules check package versions against advisory databases
	// This is a placeholder - actual implementation will be in scanners
	return []models.Finding{}, nil
}

// GetMatcher returns the appropriate matcher for a rule type
func GetMatcher(ruleType string) Matcher {
	switch ruleType {
	case "ast_match":
		return &AstMatcher{}
	case "regex":
		return &RegexMatcher{}
	case "config_check":
		return &ConfigCheckMatcher{}
	case "live_query":
		return &LiveQueryMatcher{}
	case "dependency":
		return &DependencyMatcher{}
	default:
		return &RegexMatcher{} // Default to regex
	}
}

// generateFindingID generates a unique ID for a finding
func generateFindingID(ruleID, filePath string, offset int) string {
	// In real implementation, use UUID or similar
	return ruleID + "-" + filePath + "-" + string(rune(offset))
}

// generateFingerprint generates a fingerprint for deduplication
func generateFingerprint(ruleID, filePath string, offset int) string {
	// Use SHA256 of rule_id + file + offset
	return fmt.Sprintf("%x", sha256.Sum256([]byte(ruleID+filePath+string(rune(offset)))))
}

// extractSnippet extracts a code snippet around the match
func extractSnippet(content string, start, end int) string {
	// Simple snippet extraction - would be more sophisticated in real implementation
	if end > len(content) {
		end = len(content)
	}
	if start < 0 {
		start = 0
	}
	snippet := content[start:end]
	if len(snippet) > 100 {
		return snippet[:100] + "..."
	}
	return snippet
}
