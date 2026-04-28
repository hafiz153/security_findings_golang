package frontend

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"secscan/internal/findings"
	"secscan/internal/rules"
	"secscan/pkg/models"
)

// FrontendScanner implements the Scanner interface for frontend code
type FrontendScanner struct {
	config    FrontendConfig
	rules     []models.Rule
}

// FrontendConfig holds configuration for frontend scanner
type FrontendConfig struct {
	Enabled    bool
	Extensions []string
	Framework  string
}

// NewFrontendScanner creates a new FrontendScanner
func NewFrontendScanner(config FrontendConfig, rules []models.Rule) *FrontendScanner {
	return &FrontendScanner{
		config: config,
		rules:  rules,
	}
}

// Name returns the scanner name
func (s *FrontendScanner) Name() string {
	return "frontend"
}

// Scan performs a security scan on frontend files
func (s *FrontendScanner) Scan(ctx context.Context, target models.ScanTarget, rules []models.Rule) ([]models.Finding, error) {
	if !s.config.Enabled {
		return []models.Finding{}, nil
	}

	// Discover files to scan
	files, err := s.discoverFiles(target.Path)
	if err != nil {
		return nil, fmt.Errorf("failed to discover files: %w", err)
	}

	// Load rules for frontend scanner
	frontendRules := s.getEnabledRules()

	var allFindings []models.Finding

	// Scan each file
	for _, file := range files {
		select {
		case <-ctx.Done():
			return allFindings, ctx.Err()
		default:
		}

		fileFindings, err := s.scanFile(ctx, file, frontendRules)
		if err != nil {
			// Log error but continue with other files
			continue
		}
		allFindings = append(allFindings, fileFindings...)
	}

	return allFindings, nil
}

// SupportedRuleTypes returns the rule types this scanner supports
func (s *FrontendScanner) SupportedRuleTypes() []string {
	return []string{"ast_match", "regex", "dependency"}
}

// discoverFiles finds frontend files to scan
func (s *FrontendScanner) discoverFiles(rootPath string) ([]string, error) {
	var files []string

	err := filepath.WalkDir(rootPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Skip directories
		if d.IsDir() {
			// Skip excluded directories
			if s.isExcluded(path) {
				return filepath.SkipDir
			}
			return nil
		}

		// Check if file extension is supported
		ext := strings.ToLower(filepath.Ext(path))
		for _, supportedExt := range s.config.Extensions {
			if ext == supportedExt {
				files = append(files, path)
				break
			}
		}

		return nil
	})

	return files, err
}

// applyRule applies a single rule to the file content
func (s *FrontendScanner) applyRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	switch rule.Pattern.Type {
	case "ast_match":
		return s.applyAstMatchRule(ctx, content, rule, filePath)
	case "regex":
		return s.applyRegexRule(ctx, content, rule, filePath)
	case "dependency":
		return s.applyDependencyRule(ctx, content, rule, filePath)
	default:
		return []models.Finding{}, nil
	}
}

// applyAstMatchRule applies an AST match rule using tree-sitter
func (s *FrontendScanner) applyAstMatchRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Placeholder for tree-sitter AST matching
	// In real implementation, would parse JS/TS with tree-sitter and match patterns
	return []models.Finding{}, nil
}

// applyDependencyRule applies a dependency rule (checks package.json for vulnerabilities)
func (s *FrontendScanner) applyDependencyRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Placeholder for dependency scanning
	// Would parse package.json and check against advisory DB
	return []models.Finding{}, nil
}

// getLineNumber calculates the line number from a byte offset
func getLineNumber(content []byte, offset int) int {
	if offset <= 0 || offset > len(content) {
		return 1
	}
	line := 1
	for i := 0; i < offset; i++ {
		if content[i] == '\n' {
			line++
		}
	}
	return line
}

// getSnippet extracts a code snippet around the match
func getSnippet(content []byte, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(content) {
		end = len(content)
	}
	snippet := string(content[start:end])
	if len(snippet) > 100 {
		return snippet[:100] + "..."
	}
	return snippet
}

// generateFindingID generates a unique ID for a finding
func generateFindingID(ruleID, filePath string, offset int) string {
	return fmt.Sprintf("%s-%s-%d", ruleID, filepath.Base(filePath), offset)
}

	// Find all matches
	contentStr := string(content)
	matches := re.FindAllStringIndex(contentStr, -1)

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
				StartLine:  getLineNumber(content, match[0]),
				EndLine:    getLineNumber(content, match[1]),
				Snippet:   getSnippet(content, match[0], match[1]),
			},
			Remediation: models.Remediation{
				Description: rule.Remediation,
			},
			Metadata: models.FindingMetadata{
				Status: models.FindingStatusOpen,
			},
			Fingerprint: GenerateFingerprint(models.Finding{
				RuleID: rule.RuleID,
				Location: models.FindingLocation{File: filePath, StartLine: getLineNumber(content, match[0])},
			}),
		}
		findings = append(findings, finding)
	}

	return findings, nil
}

	var findings []models.Finding

	// Apply each rule
	for _, rule := range rules {
		ruleFindings, err := s.applyRule(ctx, content, rule, filePath)
		if err != nil {
			continue
		}
		findings = append(findings, ruleFindings...)
	}

	return findings, nil
}

// applyRule applies a single rule to the file content
func (s *FrontendScanner) applyRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	switch rule.Pattern.Type {
	case "ast_match":
		return s.applyAstMatchRule(ctx, content, rule, filePath)
	case "regex":
		return s.applyRegexRule(ctx, content, rule, filePath)
	case "dependency":
		return s.applyDependencyRule(ctx, content, rule, filePath)
	default:
		return []models.Finding{}, nil
	}
}

// getEnabledRules returns enabled rules for this scanner
func (s *FrontendScanner) getEnabledRules() []models.Rule {
	var enabled []models.Rule
	for _, r := range s.rules {
		if r.Enabled && r.Scanner == "frontend" {
			enabled = append(enabled, r)
		}
	}
	return enabled
}

// isExcluded checks if a path should be excluded
func (s *FrontendScanner) isExcluded(path string) bool {
	// Common excluded directories
	excludedDirs := []string{"node_modules", "vendor", "dist", "build", ".git", "coverage"}
	pathLower := strings.ToLower(path)
	for _, dir := range excludedDirs {
		if strings.Contains(pathLower, dir) {
			return true
		}
	}
	return false
}
