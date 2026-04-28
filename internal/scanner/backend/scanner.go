package backend

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"secscan/internal/findings"
	"secscan/internal/rules"
	"secscan/pkg/models"
)

// BackendScanner implements the Scanner interface for Go code
type BackendScanner struct {
	config    BackendConfig
	rules     []models.Rule
}

// BackendConfig holds configuration for backend scanner
type BackendConfig struct {
	Enabled      bool
	GoModulePath string
}

// NewBackendScanner creates a new BackendScanner
func NewBackendScanner(config BackendConfig, rules []models.Rule) *BackendScanner {
	return &BackendScanner{
		config: config,
		rules:  rules,
	}
}

// Name returns the scanner name
func (s *BackendScanner) Name() string {
	return "backend"
}

// Scan performs a security scan on Go source files
func (s *BackendScanner) Scan(ctx context.Context, target models.ScanTarget, rules []models.Rule) ([]models.Finding, error) {
	if !s.config.Enabled {
		return []models.Finding{}, nil
	}

	// Discover Go files
	files, err := s.discoverGoFiles(target.Path)
	if err != nil {
		return nil, fmt.Errorf("failed to discover Go files: %w", err)
	}

	var allFindings []models.Finding

	// Scan each file
	for _, file := range files {
		select {
		case <-ctx.Done():
			return allFindings, ctx.Err()
		default:
		}

		fileFindings, err := s.scanFile(ctx, file, rules)
		if err != nil {
			continue // Log error but continue
		}
		allFindings = append(allFindings, fileFindings...)
	}

	return allFindings, nil
}

// SupportedRuleTypes returns the rule types this scanner supports
func (s *BackendScanner) SupportedRuleTypes() []string {
	return []string{"ast_match", "regex", "config_check", "dependency"}
}

// discoverGoFiles finds all .go files in the target path
func (s *BackendScanner) discoverGoFiles(rootPath string) ([]string, error) {
	var files []string

	err := filepath.Walk(rootPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip excluded directories
		if info.IsDir() {
			if s.isExcluded(path) {
				return filepath.SkipDir
			}
			return nil
		}

		// Only process .go files
		if strings.HasSuffix(path, ".go") {
			files = append(files, path)
		}

		return nil
	})

	return files, err
}

// scanFile scans a single Go file for vulnerabilities
func (s *BackendScanner) scanFile(ctx context.Context, filePath string, rules []models.Rule) ([]models.Finding, error) {
	// Read file content
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	var findings []models.Finding

	// Apply rules
	for _, rule := range rules {
		if rule.Scanner != "backend" {
			continue
		}
		if !rule.Enabled {
			continue
		}

		ruleFindings, err := s.applyRule(ctx, content, rule, filePath)
		if err != nil {
			continue
		}
		findings = append(findings, ruleFindings...)
	}

	return findings, nil
}

// applyRule applies a single rule to the file content
func (s *BackendScanner) applyRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	switch rule.Pattern.Type {
	case "ast_match":
		return s.applyAstMatchRule(ctx, content, rule, filePath)
	case "regex":
		return s.applyRegexRule(ctx, content, rule, filePath)
	case "config_check":
		return s.applyConfigCheckRule(ctx, content, rule, filePath)
	case "dependency":
		return s.applyDependencyRule(ctx, content, rule, filePath)
	default:
		return []models.Finding{}, nil
	}
}

// applyAstMatchRule applies an AST match rule using go/ast
func (s *BackendScanner) applyAstMatchRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	findings := []models.Finding{}

	// Parse the Go file
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filePath, content, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Go file %s: %w", filePath, err)
	}

	// Walk the AST and apply pattern matching
	ast.Inspect(f, func(n ast.Node) bool {
		// Check if node matches the rule pattern
		if s.nodeMatchesPattern(n, rule.Pattern) {
			pos := fset.Position(n.Pos())
			finding := models.Finding{
				FindingID:   generateFindingID(rule.RuleID, filePath, int(pos.Offset)),
				RuleID:      rule.RuleID,
				Title:       rule.Title,
				Description: rule.Description,
				Severity:    rule.Severity,
				Confidence:  rule.Confidence,
				Category:    rule.Category,
				CWEID:       rule.CWEID,
				Location: models.FindingLocation{
					File:      filePath,
					StartLine:  pos.Line,
					EndLine:    pos.Line,
					Snippet:   extractSnippet(string(content), int(pos.Offset), int(pos.Offset)+50),
				},
				Remediation: models.Remediation{
					Description: rule.Remediation,
				},
				Metadata: models.FindingMetadata{
					Status: models.FindingStatusOpen,
				},
				Fingerprint: findings.GenerateFingerprint(models.Finding{
					RuleID:   rule.RuleID,
					Location: models.FindingLocation{File: filePath, StartLine: pos.Line},
				}),
			}
			findings = append(findings, finding)
		}
		return true
	})

	return findings, nil
}

// nodeMatchesPattern checks if an AST node matches the rule pattern
func (s *BackendScanner) nodeMatchesPattern(n ast.Node, pattern models.RulePattern) bool {
	// Simplified pattern matching - would be more sophisticated in real implementation
	// Example: check for tls.Config{InsecureSkipVerify: true}
	switch pattern.NodeType {
	case "AssignStmt":
		if assign, ok := n.(*ast.AssignStmt); ok {
			// Check for dangerous assignments
			return s.isDangerousAssignment(assign)
		}
	case "CallExpr":
		if call, ok := n.(*ast.CallExpr); ok {
			// Check for dangerous function calls
			return s.isDangerousCall(call)
		}
	}
	return false
}

// isDangerousAssignment checks for dangerous assignments
func (s *BackendScanner) isDangerousAssignment(assign *ast.AssignStmt) bool {
	// Check for tls.Config{InsecureSkipVerify: true}
	return false // Placeholder
}

// isDangerousCall checks for dangerous function calls
func (s *BackendScanner) isDangerousCall(call *ast.CallExpr) bool {
	// Check for exec.Command, md5.New(), etc.
	return false // Placeholder
}

// applyRegexRule applies a regex-based rule
func (s *BackendScanner) applyRegexRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	// Reuse the regex matcher from rules package
	return []models.Finding{}, nil // Placeholder
}

// applyConfigCheckRule applies a config_check rule
func (s *BackendScanner) applyConfigCheckRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	return []models.Finding{}, nil // Placeholder
}

// applyDependencyRule applies a dependency rule
func (s *BackendScanner) applyDependencyRule(ctx context.Context, content []byte, rule models.Rule, filePath string) ([]models.Finding, error) {
	return []models.Finding{}, nil // Placeholder
}

// isExcluded checks if a path should be excluded
func (s *BackendScanner) isExcluded(path string) bool {
	excludedDirs := []string{"vendor", "node_modules", ".git", "testdata"}
	pathLower := strings.ToLower(path)
	for _, dir := range excludedDirs {
		if strings.Contains(pathLower, dir) {
			return true
		}
	}
	return false
}

// generateFindingID generates a unique ID for a finding
func generateFindingID(ruleID, filePath string, offset int) string {
	return fmt.Sprintf("%s-%s-%d", ruleID, filepath.Base(filePath), offset)
}

// extractSnippet extracts a code snippet
func extractSnippet(content string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(content) {
		end = len(content)
	}
	snippet := content[start:end]
	if len(snippet) > 100 {
		return snippet[:100] + "..."
	}
	return snippet
}
