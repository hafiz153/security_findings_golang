package frontend

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"secscan/pkg/models"
)

// Scanner scans frontend code for vulnerabilities
type Scanner struct {
	target   string
	findings []models.Finding
}

// NewScanner creates a new frontend scanner
func NewScanner(target string) *Scanner {
	return &Scanner{
		target:   target,
		findings: []models.Finding{},
	}
}

// Scan performs the frontend security scan
func (s *Scanner) Scan() ([]models.Finding, error) {
	scanID := fmt.Sprintf("scan-%d", time.Now().Unix())

	// Read and scan files
	err := s.scanDirectory(s.target, scanID)
	if err != nil {
		return nil, err
	}

	return s.findings, nil
}

// scanDirectory recursively scans directories for JS/TS files
func (s *Scanner) scanDirectory(root string, scanID string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}

		// Check if JS/TS file
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" {
			s.scanFile(path, scanID)
		}
		return nil
	})
}

// scanFile scans a single file for vulnerabilities
func (s *Scanner) scanFile(filePath string, scanID string) {
	file, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNum := 0

	// Regex patterns for vulnerabilities
	patterns := []struct {
		pattern  *regexp.Regexp
		ruleID   string
		title    string
		severity models.Severity
		desc     string
	}{
		{
			regexp.MustCompile(`innerHTML\s*=`),
			"FE-001", "XSS via innerHTML", models.SeverityHigh,
			"Use of innerHTML can lead to XSS if unsanitized input is used",
		},
		{
			regexp.MustCompile(`outerHTML\s*=`),
			"FE-001B", "XSS via outerHTML", models.SeverityHigh,
			"Use of outerHTML can lead to XSS if unsanitized input is used",
		},
		{
			regexp.MustCompile(`\.html\s*\(`),
			"FE-001C", "XSS via jQuery html()", models.SeverityHigh,
			"jQuery html() can lead to XSS if unsanitized input is used",
		},
		{
			regexp.MustCompile(`eval\s*\(`),
			"FE-002", "Use of eval()", models.SeverityCritical,
			"eval() can execute arbitrary code and is a security risk",
		},
		{
			regexp.MustCompile(`document\.write\s*\(`),
			"FE-002B", "Use of document.write()", models.SeverityHigh,
			"document.write() can lead to XSS vulnerabilities",
		},
		{
			regexp.MustCompile(`document\.cookie\s*=`),
			"FE-003", "Insecure Cookie Setting", models.SeverityMedium,
			"Cookie set without Secure or HttpOnly flags",
		},
		{
			regexp.MustCompile(`password\s*===?\s*["'][^"']+["']`),
			"FE-004", "Hardcoded Password", models.SeverityHigh,
			"Hardcoded password detected in source code",
		},
		{
			regexp.MustCompile(`(api[_]?key|secret|token)\s*[:=]\s*["'][^"']+["']`),
			"FE-005", "Hardcoded API Key/Secret", models.SeverityCritical,
			"Hardcoded API key or secret detected in source code",
		},
		{
			regexp.MustCompile(`setTimeout\s*\(\s*["']`),
			"FE-006", "setTimeout with string (like eval)", models.SeverityHigh,
			"Passing a string to setTimeout evaluates it like eval()",
		},
		{
			regexp.MustCompile(`javascript\s*:`),
			"FE-007", "javascript: URI", models.SeverityHigh,
			"javascript: URIs can lead to XSS vulnerabilities",
		},
	}

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, p := range patterns {
			if p.pattern.MatchString(line) {
				s.findings = append(s.findings, models.Finding{
					FindingID:   fmt.Sprintf("FE-%d", len(s.findings)+1),
					ScanID:      scanID,
					Scanner:     "frontend",
					RuleID:      p.ruleID,
					Title:       p.title,
					Description: p.desc,
					Severity:    p.severity,
					Confidence:  "high",
					Category:    "security",
					Location: models.FindingLocation{
						File:      filePath,
						StartLine: lineNum,
						Snippet:   strings.TrimSpace(line),
					},
					Remediation: models.Remediation{
						Description: "Review and refactor to use safer alternatives",
					},
				})
			}
		}
	}
}
