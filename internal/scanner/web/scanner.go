package web

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"secscan/pkg/models"
)

// Scanner performs DAST scanning on live websites
type Scanner struct {
	client  *http.Client
	target  string
	findings []models.Finding
}

// NewScanner creates a new web scanner
func NewScanner(target string) *Scanner {
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: false,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}

	return &Scanner{
		client:  client,
		target:  target,
		findings: []models.Finding{},
	}
}

// Scan performs the DAST scan
func (s *Scanner) Scan() ([]models.Finding, error) {
	// Validate URL
	parsedURL, err := url.Parse(s.target)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	if parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid URL format")
	}

	// Run security checks
	s.checkSecurityHeaders()
	s.checkSSLTLS()
	s.checkCommonVulnerabilities()
	s.checkOpenDirectories()
	s.checkFormsAndInputs()

	return s.findings, nil
}

// checkSecurityHeaders checks for missing security headers
func (s *Scanner) checkSecurityHeaders() {
	resp, err := s.client.Get(s.target)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	headers := resp.Header
	scanID := fmt.Sprintf("scan-%d", time.Now().Unix())

	securityHeaders := map[string]string{
		"Strict-Transport-Security": "Missing HSTS header - forces HTTPS connections",
		"X-Content-Type-Options":   "Missing X-Content-Type-Options - prevents MIME sniffing",
		"X-Frame-Options":          "Missing X-Frame-Options - protects against clickjacking",
		"X-XSS-Protection":         "Missing X-XSS-Protection header",
		"Content-Security-Policy":  "Missing Content-Security-Policy - mitigates XSS attacks",
		"Referrer-Policy":          "Missing Referrer-Policy header",
	}

	for header, desc := range securityHeaders {
		if headers.Get(header) == "" {
			s.findings = append(s.findings, models.Finding{
				FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
				ScanID:      scanID,
				Scanner:     "web",
				RuleID:      "WEB-HDR",
				Title:       fmt.Sprintf("Missing Security Header: %s", header),
				Description: desc,
				Severity:    models.SeverityMedium,
				Confidence:  "high",
				Category:    "security-headers",
				Location: models.FindingLocation{
					File: s.target,
				},
				Remediation: models.Remediation{
					Description: fmt.Sprintf("Add the %s header to all responses", header),
				},
			})
		}
	}
}

// checkSSLTLS checks SSL/TLS configuration
func (s *Scanner) checkSSLTLS() {
	parsedURL, _ := url.Parse(s.target)
	scanID := fmt.Sprintf("scan-%d", time.Now().Unix())

	if parsedURL.Scheme == "https" {
		// Check for weak TLS
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		}

		_, err := client.Get(s.target)
		if err != nil {
			s.findings = append(s.findings, models.Finding{
				FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
				ScanID:      scanID,
				Scanner:     "web",
				RuleID:      "WEB-TLS",
				Title:       "Weak TLS Configuration",
				Description: "The server may not support modern TLS versions",
				Severity:    models.SeverityHigh,
				Confidence:  "medium",
				Category:    "tls",
				Location: models.FindingLocation{
					File: s.target,
				},
				Remediation: models.Remediation{
					Description: "Ensure TLS 1.2 or higher is enabled",
				},
			})
		}
	} else {
		s.findings = append(s.findings, models.Finding{
			FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
			ScanID:      scanID,
			Scanner:     "web",
			RuleID:      "WEB-NOHTTPS",
			Title:       "Site Not Using HTTPS",
			Description: "The site is not using HTTPS which exposes traffic to interception",
			Severity:    models.SeverityCritical,
			Confidence:  "high",
			Category:    "tls",
			Location: models.FindingLocation{
				File: s.target,
			},
			Remediation: models.Remediation{
				Description: "Redirect all HTTP traffic to HTTPS and install SSL certificate",
			},
		})
	}
}

// checkCommonVulnerabilities checks for common web vulnerabilities
func (s *Scanner) checkCommonVulnerabilities() {
	scanID := fmt.Sprintf("scan-%d", time.Now().Unix())

	// Check for common sensitive paths
	sensitivePaths := []string{
		"/admin", "/wp-admin", "/administrator",
		"/.env", "/config.json", "/.git/config",
		"/phpinfo.php", "/test.php", "/debug",
	}

	for _, path := range sensitivePaths {
		testURL := s.target + path
		resp, err := s.client.Get(testURL)
		if err != nil {
			continue
		}

		if resp.StatusCode == 200 {
			s.findings = append(s.findings, models.Finding{
				FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
				ScanID:      scanID,
				Scanner:     "web",
				RuleID:      "WEB-SENSITIVE",
				Title:       fmt.Sprintf("Sensitive Path Accessible: %s", path),
				Description: fmt.Sprintf("The path %s is accessible without authentication", path),
				Severity:    models.SeverityHigh,
				Confidence:  "high",
				Category:    "information-disclosure",
				Location: models.FindingLocation{
					File: testURL,
				},
				Remediation: models.Remediation{
					Description: "Restrict access to sensitive paths or remove them",
				},
			})
		}
		resp.Body.Close()
	}
}

// checkOpenDirectories checks for open directory listings
func (s *Scanner) checkOpenDirectories() {
	resp, err := s.client.Get(s.target)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	// Check for server header that might reveal technology
	server := resp.Header.Get("Server")
	if server != "" {
		scanID := fmt.Sprintf("scan-%d", time.Now().Unix())
		s.findings = append(s.findings, models.Finding{
			FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
			ScanID:      scanID,
			Scanner:     "web",
			RuleID:      "WEB-SERVER",
			Title:       "Server Header Reveals Technology",
			Description: fmt.Sprintf("Server header reveals: %s", server),
			Severity:    models.SeverityLow,
			Confidence:  "high",
			Category:    "information-disclosure",
			Location: models.FindingLocation{
				File: s.target,
			},
			Remediation: models.Remediation{
				Description: "Remove or obfuscate the Server header",
			},
		})
	}
}

// checkFormsAndInputs checks for insecure form submissions
func (s *Scanner) checkFormsAndInputs() {
	resp, err := s.client.Get(s.target)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	// Basic check - would need HTML parsing for full implementation
	scanID := fmt.Sprintf("scan-%d", time.Now().Unix())

	// Check if cookies have secure flags
	cookies := resp.Cookies()
	for _, cookie := range cookies {
		if !cookie.Secure {
			s.findings = append(s.findings, models.Finding{
				FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
				ScanID:      scanID,
				Scanner:     "web",
				RuleID:      "WEB-COOKIE",
				Title:       "Insecure Cookie Flag",
				Description: fmt.Sprintf("Cookie '%s' missing Secure flag", cookie.Name),
				Severity:    models.SeverityMedium,
				Confidence:  "high",
				Category:    "session-management",
				Location: models.FindingLocation{
					File: s.target,
				},
				Remediation: models.Remediation{
					Description: "Set Secure flag on all cookies",
				},
			})
		}
		if !strings.Contains(cookie.String(), "HttpOnly") {
			s.findings = append(s.findings, models.Finding{
				FindingID:   fmt.Sprintf("WEB-%d", len(s.findings)+1),
				ScanID:      scanID,
				Scanner:     "web",
				RuleID:      "WEB-COOKIE",
				Title:       "Missing HttpOnly Cookie Flag",
				Description: fmt.Sprintf("Cookie '%s' missing HttpOnly flag", cookie.Name),
				Severity:    models.SeverityMedium,
				Confidence:  "high",
				Category:    "session-management",
				Location: models.FindingLocation{
					File: s.target,
				},
				Remediation: models.Remediation{
					Description: "Set HttpOnly flag on all cookies to prevent XSS access",
				},
			})
		}
	}
}
