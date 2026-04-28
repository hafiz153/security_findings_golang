package report

import (
	"context"
	"html/template"
	"os"
	"path/filepath"
	"secscan/pkg/models"
)

// HTMLReportGenerator generates HTML reports
type HTMLReportGenerator struct {
	templatePath string
}

// NewHTMLReportGenerator creates a new HTML report generator
func NewHTMLReportGenerator() *HTMLReportGenerator {
	return &HTMLReportGenerator{
		templatePath: filepath.Join("internal", "report", "templates", "report.html.tmpl"),
	}
}

// Generate creates an HTML report from scan results
func (g *HTMLReportGenerator) Generate(ctx context.Context, scan *models.Scan, findings []models.Finding) ([]byte, error) {
	// Load template
	tmpl, err := template.ParseFiles(g.templatePath)
	if err != nil {
		// Fallback: use embedded template
		tmpl, err = template.New("report").Parse(defaultHTMLTemplate)
		if err != nil {
			return nil, err
		}
	}

	// Prepare data
	data := struct {
		Scan    *models.Scan
		Findings []models.Finding
		SeverityOrder map[string]int
	}{
		Scan:    scan,
		Findings: findings,
		SeverityOrder: map[string]int{
			"critical": 0,
			"high":     1,
			"medium":   2,
			"low":      3,
			"info":     4,
		},
	}

	// Execute template
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// Format returns the format name
func (g *HTMLReportGenerator) Format() string {
	return "html"
}

// defaultHTMLTemplate is a fallback template if the file is not found
const defaultHTMLTemplate = `
<!DOCTYPE html>
<html>
<head>
    <title>SecScan Report - {{.Scan.ScanID}}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .critical { color: #d32f2f; }
        .high { color: #f57c00; }
        .medium { color: #fbc02d; }
        .low { color: #689f38; }
        .info { color: #1976d2; }
        .finding { border: 1px solid #ddd; padding: 10px; margin: 10px 0; }
        .severity-badge { padding: 2px 8px; border-radius: 3px; color: white; }
    </style>
</head>
<body>
    <h1>SecScan Security Report</h1>
    <p><strong>Scan ID:</strong> {{.Scan.ScanID}}</p>
    <p><strong>Status:</strong> {{.Scan.Status}}</p>
    <p><strong>Duration:</strong> {{.Scan.DurationMs}} ms</p>
    
    <h2>Summary</h2>
    <ul>
        <li class="critical">Critical: {{.Scan.Summary.Critical}}</li>
        <li class="high">High: {{.Scan.Summary.High}}</li>
        <li class="medium">Medium: {{.Scan.Summary.Medium}}</li>
        <li class="low">Low: {{.Scan.Summary.Low}}</li>
        <li class="info">Info: {{.Scan.Summary.Info}}</li>
    </ul>
    
    <h2>Findings ({{len .Findings}})</h2>
    {{range .Findings}}
    <div class="finding">
        <h3 class="{{.Severity}}">{{.Title}} <span class="severity-badge {{.Severity}}">{{.Severity}}</span></h3>
        <p><strong>Rule ID:</strong> {{.RuleID}}</p>
        <p><strong>Scanner:</strong> {{.Scanner}}</p>
        <p><strong>File:</strong> {{.Location.File}}:{{.Location.StartLine}}</p>
        <p>{{.Description}}</p>
        {{if .Remediation.Description}}<p><strong>Remediation:</strong> {{.Remediation.Description}}</p>{{end}}
    </div>
    {{else}}
    <p>No findings to display.</p>
    {{end}}
</body>
</html>
`
