package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"secscan/pkg/models"
)

// loadLastScanFindings loads findings from the last scan
func loadLastScanFindings() []models.Finding {
	data, err := os.ReadFile("D:/AI/security_findings_golang/.last-scan.json")
	if err != nil {
		return []models.Finding{}
	}
	var findings []models.Finding
	json.Unmarshal(data, &findings)
	return findings
}

// newReportCommand creates the report command group
func newReportCommand() *cobra.Command {
	reportCmd := &cobra.Command{
		Use:   "report",
		Short: "Generate reports from scan results",
	}

	reportCmd.AddCommand(newReportGenerateCommand())
	reportCmd.AddCommand(newReportDiffCommand())

	return reportCmd
}

// newReportGenerateCommand creates the report generate command
func newReportGenerateCommand() *cobra.Command {
	var (
		format string
		output string
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a report from the last scan",
		RunE: func(cmd *cobra.Command, args []string) error {
			if format == "" {
				format = "json"
			}

			// Load findings from last scan
			findings := loadLastScanFindings()

			// Create scan summary
			summary := models.ScanSummary{TotalFindings: len(findings)}
			for _, f := range findings {
				switch f.Severity {
				case models.SeverityCritical:
					summary.Critical++
				case models.SeverityHigh:
					summary.High++
				case models.SeverityMedium:
					summary.Medium++
				case models.SeverityLow:
					summary.Low++
				}
			}

			scan := models.Scan{
				ScanID:  fmt.Sprintf("scan-%d", time.Now().Unix()),
				Status:  models.ScanStatusCompleted,
				Summary: summary,
			}

			// Generate report
			var content []byte
			var err error

			switch format {
			case "json":
				content, err = generateJSONReport(scan, findings)
			case "html":
				content, err = generateHTMLReport(scan, findings)
			case "sarif":
				content, err = generateSARIFReport(scan, findings)
			default:
				return fmt.Errorf("unsupported format: %s", format)
			}

			if err != nil {
				return fmt.Errorf("failed to generate report: %w", err)
			}

			// Determine output path
			if output == "" {
				output = fmt.Sprintf("secscan-report.%s", format)
			}

			// Write to file
			err = os.WriteFile(output, content, 0644)
			if err != nil {
				return fmt.Errorf("failed to write report: %w", err)
			}

			fmt.Printf("Report generated: %s\n", output)
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "json", "Report format (json, html, sarif)")
	cmd.Flags().StringVar(&output, "output", "", "Output file path")

	return cmd
}

// generateJSONReport generates a JSON report
func generateJSONReport(scan models.Scan, findings []models.Finding) ([]byte, error) {
	report := struct {
		Scan     models.Scan      `json:"scan"`
		Findings []models.Finding `json:"findings"`
	}{
		Scan:     scan,
		Findings: findings,
	}
	return json.MarshalIndent(report, "", "  ")
}

// generateHTMLReport generates an HTML report
func generateHTMLReport(scan models.Scan, findings []models.Finding) ([]byte, error) {
	html := `<!DOCTYPE html>
<html>
<head>
    <title>SecScan Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        h1 { color: #333; }
        .summary { background: #f5f5f5; padding: 15px; border-radius: 5px; }
        .finding { border: 1px solid #ddd; padding: 10px; margin: 10px 0; }
        .high { border-left: 4px solid #d32f2f; }
        .medium { border-left: 4px solid #f57c00; }
        .low { border-left: 4px solid #0288d1; }
        .critical { border-left: 4px solid #b71c1c; }
    </style>
</head>
<body>
    <h1>SecScan Security Report</h1>
    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Scan ID:</strong> ` + scan.ScanID + `</p>
        <p><strong>Total Findings:</strong> ` + fmt.Sprintf("%d", scan.Summary.TotalFindings) + `</p>
        <p><strong>High:</strong> ` + fmt.Sprintf("%d", scan.Summary.High) + `</p>
    </div>
    <h2>Findings</h2>`

	for _, f := range findings {
		html += fmt.Sprintf(`
    <div class="finding %s">
        <h3>%s</h3>
        <p><strong>Severity:</strong> %s</p>
        <p><strong>Location:</strong> %s:%d</p>
        <p>%s</p>
    </div>`, f.Severity, f.Title, f.Severity, f.Location.File, f.Location.StartLine, f.Description)
	}

	html += `
</body>
</html>`
	return []byte(html), nil
}

// generateSARIFReport generates a SARIF report for GitHub
func generateSARIFReport(scan models.Scan, findings []models.Finding) ([]byte, error) {
	sarif := map[string]interface{}{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":    "SecScan",
						"version": "1.0.0",
					},
				},
				"results": generateSARIFResults(findings),
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// generateSARIFResults converts findings to SARIF format
func generateSARIFResults(findings []models.Finding) []map[string]interface{} {
	results := []map[string]interface{}{}
	for _, f := range findings {
		results = append(results, map[string]interface{}{
			"ruleId":  f.RuleID,
			"level":   map[models.Severity]string{models.SeverityCritical: "error", models.SeverityHigh: "error", models.SeverityMedium: "warning", models.SeverityLow: "note"}[f.Severity],
			"message": map[string]string{"text": f.Description},
			"locations": []map[string]interface{}{
				{
					"physicalLocation": map[string]interface{}{
						"artifactLocation": map[string]string{"uri": f.Location.File},
						"region":          map[string]int{"startLine": f.Location.StartLine},
					},
				},
			},
		})
	}
	return results
}

// newReportDiffCommand creates the report diff command
func newReportDiffCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "diff <scan-id-1> <scan-id-2>",
		Short: "Compare two scans and show differences",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Comparing scans %s and %s...\n", args[0], args[1])
			// Placeholder - would compare scans and show diff
			return nil
		},
	}
}
