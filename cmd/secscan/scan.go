package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"secscan/internal/scanner/frontend"
	"secscan/internal/scanner/web"
	"secscan/pkg/models"
)

// lastScanFindings stores findings for report generation
var lastScanFindings []models.Finding

// saveFindingsForReport saves findings to a temp file for report generation
func saveFindingsForReport(findings []models.Finding) {
	lastScanFindings = findings
	data, _ := json.Marshal(findings)
	os.WriteFile("D:/AI/security_findings_golang/.last-scan.json", data, 0644)
}

// newScanCommand creates the scan command
func newScanCommand() *cobra.Command {
	var (
		scanFrontend  bool
		scanBackend   bool
		scanDatabase  bool
		profile   string
		targetPath string
		targetURL  string
		timeout   string
	)

	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a security scan on the target",
		Long: `Run a security scan on the specified target path or URL.
Supports SAST scanning (frontend, backend) and DAST scanning (live websites).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// If URL is provided, run web scanner (DAST)
			if targetURL != "" {
				fmt.Printf("Starting DAST scan on: %s\n", targetURL)
				wScanner := web.NewScanner(targetURL)
				findings, err := wScanner.Scan()
				if err != nil {
					return fmt.Errorf("web scan failed: %w", err)
				}

				// Display results
				displayFindings(findings)

				// Save findings for report generation
				saveFindingsForReport(findings)
				return nil
			}

			// Otherwise run SAST scanners
			fmt.Printf("Starting SAST scan on: %s\n", targetPath)
			allFindings := []models.Finding{}

			if scanFrontend || (!scanFrontend && !scanBackend && !scanDatabase) {
				fScanner := frontend.NewScanner(targetPath)
				findings, err := fScanner.Scan()
				if err != nil {
					return fmt.Errorf("frontend scan failed: %w", err)
				}
				allFindings = append(allFindings, findings...)
			}

			// Display results
			displayFindings(allFindings)

			// Save findings for report generation
			saveFindingsForReport(allFindings)
			return nil
		},
	}

	// Flags
	scanCmd.Flags().BoolVar(&scanFrontend, "frontend", false, "Scan frontend code only")
	scanCmd.Flags().BoolVar(&scanBackend, "backend", false, "Scan backend code only")
	scanCmd.Flags().BoolVar(&scanDatabase, "database", false, "Scan database only")
	scanCmd.Flags().StringVar(&profile, "profile", "default", "Scan profile (default, strict, quick)")
	scanCmd.Flags().StringVar(&targetPath, "path", ".", "Target directory to scan")
	scanCmd.Flags().StringVar(&targetURL, "url", "", "Target URL for DAST scanning")
	scanCmd.Flags().StringVar(&timeout, "timeout", "10m", "Scan timeout")

	return scanCmd
}

// runScan runs a security scan
func runScan(ctx context.Context, scan models.Scan) (*models.Scan, error) {
	// This is a placeholder - actual implementation would:
	// 1. Load config
	// 2. Create store
	// 3. Create orchestrator
	// 4. Register scanners
	// 5. Run scan
	scan.ScanID = "scan-001"
	scan.Status = models.ScanStatusCompleted
	scan.Summary = models.ScanSummary{TotalFindings: 0}
	return &scan, nil
}

// displayScanResults displays scan results
func displayScanResults(scan *models.Scan) {
	fmt.Printf("\nScan Complete: %s\n", scan.ScanID)
	fmt.Printf("Status: %s\n", scan.Status)
	fmt.Printf("Duration: %d ms\n", scan.DurationMs)
	fmt.Printf("\nFindings Summary:\n")
	fmt.Printf("  Critical: %d\n", scan.Summary.Critical)
	fmt.Printf("  High:     %d\n", scan.Summary.High)
	fmt.Printf("  Medium:   %d\n", scan.Summary.Medium)
	fmt.Printf("  Low:      %d\n", scan.Summary.Low)
	fmt.Printf("  Info:     %d\n", scan.Summary.Info)
	fmt.Printf("  Total:    %d\n", scan.Summary.TotalFindings)
}

// displayFindings displays web scan findings
func displayFindings(findings []models.Finding) {
	summary := models.ScanSummary{}
	for _, f := range findings {
		summary.TotalFindings++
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

	fmt.Printf("\nScan Complete\n")
	fmt.Printf("\nFindings Summary:\n")
	fmt.Printf("  Critical: %d\n", summary.Critical)
	fmt.Printf("  High:     %d\n", summary.High)
	fmt.Printf("  Medium:   %d\n", summary.Medium)
	fmt.Printf("  Low:      %d\n", summary.Low)
	fmt.Printf("  Info:     %d\n", summary.Info)
	fmt.Printf("  Total:    %d\n", summary.TotalFindings)

	if len(findings) > 0 {
		fmt.Printf("\nFindings:\n")
		for i, f := range findings {
			fmt.Printf("\n[%d] %s\n", i+1, f.Title)
			fmt.Printf("    Severity: %s\n", f.Severity)
			fmt.Printf("    Rule ID:  %s\n", f.RuleID)
			fmt.Printf("    Location: %s\n", f.Location.File)
			if f.Description != "" {
				fmt.Printf("    Desc:     %s\n", f.Description)
			}
		}
	}
}
