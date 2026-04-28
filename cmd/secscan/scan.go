package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"secscan/pkg/models"
)

// newScanCommand creates the scan command
func newScanCommand() *cobra.Command {
	var (
		frontend  bool
		backend   bool
		database  bool
		profile   string
		targetPath string
		timeout   string
	)

	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a security scan on the target",
		Long: `Run a security scan on the specified target path or MongoDB instance.
Supports scanning frontend (JS/TS), backend (Go), and database (MongoDB).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Determine which scanners to run
			scanners := []string{}
			if frontend || (!frontend && !backend && !database) {
				scanners = append(scanners, "frontend")
			}
			if backend || (!frontend && !backend && !database) {
				scanners = append(scanners, "backend")
			}
			if database || (!frontend && !backend && !database) {
				scanners = append(scanners, "database")
			}

			// Create scan
			scan := models.Scan{
				ScanType: scanners,
				Target: models.ScanTarget{
					Path: targetPath,
				},
				Profile: profile,
			}

			// Run scan
			fmt.Println("Starting security scan...")
			result, err := runScan(context.Background(), scan)
			if err != nil {
				return fmt.Errorf("scan failed: %w", err)
			}

			// Display results
			displayScanResults(result)
			return nil
		},
	}

	// Flags
	scanCmd.Flags().BoolVar(&frontend, "frontend", false, "Scan frontend code only")
	scanCmd.Flags().BoolVar(&backend, "backend", false, "Scan backend code only")
	scanCmd.Flags().BoolVar(&database, "database", false, "Scan database only")
	scanCmd.Flags().StringVar(&profile, "profile", "default", "Scan profile (default, strict, quick)")
	scanCmd.Flags().StringVar(&targetPath, "path", ".", "Target directory to scan")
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
