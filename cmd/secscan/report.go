package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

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
		format  string
		output  string
		scanID string
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a report from scan results",
		RunE: func(cmd *cobra.Command, args []string) error {
			if format == "" {
				format = "json" // Would get from config
			}
			fmt.Printf("Generating %s report...\n", format)
			// Placeholder - would generate and save report
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "", "Report format (json,html,sarif)")
	cmd.Flags().StringVar(&output, "output", "", "Output file path")
	cmd.Flags().StringVar(&scanID, "scan-id", "", "Scan ID (defaults to latest)")

	return cmd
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
