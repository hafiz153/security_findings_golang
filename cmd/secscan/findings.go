package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newFindingsCommand creates the findings command group
func newFindingsCommand() *cobra.Command {
	findingsCmd := &cobra.Command{
		Use:   "findings",
		Short: "Manage and view scan findings",
	}

	findingsCmd.AddCommand(newFindingsListCommand())
	findingsCmd.AddCommand(newFindingsGetCommand())
	findingsCmd.AddCommand(newFindingsUpdateCommand())

	return findingsCmd
}

// newFindingsListCommand creates the findings list command
func newFindingsListCommand() *cobra.Command {
	var (
		severity string
		scanner  string
		status   string
		ruleID   string
		limit    int
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List findings from scans",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Listing findings...")
			// Placeholder - would query store and display findings
			return nil
		},
	}

	cmd.Flags().StringVar(&severity, "severity", "", "Filter by severity (critical,high,medium,low,info)")
	cmd.Flags().StringVar(&scanner, "scanner", "", "Filter by scanner (frontend,backend,database)")
	cmd.Flags().StringVar(&status, "status", "", "Filter by status (open,resolved,false_positive)")
	cmd.Flags().StringVar(&ruleID, "rule-id", "", "Filter by rule ID")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of findings to return")

	return cmd
}

// newFindingsGetCommand creates the findings get command
func newFindingsGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get <finding-id>",
		Short: "Get details of a specific finding",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Getting finding %s...\n", args[0])
			// Placeholder - would fetch and display finding details
			return nil
		},
	}
}

// newFindingsUpdateCommand creates the findings update command
func newFindingsUpdateCommand() *cobra.Command {
	var status string

	cmd := &cobra.Command{
		Use:   "update <finding-id>",
		Short: "Update finding status",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if status == "" {
				return fmt.Errorf("--status flag is required")
			}
			fmt.Printf("Updating finding %s status to %s...\n", args[0], status)
			// Placeholder - would update finding status in store
			return nil
		},
	}

	cmd.Flags().StringVar(&status, "status", "", "New status (open,resolved,false_positive,accepted_risk)")

	return cmd
}
