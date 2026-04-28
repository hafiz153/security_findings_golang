package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newHistoryCommand creates the history command
func newHistoryCommand() *cobra.Command {
	var limit int

	cmd := &cobra.Command{
		Use:   "history",
		Short: "Show scan history",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Scan history:")
			// Placeholder - would query store for past scans
			return nil
		},
	}

	cmd.Flags().IntVar(&limit, "limit", 10, "Maximum number of scans to show")

	return cmd
}

// newTrendsCommand creates the trends command
func newTrendsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "trends",
		Short: "Show vulnerability trends over time",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Vulnerability trends:")
			// Placeholder - would show trend chart/data
			return nil
		},
	}
}
