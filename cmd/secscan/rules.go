package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newRulesCommand creates the rules command group
func newRulesCommand() *cobra.Command {
	rulesCmd := &cobra.Command{
		Use:   "rules",
		Short: "Manage scanning rules",
	}

	rulesCmd.AddCommand(newRulesListCommand())
	rulesCmd.AddCommand(newRulesEnableCommand())
	rulesCmd.AddCommand(newRulesDisableCommand())
	rulesCmd.AddCommand(newRulesImportCommand())

	return rulesCmd
}

// newRulesListCommand creates the rules list command
func newRulesListCommand() *cobra.Command {
	var (
		scanner string
		enabled string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Listing rules...")
			// Placeholder - would list rules from store
			return nil
		},
	}

	cmd.Flags().StringVar(&scanner, "scanner", "", "Filter by scanner (frontend,backend,database)")
	cmd.Flags().StringVar(&enabled, "enabled", "", "Filter by enabled status (true/false)")

	return cmd
}

// newRulesEnableCommand creates the rules enable command
func newRulesEnableCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "enable <rule-id>",
		Short: "Enable a rule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Enabling rule %s...\n", args[0])
			// Placeholder - would enable rule in store
			return nil
		},
	}
}

// newRulesDisableCommand creates the rules disable command
func newRulesDisableCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "disable <rule-id>",
		Short: "Disable a rule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Disabling rule %s...\n", args[0])
			// Placeholder - would disable rule in store
			return nil
		},
	}
}

// newRulesImportCommand creates the rules import command
func newRulesImportCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "import <directory>",
		Short: "Import custom rules from directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Importing rules from %s...\n", args[0])
			// Placeholder - would import rules from YAML files
			return nil
		},
	}
}
