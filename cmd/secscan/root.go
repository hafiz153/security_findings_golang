package main

import (
	"os"

	"github.com/spf13/cobra"
)

var (
	// Global flags
	mongoURI  string
	dbName    string
	verbose   bool
	quiet     bool
	noColor   bool
	timeout   string
)

func main() {
	if err := NewRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}

// NewRootCommand creates the root cobra command
func NewRootCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "secscan",
		Short: "SecScan - Security Scanning Platform for Frontend, Backend, and Database",
		Long: `SecScan is a CLI-first security scanning tool that performs Static 
Application Security Testing (SAST), dependency analysis (SCA), and configuration 
auditing across frontend, backend, and database layers.`,
	}

	// Global flags
	rootCmd.PersistentFlags().StringVar(&mongoURI, "mongo-uri", "mongodb://localhost:27017", "MongoDB connection URI")
	rootCmd.PersistentFlags().StringVar(&dbName, "db-name", "secscan", "Database name")
	rootCmd.PersistentFlags().BoolVar(&verbose, "verbose", false, "Verbose output")
	rootCmd.PersistentFlags().BoolVar(&quiet, "quiet", false, "Minimal output (exit code only)")
	rootCmd.PersistentFlags().BoolVar(&noColor, "no-color", false, "Disable colored output")
	rootCmd.PersistentFlags().StringVar(&timeout, "timeout", "10m", "Scan timeout (default: 10m)")

	// Add subcommands
	rootCmd.AddCommand(newScanCommand())
	rootCmd.AddCommand(newFindingsCommand())
	rootCmd.AddCommand(newReportCommand())
	rootCmd.AddCommand(newRulesCommand())
	rootCmd.AddCommand(newConfigCommand())
	rootCmd.AddCommand(newHistoryCommand())
	rootCmd.AddCommand(newServeCommand())

	return rootCmd
}
