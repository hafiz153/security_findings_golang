package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// newConfigCommand creates the config command group
func newConfigCommand() *cobra.Command {
	configCmd := &cobra.Command{
		Use:   "config",
		Short: "Manage SecScan configuration",
	}

	configCmd.AddCommand(newConfigInitCommand())
	configCmd.AddCommand(newConfigShowCommand())
	configCmd.AddCommand(newConfigSetCommand())

	return configCmd
}

// newConfigInitCommand creates the config init command
func newConfigInitCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize .secscan.yaml in current directory",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Copy example config to .secscan.yaml
			examplePath := filepath.Join(".secscan.yaml.example")
			if _, err := os.Stat(examplePath); os.IsNotExist(err) {
				return fmt.Errorf("example config not found at %s", examplePath)
			}

			data, err := os.ReadFile(examplePath)
			if err != nil {
				return fmt.Errorf("failed to read example config: %w", err)
			}

			err = os.WriteFile(".secscan.yaml", data, 0644)
			if err != nil {
				return fmt.Errorf("failed to write config file: %w", err)
			}

			fmt.Println("Created .secscan.yaml in current directory")
			return nil
		},
	}
}

// newConfigShowCommand creates the config show command
func newConfigShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show current configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Current configuration:")
			// Placeholder - would load and display config
			return nil
		},
	}
}

// newConfigSetCommand creates the config set command
func newConfigSetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set a configuration value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]
			value := args[1]

			v := viper.New()
			v.SetConfigName(".secscan")
			v.SetConfigType("yaml")
			v.AddConfigPath(".")

			if err := v.ReadInConfig(); err != nil {
				return fmt.Errorf("failed to read config: %w", err)
			}

			v.Set(key, value)
			if err := v.WriteConfig(); err != nil {
				return fmt.Errorf("failed to write config: %w", err)
			}

			fmt.Printf("Set %s = %s\n", key, value)
			return nil
		},
	}
}
