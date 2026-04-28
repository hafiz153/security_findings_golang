package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

// newServeCommand creates the serve command
func newServeCommand() *cobra.Command {
	var (
		port       int
		authEnabled bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start REST API server",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Starting SecScan API server on port %d...\n", port)
			fmt.Printf("Auth enabled: %v\n", authEnabled)

			// Placeholder - would start the REST API server
			// server := api.NewServer(...)
			// return server.Start(context.Background(), addr)

			// Keep process running (placeholder)
			<-context.Background().Done()
			return nil
		},
	}

	cmd.Flags().IntVar(&port, "port", 8080, "Server port")
	cmd.Flags().BoolVar(&authEnabled, "auth-enabled", false, "Enable JWT authentication")

	return cmd
}
