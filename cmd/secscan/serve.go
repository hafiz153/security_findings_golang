package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"secscan/internal/api/fiber"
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

			// Create and start Fiber server
			server := fiber.NewServer(port, authEnabled)

			// Start server in goroutine
			errChan := make(chan error, 1)
			go func() {
				errChan <- server.Start(context.Background())
			}()

			// Wait for interrupt signal
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			select {
			case <-ctx.Done():
				fmt.Println("\nShutting down server...")
				return server.Shutdown()
			case err := <-errChan:
				return err
			}
		},
	}

	cmd.Flags().IntVar(&port, "port", 8080, "Server port")
	cmd.Flags().BoolVar(&authEnabled, "auth-enabled", false, "Enable JWT authentication")

	return cmd
}
