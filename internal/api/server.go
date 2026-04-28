package api

import "context"

// APIServer exposes the REST API.
type APIServer interface {
	// Start begins the REST API server.
	Start(ctx context.Context, addr string) error

	// Shutdown gracefully shuts down the server.
	Shutdown(ctx context.Context) error
}
