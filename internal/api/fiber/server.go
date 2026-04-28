package fiber

import (
	"context"
	"fmt"
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

// Server represents the Fiber API server
type Server struct {
	app     *fiber.App
	port    int
	authEnabled bool
}

// NewServer creates a new Fiber API server
func NewServer(port int, authEnabled bool) *Server {
	app := fiber.New(fiber.Config{
		ErrorHandler: errorHandler,
	})

	// Middleware
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${time}] ${status} - ${latency} ${method} ${path}\n",
	}))

	s := &Server{
		app:     app,
		port:    port,
		authEnabled: authEnabled,
	}

	s.setupRoutes()
	return s
}

// setupRoutes configures all API routes
func (s *Server) setupRoutes() {
	api := s.app.Group("/api/v1")

	// Health check
	api.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status": "healthy",
			"service": "secscan",
		})
	})

	// Scan endpoints
	scans := api.Group("/scans")
	scans.Post("/", createScan)
	scans.Get("/", listScans)
	scans.Get("/:id", getScan)
	scans.Delete("/:id", deleteScan)
	scans.Post("/:id/cancel", cancelScan)
	scans.Get("/:id/findings", getScanFindings)
	scans.Get("/:id/report", getScanReport)
	scans.Get("/compare", compareScans)

	// Findings endpoints
	findings := api.Group("/findings")
	findings.Get("/", listFindings)
	findings.Get("/:id", getFinding)
	findings.Put("/:id", updateFinding)
	findings.Get("/stats", getFindingStats)

	// Rules endpoints
	rules := api.Group("/rules")
	rules.Get("/", listRules)
	rules.Get("/:id", getRule)
	rules.Put("/:id", updateRule)
	rules.Post("/import", importRules)

	// Dashboard endpoints
	dashboard := api.Group("/dashboard")
	dashboard.Get("/summary", getDashboardSummary)
	dashboard.Get("/trends", getDashboardTrends)
	dashboard.Get("/top-rules", getTopRules)
}

// Start starts the Fiber server
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf(":%d", s.port)
	log.Printf("Server starting on %s", addr)
	return s.app.Listen(addr)
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown() error {
	return s.app.Shutdown()
}

// errorHandler handles errors
func errorHandler(c *fiber.Ctx, err error) error {
	code := fiber.StatusInternalServerError
	if e, ok := err.(*fiber.Error); ok {
		code = e.Code
	}
	return c.Status(code).JSON(fiber.Map{
		"error": err.Error(),
	})
}
