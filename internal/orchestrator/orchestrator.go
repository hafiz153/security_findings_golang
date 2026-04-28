package orchestrator

import (
	"context"
	"fmt"
	"sync"
	"time"

	"secscan/internal/findings"
	"secscan/internal/scanner"
	"secscan/pkg/models"
)

// DefaultOrchestrator implements the Orchestrator interface
type DefaultOrchestrator struct {
	store     store.Store
	scanners  map[string]scanner.Scanner
	wsManager *WebSocketManager
}

// NewDefaultOrchestrator creates a new DefaultOrchestrator
func NewDefaultOrchestrator(s store.Store) *DefaultOrchestrator {
	return &DefaultOrchestrator{
		store:    s,
		scanners: make(map[string]scanner.Scanner),
	}
}

// RegisterScanner registers a scanner with the orchestrator
func (o *DefaultOrchestrator) RegisterScanner(s scanner.Scanner) {
	o.scanners[s.Name()] = s
}

// RunScan starts a new scan with the given configuration
func (o *DefaultOrchestrator) RunScan(ctx context.Context, cfg models.ScanConfig) (*models.ScanResult, error) {
	// Create scan record
	scan := &models.Scan{
		ScanID:     generateScanID(),
		StartedAt:  time.Now(),
		Status:     models.ScanStatusRunning,
		ScanType:   cfg.Scanners,
		Target:     cfg.Target,
		Profile:    cfg.Profile,
		Config: models.ScanConfig{
			ExcludePaths:     []string{}, // Would come from config
			SeverityThreshold: "low",
		},
		ScannerVersion: "1.0.0",
	}

	// Save scan to store
	if err := o.store.SaveScan(ctx, scan); err != nil {
		return nil, fmt.Errorf("failed to save scan: %w", err)
	}

	// Create context with timeout
	timeout := 10 * time.Minute // Would come from config
	if cfg.Timeout != "" {
		duration, err := time.ParseDuration(cfg.Timeout)
		if err == nil {
			timeout = duration
		}
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Channel for scanner results
	type scannerResult struct {
		name     string
		findings []models.Finding
		err      error
	}
	resultsChan := make(chan scannerResult, len(cfg.Scanners))

	// Run scanners concurrently
	var wg sync.WaitGroup
	for _, scannerName := range cfg.Scanners {
		s, ok := o.scanners[scannerName]
		if !ok {
			continue
		}

		wg.Add(1)
		go func(scannerName string, s scanner.Scanner) {
			defer wg.Done()

			// Notify WebSocket of scanner start
			o.notifyScannerStart(scanCtx, scan.ScanID, scannerName)

			findings, err := s.Scan(scanCtx, cfg.Target, nil)
			resultsChan <- scannerResult{
				name:     scannerName,
				findings: findings,
				err:      err,
			}

			// Notify WebSocket of scanner completion
			o.notifyScannerComplete(scanCtx, scan.ScanID, scannerName, len(findings))
		}(scannerName, s)
	}

	// Wait for all scanners in a goroutine
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Collect results
	collector := findings.NewFindingsCollector()
	for result := range resultsChan {
		if result.err != nil {
			fmt.Printf("Scanner %s error: %v\n", result.name, result.err)
			continue
		}
		collector.AddFindings(result.findings)

		// Notify WebSocket of each finding
		for _, f := range result.findings {
			o.notifyFinding(scanCtx, scan.ScanID, f)
		}
	}

	// Get all findings
	allFindings := collector.GetFindings()

	// Enrich findings
	enricher := findings.NewFindingsEnricher()
	allFindings = enricher.EnrichBatch(ctx, allFindings)

	// Save findings to store
	if err := o.store.SaveFindings(ctx, allFindings); err != nil {
		fmt.Printf("Warning: Failed to save findings: %v\n", err)
	}

	// Update scan with summary
	summary := collector.GetSummary()
	scan.CompletedAt = new(time.Time)
	*scan.CompletedAt = time.Now()
	scan.Status = models.ScanStatusCompleted
	scan.Summary = summary
	scan.DurationMs = scan.CompletedAt.Sub(scan.StartedAt).Milliseconds()

	// Update scan in store
	updates := map[string]interface{}{
		"completed_at": scan.CompletedAt,
		"status":      scan.Status,
		"summary":     scan.Summary,
		"duration_ms": scan.DurationMs,
	}
	if err := o.store.UpdateScan(ctx, scan.ScanID, updates); err != nil {
		fmt.Printf("Warning: Failed to update scan: %v\n", err)
	}

	// Notify WebSocket of scan completion
	o.notifyScanComplete(scanCtx, scan.ScanID, summary)

	return &models.ScanResult{
		Scan:     scan,
		Findings: allFindings,
	}, nil
}

// GetStatus returns the current status of a scan
func (o *DefaultOrchestrator) GetStatus(scanID string) (*models.ScanStatus, error) {
	scan, err := o.store.GetScan(context.Background(), scanID)
	if err != nil {
		return nil, err
	}

	status := models.ScanStatus(scan.Status)
	return &status, nil
}

// Cancel cancels a running scan
func (o *DefaultOrchestrator) Cancel(scanID string) error {
	// In real implementation, would use context cancellation
	updates := map[string]interface{}{
		"status": models.ScanStatusCancelled,
	}
	return o.store.UpdateScan(context.Background(), scanID, updates)
}

// generateScanID generates a unique scan ID
func generateScanID() string {
	return fmt.Sprintf("scan-%d", time.Now().UnixNano())
}

// WebSocket notification methods (placeholders)
func (o *DefaultOrchestrator) notifyScannerStart(ctx context.Context, scanID, scannerName string) {
	if o.wsManager != nil {
		o.wsManager.SendProgress(scanID, scannerName, 0, 0)
	}
}

func (o *DefaultOrchestrator) notifyScannerComplete(ctx context.Context, scanID, scannerName string, findingsCount int) {
	if o.wsManager != nil {
		o.wsManager.SendScannerComplete(scanID, scannerName, findingsCount)
	}
}

func (o *DefaultOrchestrator) notifyFinding(ctx context.Context, scanID string, finding models.Finding) {
	if o.wsManager != nil {
		o.wsManager.SendFinding(scanID, finding)
	}
}

func (o *DefaultOrchestrator) notifyScanComplete(ctx context.Context, scanID string, summary models.ScanSummary) {
	if o.wsManager != nil {
		o.wsManager.SendComplete(scanID, summary)
	}
}

// SetWebSocketManager sets the WebSocket manager for progress updates
func (o *DefaultOrchestrator) SetWebSocketManager(ws *WebSocketManager) {
	o.wsManager = ws
}
