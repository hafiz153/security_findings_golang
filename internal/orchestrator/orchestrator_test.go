package orchestrator

import (
	"context"
	"testing"
	"time"

	"secscan/internal/scanner"
	"secscan/pkg/models"
)

// MockScanner is a mock implementation of scanner.Scanner
type MockScanner struct {
	name      string
	findings []models.Finding
	err       error
	scanDelay time.Duration
}

func (m *MockScanner) Name() string {
	return m.name
}

func (m *MockScanner) Scan(ctx context.Context, target models.ScanTarget, rules []models.Rule) ([]models.Finding, error) {
	if m.scanDelay > 0 {
		time.Sleep(m.scanDelay)
	}
	return m.findings, m.err
}

func (m *MockScanner) SupportedRuleTypes() []string {
	return []string{"regex"}
}

// MockStore is a mock store for testing
type MockStore struct {
	scan     *models.Scan
	findings []models.Finding
}

func (m *MockStore) SaveScan(ctx context.Context, scan *models.Scan) error {
	m.scan = scan
	return nil
}

func (m *MockStore) GetScan(ctx context.Context, scanID string) (*models.Scan, error) {
	return m.scan, nil
}

func (m *MockStore) UpdateScan(ctx context.Context, scanID string, updates map[string]interface{}) error {
	return nil
}

func (m *MockStore) DeleteScan(ctx context.Context, scanID string) error {
	return nil
}

func (m *MockStore) ListScans(ctx context.Context, filter map[string]interface{}, page, limit int) ([]models.Scan, error) {
	return []models.Scan{}, nil
}

func (m *MockStore) SaveFindings(ctx context.Context, findings []models.Finding) error {
	m.findings = append(m.findings, findings...)
	return nil
}

func (m *MockStore) GetFinding(ctx context.Context, findingID string) (*models.Finding, error) {
	return nil, nil
}

func (m *MockStore) QueryFindings(ctx context.Context, filter models.FindingFilter) ([]models.Finding, error) {
	return m.findings, nil
}

func (m *MockStore) UpdateFindingStatus(ctx context.Context, id string, status string) error {
	return nil
}

func (m *MockStore) GetFindingsStats(ctx context.Context) (map[string]int, error) {
	return map[string]int{}, nil
}

func (m *MockStore) SaveRule(ctx context.Context, rule *models.Rule) error {
	return nil
}

func (m *MockStore) GetRule(ctx context.Context, ruleID string) (*models.Rule, error) {
	return nil, nil
}

func (m *MockStore) ListRules(ctx context.Context, filter map[string]interface{}) ([]models.Rule, error) {
	return []models.Rule{}, nil
}

func (m *MockStore) UpdateRule(ctx context.Context, ruleID string, updates map[string]interface{}) error {
	return nil
}

func (m *MockStore) CreateIndexes(ctx context.Context) error {
	return nil
}

func (m *MockStore) Connect(ctx context.Context) error {
	return nil
}

func (m *MockStore) Ping(ctx context.Context) error {
	return nil
}

func (m *MockStore) Close(ctx context.Context) error {
	return nil
}

// Tests
func TestRunScan(t *testing.T) {
	store := &MockStore{}
	orchestrator := NewDefaultOrchestrator(store)

	// Register mock scanners
	orchestrator.RegisterScanner(&MockScanner{
		name: "frontend",
		findings: []models.Finding{
			{FindingID: "f1", Title: "XSS", Scanner: "frontend"},
		},
	)
	orchestrator.RegisterScanner(&MockScanner{
		name: "backend",
		findings: []models.Finding{
			{FindingID: "f2", Title: "Injection", Scanner: "backend"},
		},
	)

	// Run scan
	cfg := models.ScanConfig{
		Target:   models.ScanTarget{Path: "."},
		Scanners: []string{"frontend", "backend"},
	}

	result, err := orchestrator.RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatalf("RunScan() error = %v", err)
	}

	if len(result.Findings) != 2 {
		t.Errorf("RunScan() returned %d findings, want 2", len(result.Findings))
	}

	if result.Scan.Status != models.ScanStatusCompleted {
		t.Errorf("RunScan() status = %s, want completed", result.Scan.Status)
	}
}

func TestRunScan_NoScanners(t *testing.T) {
	store := &MockStore{}
	orchestrator := NewDefaultOrchestrator(store)

	// No scanners registered

	cfg := models.ScanConfig{
		Target:   models.ScanTarget{Path: "."},
		Scanners: []string{"frontend"},
	}

	result, err := orchestrator.RunScan(context.Background(), cfg)
	if err != nil {
		t.Fatalf("RunScan() error = %v", err)
	}

	if len(result.Findings) != 0 {
		t.Errorf("RunScan() with no scanners returned %d findings, want 0", len(result.Findings))
	}
}

func TestGetStatus(t *testing.T) {
	store := &MockStore{
		scan: &models.Scan{
			ScanID: "test-scan",
			Status: models.ScanStatusRunning,
		},
	}
	orchestrator := NewDefaultOrchestrator(store)

	// Test existing scan
	status, err := orchestrator.GetStatus("test-scan")
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if *status != models.ScanStatusRunning {
		t.Errorf("GetStatus() = %s, want running", *status)
	}
}

func TestCancel(t *testing.T) {
	store := &MockStore{
		scan: &models.Scan{
			ScanID: "test-scan",
			Status: models.ScanStatusRunning,
		},
	}
	orchestrator := NewDefaultOrchestrator(store)

	err := orchestrator.Cancel("test-scan")
	if err != nil {
		t.Fatalf("Cancel() error = %v", err)
	}

	// Verify status changed
	if store.scan.Status != models.ScanStatusCancelled {
		t.Errorf("Cancel() status = %s, want cancelled", store.scan.Status)
	}
}

func TestRunScan_Timeout(t *testing.T) {
	store := &MockStore{}
	orchestrator := NewDefaultOrchestrator(store)

	// Register a slow scanner
	orchestrator.RegisterScanner(&MockScanner{
		name:      "slow",
		scanDelay: 5 * time.Second,
	})

	// Run scan with short timeout
	cfg := models.ScanConfig{
		Target:  models.ScanTarget{Path: "."},
		Scanners: []string{"slow"},
		Timeout:  "100ms",
	}

	_, err := orchestrator.RunScan(context.Background(), cfg)
	if err == nil {
		t.Error("RunScan() should return error on timeout")
	}
}
