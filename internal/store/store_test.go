package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"secscan/pkg/models"
)

// MockMongoStore is a mock implementation for testing
type MockMongoStore struct {
	saveScanCalled bool
	getScanCalled  bool
	updateScanCalled bool
	deleteScanCalled bool
	saveFindingsCalled bool
	queryFindingsCalled bool
	updateFindingStatusCalled bool
	getFindingCalled bool
	getFindingsStatsCalled bool
	saveRuleCalled bool
	getRuleCalled  bool
	listRulesCalled bool
	updateRuleCalled bool
	createIndexesCalled bool
	// Store test data
	scans   map[string]*models.Scan
	findings []models.Finding
	rules   map[string]*models.Rule
}

// NewMockMongoStore creates a new mock store
func NewMockMongoStore() *MockMongoStore {
	return &MockMongoStore{
		scans: make(map[string]*models.Scan),
		findings: []models.Finding{},
		rules:   make(map[string]*models.Rule),
	}
}

func (m *MockMongoStore) SaveScan(ctx context.Context, scan *models.Scan) error {
	m.saveScanCalled = true
	m.scans[scan.ScanID] = scan
	return nil
}

func (m *MockMongoStore) GetScan(ctx context.Context, scanID string) (*models.Scan, error) {
	m.getScanCalled = true
	scan, ok := m.scans[scanID]
	if !ok {
		return nil, mongo.ErrNoDocuments
	}
	return scan, nil
}

func (m *MockMongoStore) UpdateScan(ctx context.Context, scanID string, updates map[string]interface{}) error {
	m.updateScanCalled = true
	scan, ok := m.scans[scanID]
	if !ok {
		return errors.New("scan not found")
	}
	// Apply updates
	if status, ok := updates["status"].(string); ok {
		scan.Status = models.ScanStatus(status)
	}
	if summary, ok := updates["summary"].(models.ScanSummary); ok {
		scan.Summary = summary
	}
	return nil
}

func (m *MockMongoStore) DeleteScan(ctx context.Context, scanID string) error {
	m.deleteScanCalled = true
	delete(m.scans, scanID)
	return nil
}

func (m *MockMongoStore) ListScans(ctx context.Context, filter map[string]interface{}, page, limit int) ([]models.Scan, error) {
	return []models.Scan{}, nil
}

func (m *MockMongoStore) SaveFindings(ctx context.Context, findings []models.Finding) error {
	m.saveFindingsCalled = true
	m.findings = append(m.findings, findings...)
	return nil
}

func (m *MockMongoStore) GetFinding(ctx context.Context, findingID string) (*models.Finding, error) {
	m.getFindingCalled = true
	for _, f := range m.findings {
		if f.FindingID == findingID {
			return &f, nil
		}
	}
	return nil, mongo.ErrNoDocuments
}

func (m *MockMongoStore) QueryFindings(ctx context.Context, filter models.FindingFilter) ([]models.Finding, error) {
	m.queryFindingsCalled = true
	return m.findings, nil
}

func (m *MockMongoStore) UpdateFindingStatus(ctx context.Context, id string, status string) error {
	m.updateFindingStatusCalled = true
	for i := range m.findings {
		if m.findings[i].FindingID == id {
			m.findings[i].Metadata.Status = models.FindingStatus(status)
			return nil
		}
	}
	return errors.New("finding not found")
}

func (m *MockMongoStore) GetFindingsStats(ctx context.Context) (map[string]int, error) {
	m.getFindingsStatsCalled = true
	stats := make(map[string]int)
	stats["total"] = len(m.findings)
	return stats, nil
}

func (m *MockMongoStore) SaveRule(ctx context.Context, rule *models.Rule) error {
	m.saveRuleCalled = true
	m.rules[rule.RuleID] = rule
	return nil
}

func (m *MockMongoStore) GetRule(ctx context.Context, ruleID string) (*models.Rule, error) {
	m.getRuleCalled = true
	rule, ok := m.rules[ruleID]
	if !ok {
		return nil, mongo.ErrNoDocuments
	}
	return rule, nil
}

func (m *MockMongoStore) ListRules(ctx context.Context, filter map[string]interface{}) ([]models.Rule, error) {
	m.listRulesCalled = true
	var rules []models.Rule
	for _, r := range m.rules {
		rules = append(rules, *r)
	}
	return rules, nil
}

func (m *MockMongoStore) UpdateRule(ctx context.Context, ruleID string, updates map[string]interface{}) error {
	m.updateRuleCalled = true
	return nil
}

func (m *MockMongoStore) CreateIndexes(ctx context.Context) error {
	m.createIndexesCalled = true
	return nil
}

func (m *MockMongoStore) Connect(ctx context.Context) error {
	return nil
}

func (m *MockMongoStore) Ping(ctx context.Context) error {
	return nil
}

func (m *MockMongoStore) Close(ctx context.Context) error {
	return nil
}

// Tests
func TestSaveScan(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	scan := &models.Scan{
		ScanID:     "test-scan-1",
		StartedAt:  time.Now(),
		Status:     models.ScanStatusRunning,
		ScanType:   []string{"frontend", "backend"},
	}

	err := store.SaveScan(ctx, scan)
	if err != nil {
		t.Fatalf("SaveScan() error = %v", err)
	}
	if !store.saveScanCalled {
		t.Error("SaveScan() not called")
	}
}

func TestGetScan(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	scan := &models.Scan{
		ScanID:     "test-scan-1",
		StartedAt:  time.Now(),
		Status:     models.ScanStatusRunning,
	}

	store.SaveScan(ctx, scan)

	got, err := store.GetScan(ctx, "test-scan-1")
	if err != nil {
		t.Fatalf("GetScan() error = %v", err)
	}
	if got.ScanID != "test-scan-1" {
		t.Errorf("GetScan() scan_id = %s, want %s", got.ScanID, "test-scan-1")
	}
}

func TestGetScanNotFound(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	_, err := store.GetScan(ctx, "non-existent")
	if err == nil {
		t.Error("GetScan() should return error for non-existent scan")
	}
}

func TestUpdateScan(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	scan := &models.Scan{
		ScanID:     "test-scan-1",
		StartedAt:  time.Now(),
		Status:     models.ScanStatusRunning,
	}
	store.SaveScan(ctx, scan)

	updates := map[string]interface{}{
		"status": models.ScanStatusCompleted,
	}
	err := store.UpdateScan(ctx, "test-scan-1", updates)
	if err != nil {
		t.Fatalf("UpdateScan() error = %v", err)
	}

	updated, _ := store.GetScan(ctx, "test-scan-1")
	if updated.Status != models.ScanStatusCompleted {
		t.Errorf("UpdateScan() status = %s, want %s", updated.Status, models.ScanStatusCompleted)
	}
}

func TestSaveFindings(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	findings := []models.Finding{
		{FindingID: "f1", Title: "Test Finding 1"},
		{FindingID: "f2", Title: "Test Finding 2"},
	}

	err := store.SaveFindings(ctx, findings)
	if err != nil {
		t.Fatalf("SaveFindings() error = %v", err)
	}
	if len(store.findings) != 2 {
		t.Errorf("SaveFindings() stored %d findings, want 2", len(store.findings))
	}
}

func TestUpdateFindingStatus(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	finding := models.Finding{
		FindingID: "f1",
		Title:    "Test Finding",
		Metadata:  models.FindingMetadata{Status: models.FindingStatusOpen},
	}
	store.SaveFindings(ctx, []models.Finding{finding})

	err := store.UpdateFindingStatus(ctx, "f1", string(models.FindingStatusResolved))
	if err != nil {
		t.Fatalf("UpdateFindingStatus() error = %v", err)
	}

	got, _ := store.GetFinding(ctx, "f1")
	if got.Metadata.Status != models.FindingStatusResolved {
		t.Errorf("UpdateFindingStatus() status = %s, want %s", got.Metadata.Status, models.FindingStatusResolved)
	}
}

func TestSaveAndGetRule(t *testing.T) {
	store := NewMockMongoStore()
	ctx := context.Background()

	rule := &models.Rule{
		RuleID:   "FE-001",
		Scanner:  "frontend",
		Title:    "XSS Detection",
		Severity: models.SeverityHigh,
		Enabled:  true,
	}

	err := store.SaveRule(ctx, rule)
	if err != nil {
		t.Fatalf("SaveRule() error = %v", err)
	}

	got, err := store.GetRule(ctx, "FE-001")
	if err != nil {
		t.Fatalf("GetRule() error = %v", err)
	}
	if got.RuleID != "FE-001" {
		t.Errorf("GetRule() rule_id = %s, want FE-001", got.RuleID)
	}
}
