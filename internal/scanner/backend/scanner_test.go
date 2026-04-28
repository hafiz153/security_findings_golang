package backend

import (
	"context"
	"testing"

	"secscan/pkg/models"
)

// TestNewBackendScanner tests scanner creation
func TestNewBackendScanner(t *testing.T) {
	config := BackendConfig{
		Enabled:      true,
		GoModulePath: "./go.mod",
	}
	rules := []models.Rule{
		{RuleID: "BE-001", Scanner: "backend", Enabled: true},
	}

	scanner := NewBackendScanner(config, rules)
	if scanner == nil {
		t.Fatal("NewBackendScanner() returned nil")
	}
	if scanner.Name() != "backend" {
		t.Errorf("Name() = %s, want backend", scanner.Name())
	}
}

// TestBackendScanner_SupportedRuleTypes tests supported rule types
func TestBackendScanner_SupportedRuleTypes(t *testing.T) {
	scanner := NewBackendScanner(BackendConfig{Enabled: true}, nil)
	types := scanner.SupportedRuleTypes()

	expected := []string{"ast_match", "regex", "config_check", "dependency"}
	if len(types) != len(expected) {
		t.Fatalf("SupportedRuleTypes() returned %d types, want %d", len(types), len(expected))
	}
}

// TestBackendScanner_Scan_Disabled tests scan when disabled
func TestBackendScanner_Scan_Disabled(t *testing.T) {
	scanner := NewBackendScanner(BackendConfig{Enabled: false}, nil)
	target := models.ScanTarget{Path: "."}

	findings, err := scanner.Scan(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("Scan() returned %d findings, want 0", len(findings))
	}
}

// TestBackendScanner_isExcluded tests path exclusion
func TestBackendScanner_isExcluded(t *testing.T) {
	scanner := &BackendScanner{
		config: BackendConfig{Enabled: true},
	}

	tests := []struct {
		path  string
		want  bool
	}{
		{"project/main.go", false},
		{"project/vendor/lib.go", true},
		{"project/node_modules/app.go", true},
		{"project/internal/handler.go", false},
	}

	for _, tt := range tests {
		got := scanner.isExcluded(tt.path)
		if got != tt.want {
			t.Errorf("isExcluded(%s) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// TestApplyRegexRule tests regex rule application
func TestApplyRegexRule(t *testing.T) {
	scanner := &BackendScanner{}
	content := []byte("password = \"secret123\"\napi_key = \"abc123def456\"")

	rule := models.Rule{
		RuleID:    "BE-005",
		Severity:  "critical",
		Pattern: models.RulePattern{
			Type:  "regex",
			Value: "(password|api_key)\\s*[:=]\\s*[\"'][^\"']+[\"']",
		},
	}

	findings, err := scanner.applyRegexRule(context.Background(), content, rule, "config.env")
	if err != nil {
		t.Fatalf("applyRegexRule() error = %v", err)
	}

	if len(findings) == 0 {
		t.Error("applyRegexRule() returned no findings, expected at least 1")
	}
}

// TestGenerateFindingID_Backend tests finding ID generation
func TestGenerateFindingID_Backend(t *testing.T) {
	id1 := generateFindingID("BE-001", "main.go", 50)
	if id1 == "" {
		t.Error("generateFindingID() returned empty string")
	}

	// Check format
	expected := "BE-001-main.go-50"
	if id1 != expected {
		t.Errorf("generateFindingID() = %s, want %s", id1, expected)
	}
}
