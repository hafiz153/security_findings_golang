package frontend

import (
	"context"
	"testing"

	"secscan/pkg/models"
)

// TestNewFrontendScanner tests scanner creation
func TestNewFrontendScanner(t *testing.T) {
	config := FrontendConfig{
		Enabled:    true,
		Extensions: []string{".js", ".ts"},
		Framework:  "react",
	}
	rules := []models.Rule{
		{RuleID: "FE-001", Scanner: "frontend", Enabled: true},
	}

	scanner := NewFrontendScanner(config, rules)
	if scanner == nil {
		t.Fatal("NewFrontendScanner() returned nil")
	}
	if scanner.Name() != "frontend" {
		t.Errorf("Name() = %s, want frontend", scanner.Name())
	}
}

// TestFrontendScanner_SupportedRuleTypes tests supported rule types
func TestFrontendScanner_SupportedRuleTypes(t *testing.T) {
	scanner := NewFrontendScanner(FrontendConfig{Enabled: true}, nil)
	types := scanner.SupportedRuleTypes()

	expected := []string{"ast_match", "regex", "dependency"}
	if len(types) != len(expected) {
		t.Fatalf("SupportedRuleTypes() returned %d types, want %d", len(types), len(expected))
	}
}

// TestFrontendScanner_Scan_Disabled tests scan when disabled
func TestFrontendScanner_Scan_Disabled(t *testing.T) {
	scanner := NewFrontendScanner(FrontendConfig{Enabled: false}, nil)
	target := models.ScanTarget{Path: "."}

	findings, err := scanner.Scan(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("Scan() returned %d findings, want 0", len(findings))
	}
}

// TestFrontendScanner_isExcluded tests path exclusion
func TestFrontendScanner_isExcluded(t *testing.T) {
	scanner := &FrontendScanner{
		config: FrontendConfig{Enabled: true},
	}

	tests := []struct {
		path  string
		want  bool
	}{
		{"project/src/app.js", false},
		{"project/node_modules/package/index.js", true},
		{"project/vendor/lib.js", true},
		{"project/dist/bundle.js", true},
		{"project/src/components/Button.tsx", false},
	}

	for _, tt := range tests {
		got := scanner.isExcluded(tt.path)
		if got != tt.want {
			t.Errorf("isExcluded(%s) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// TestGenerateFindingID tests finding ID generation
func TestGenerateFindingID(t *testing.T) {
	id1 := generateFindingID("FE-001", "app.js", 100)
	if id1 == "" {
		t.Error("generateFindingID() returned empty string")
	}

	// Same inputs should produce same ID
	id2 := generateFindingID("FE-001", "app.js", 100)
	if id1 != id2 {
		t.Errorf("generateFindingID() not deterministic: %s != %s", id1, id2)
	}

	// Different inputs should produce different IDs
	id3 := generateFindingID("FE-002", "app.js", 100)
	if id1 == id3 {
		t.Error("generateFindingID() should produce different IDs for different inputs")
	}
}

// TestGetLineNumber tests line number calculation
func TestGetLineNumber(t *testing.T) {
	content := []byte("line1\nline2\nline3\nline4")
	
	tests := []struct {
		offset int
		want   int
	}{
		{0, 1},
		{5, 1},   // After "line1\n"
		{12, 2},  // After "line1\nline2"
		{25, 4},  // Beyond content
		{-1, 1},  // Invalid offset
	}

	for _, tt := range tests {
		got := getLineNumber(content, tt.offset)
		if got != tt.want {
			t.Errorf("getLineNumber(%d) = %d, want %d", tt.offset, got, tt.want)
		}
	}
}

// TestGetSnippet tests snippet extraction
func TestGetSnippet(t *testing.T) {
	content := "This is a long string that should be truncated if too long"

	// Normal case
	snippet := getSnippet(content, 0, 20)
	if snippet != "This is a long strin" {
		t.Errorf("getSnippet() = %s, want 'This is a long strin'", snippet)
	}

	// Truncation
	snippet = getSnippet(content, 0, len(content))
	if len(snippet) > 100 {
		t.Errorf("getSnippet() too long: %d chars", len(snippet))
	}

	// Invalid start
	snippet = getSnippet(content, -1, 10)
	if snippet != "This is a" {
		t.Errorf("getSnippet(-1, 10) = %s, want 'This is a'", snippet)
	}
}
