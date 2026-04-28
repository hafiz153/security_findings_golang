package database

import (
	"context"
	"testing"

	"secscan/pkg/models"
)

// TestNewDatabaseScanner tests scanner creation
func TestNewDatabaseScanner(t *testing.T) {
	config := DatabaseConfig{
		Enabled:     true,
		ConnectionURI: "mongodb://localhost:27017",
		CheckLive:   true,
		ConfigPath:  "",
	}
	rules := []models.Rule{
		{RuleID: "DB-001", Scanner: "database", Enabled: true},
	}

	scanner := NewDatabaseScanner(config, rules)
	if scanner == nil {
		t.Fatal("NewDatabaseScanner() returned nil")
	}
	if scanner.Name() != "database" {
		t.Errorf("Name() = %s, want database", scanner.Name())
	}
}

// TestDatabaseScanner_SupportedRuleTypes tests supported rule types
func TestDatabaseScanner_SupportedRuleTypes(t *testing.T) {
	scanner := NewDatabaseScanner(DatabaseConfig{Enabled: true}, nil)
	types := scanner.SupportedRuleTypes()

	expected := []string{"config_check", "live_query", "ast_match", "regex"}
	if len(types) != len(expected) {
		t.Fatalf("SupportedRuleTypes() returned %d types, want %d", len(types), len(expected))
	}
}

// TestDatabaseScanner_Scan_Disabled tests scan when disabled
func TestDatabaseScanner_Scan_Disabled(t *testing.T) {
	scanner := NewDatabaseScanner(DatabaseConfig{Enabled: false}, nil)
	target := models.ScanTarget{
		Path:       ".",
		MongoURI:   "mongodb://localhost:27017",
		ConfigPath: "",
	}

	findings, err := scanner.Scan(context.Background(), target, nil)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("Scan() returned %d findings, want 0", len(findings))
	}
}

// TestCheckAuth tests authentication check logic
func TestCheckAuth(t *testing.T) {
	scanner := &DatabaseScanner{}

	// Test with authorization enabled
	cmdLineOpts := map[string]interface{}{
		"security": map[string]interface{}{
			"authorization": "enabled",
		},
	}
	findings := scanner.checkAuth(context.Background())
	if len(findings) != 0 {
		t.Errorf("checkAuth() with auth enabled returned %d findings, want 0", len(findings))
	}

	// Test with authorization disabled
	cmdLineOpts = map[string]interface{}{}
	findings = scanner.checkAuth(context.Background())
	if len(findings) == 0 {
		t.Error("checkAuth() with auth disabled should return findings")
	}
}

// TestCheckTLS tests TLS check logic
func TestCheckTLS(t *testing.T) {
	scanner := &DatabaseScanner{}

	// Test with TLS required
	cmdLineOpts := map[string]interface{}{
		"net": map[string]interface{}{
			"tls": map[string]interface{}{
				"mode": "requireSSL",
			},
		},
	}
	findings := scanner.checkTLS(context.Background())
	if len(findings) != 0 {
		t.Errorf("checkTLS() with TLS required returned %d findings, want 0", len(findings))
	}

	// Test with TLS not required
	cmdLineOpts = map[string]interface{}{
		"net": map[string]interface{}{},
	}
	findings = scanner.checkTLS(context.Background())
	if len(findings) == 0 {
		t.Error("checkTLS() with TLS not required should return findings")
	}
}
