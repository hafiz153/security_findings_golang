package rules

import (
	"context"
	"testing"

	"secscan/pkg/models"
)

// TestLoadAllRules tests loading rules from disk
func TestLoadAllRules(t *testing.T) {
	loader := NewRuleLoader("../../../rules")

	rules, err := loader.LoadAllRules(context.Background())
	if err != nil {
		t.Fatalf("LoadAllRules() error = %v", err)
	}

	// Check that rules were loaded for each scanner type
	expectedTypes := []string{"frontend", "backend", "database"}
	for _, scannerType := range expectedTypes {
		r, ok := rules[scannerType]
		if !ok {
			t.Errorf("LoadAllRules() missing rules for %s", scannerType)
			continue
		}
		if len(r) == 0 {
			t.Errorf("LoadAllRules() no rules loaded for %s", scannerType)
		}
	}
}

// TestLoadRulesForScanner tests loading rules for a specific scanner
func TestLoadRulesForScanner(t *testing.T) {
	loader := NewRuleLoader("../../../rules")

	// Test frontend rules
	frontendRules, err := loader.LoadRulesForScanner(context.Background(), "frontend")
	if err != nil {
		t.Fatalf("LoadRulesForScanner(frontend) error = %v", err)
	}
	if len(frontendRules) == 0 {
		t.Error("LoadRulesForScanner(frontend) returned no rules")
	}

	// Test backend rules
	backendRules, err := loader.LoadRulesForScanner(context.Background(), "backend")
	if err != nil {
		t.Fatalf("LoadRulesForScanner(backend) error = %v", err)
	}
	if len(backendRules) == 0 {
		t.Error("LoadRulesForScanner(backend) returned no rules")
	}

	// Test database rules
	databaseRules, err := loader.LoadRulesForScanner(context.Background(), "database")
	if err != nil {
		t.Fatalf("LoadRulesForScanner(database) error = %v", err)
	}
	if len(databaseRules) == 0 {
		t.Error("LoadRulesForScanner(database) returned no rules")
	}

	// Test non-existent scanner type
	emptyRules, err := loader.LoadRulesForScanner(context.Background(), "non-existent")
	if err != nil {
		t.Fatalf("LoadRulesForScanner(non-existent) error = %v", err)
	}
	if len(emptyRules) != 0 {
		t.Error("LoadRulesForScanner(non-existent) should return empty slice")
	}
}

// TestRuleEngine_GetRules tests the RuleEngine
func TestRuleEngine_GetRules(t *testing.T) {
	engine := NewRuleEngine()

	// Add some test rules
	testRules := []models.Rule{
		{RuleID: "FE-001", Scanner: "frontend", Enabled: true},
		{RuleID: "FE-002", Scanner: "frontend", Enabled: false},
		{RuleID: "BE-001", Scanner: "backend", Enabled: true},
	}
	engine.LoadRules("frontend", testRules[:2])
	engine.LoadRules("backend", testRules[2:])

	// Test getting all rules
	allFrontend := engine.GetRules("frontend", false)
	if len(allFrontend) != 2 {
		t.Errorf("GetRules(frontend, false) returned %d rules, want 2", len(allFrontend))
	}

	// Test getting only enabled rules
	enabledFrontend := engine.GetRules("frontend", true)
	if len(enabledFrontend) != 1 {
		t.Errorf("GetRules(frontend, true) returned %d rules, want 1", len(enabledFrontend))
	}

	// Test non-existent scanner
	nonExistent := engine.GetRules("non-existent", false)
	if len(nonExistent) != 0 {
		t.Errorf("GetRules(non-existent) returned %d rules, want 0", len(nonExistent))
	}
}

// TestRuleEngine_GetRuleByID tests getting a rule by ID
func TestRuleEngine_GetRuleByID(t *testing.T) {
	engine := NewRuleEngine()

	rules := []models.Rule{
		{RuleID: "FE-001", Scanner: "frontend"},
		{RuleID: "FE-002", Scanner: "frontend"},
	}
	engine.LoadRules("frontend", rules)

	// Test existing rule
	rule := engine.GetRuleByID("frontend", "FE-001")
	if rule == nil {
		t.Fatal("GetRuleByID(FE-001) returned nil")
	}
	if rule.RuleID != "FE-001" {
		t.Errorf("GetRuleByID(FE-001) rule_id = %s, want FE-001", rule.RuleID)
	}

	// Test non-existent rule
	nonExistent := engine.GetRuleByID("frontend", "non-existent")
	if nonExistent != nil {
		t.Error("GetRuleByID(non-existent) should return nil")
	}

	// Test wrong scanner type
	wrongScanner := engine.GetRuleByID("backend", "FE-001")
	if wrongScanner != nil {
		t.Error("GetRuleByID() with wrong scanner should return nil")
	}
}

// TestGetSupportedRuleTypes tests the supported rule types
func TestGetSupportedRuleTypes(t *testing.T) {
	engine := NewRuleEngine()

	types := engine.GetSupportedRuleTypes()
	expected := []string{"ast_match", "regex", "config_check", "live_query", "dependency"}

	if len(types) != len(expected) {
		t.Fatalf("GetSupportedRuleTypes() returned %d types, want %d", len(types), len(expected))
	}

	for i, tp := range types {
		if tp != expected[i] {
			t.Errorf("GetSupportedRuleTypes()[%d] = %s, want %s", i, tp, expected[i])
		}
}

// TestYamlRule_ToModel tests converting YAML rule to model
func TestYamlRule_ToModel(t *testing.T) {
	yamlRule := YamlRule{
		ID:          "FE-001",
		Scanner:     "frontend",
		Title:       "XSS Detection",
		Description: "Detects XSS vulnerabilities",
		Severity:    "high",
		Category:    "xss",
		CWEID:       "CWE-79",
		Enabled:     true,
		Pattern: YamlRulePattern{
			Type:     "ast_match",
			NodeType: "AssignmentExpression",
		},
		Confidence:  "medium",
		Remediation: "Use sanitization",
		References:  []string{"https://example.com"},
	}

	model := yamlRule.ToModel()

	if model.RuleID != yamlRule.ID {
		t.Errorf("ToModel() RuleID = %s, want %s", model.RuleID, yamlRule.ID)
	}
	if string(model.Severity) != yamlRule.Severity {
		t.Errorf("ToModel() Severity = %s, want %s", model.Severity, yamlRule.Severity)
	}
	if model.Pattern.Type != yamlRule.Pattern.Type {
		t.Errorf("ToModel() Pattern.Type = %s, want %s", model.Pattern.Type, yamlRule.Pattern.Type)
	}
}
