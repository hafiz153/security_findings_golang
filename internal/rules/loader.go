package rules

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
	"secscan/pkg/models"
)

// RuleLoader loads YAML rule files from disk
type RuleLoader struct {
	rulesDir string
}

// NewRuleLoader creates a new RuleLoader
func NewRuleLoader(rulesDir string) *RuleLoader {
	return &RuleLoader{
		rulesDir: rulesDir,
	}
}

// LoadAllRules loads all rules from the rules directory
func (rl *RuleLoader) LoadAllRules(ctx context.Context) (map[string][]models.Rule, error) {
	allRules := make(map[string][]models.Rule)

	// Walk through frontend, backend, database subdirectories
	scannerTypes := []string{"frontend", "backend", "database"}
	for _, scannerType := range scannerTypes {
		rules, err := rl.LoadRulesForScanner(ctx, scannerType)
		if err != nil {
			return nil, fmt.Errorf("failed to load rules for %s: %w", scannerType, err)
		}
		allRules[scannerType] = rules
	}

	return allRules, nil
}

// LoadRulesForScanner loads rules for a specific scanner type
func (rl *RuleLoader) LoadRulesForScanner(ctx context.Context, scannerType string) ([]models.Rule, error) {
	dir := filepath.Join(rl.rulesDir, scannerType)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		// Directory doesn't exist, return empty rules
		return []models.Rule{}, nil
	}

	var rules []models.Rule
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Only process .yaml or .yml files
		if info.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
			return nil
		}

		rule, err := rl.loadRuleFile(path)
		if err != nil {
			return fmt.Errorf("failed to load rule file %s: %w", path, err)
		}
		rules = append(rules, rule...)
		return nil
	})

	return rules, err
}

// loadRuleFile loads and parses a single YAML rule file
func (rl *RuleLoader) loadRuleFile(path string) ([]models.Rule, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var yamlRules []YamlRule
	scanner := bufio.NewScanner(file)
	// Read entire file content
	content := ""
	for scanner.Scan() {
		content += scanner.Text() + "\n"
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Try to unmarshal as a list first, then as a single rule
	err = yaml.Unmarshal([]byte(content), &yamlRules)
	if err != nil {
		// Try as single rule
		var singleRule YamlRule
		err = yaml.Unmarshal([]byte(content), &singleRule)
		if err != nil {
			return nil, err
		}
		yamlRules = []YamlRule{singleRule}
	}

	// Convert to models.Rule
	rules := make([]models.Rule, len(yamlRules))
	for i, yr := range yamlRules {
		rules[i] = yr.ToModel()
	}
	return rules, nil
}

// LoadRules loads rules for a scanner type into the RuleEngine
func (re *RuleEngine) LoadRules(scannerType string, rules []models.Rule) {
	re.rules[scannerType] = rules
}

// GetRules returns rules for a scanner type (optionally filtered by enabled status)
func (re *RuleEngine) GetRules(scannerType string, enabledOnly bool) []models.Rule {
	rules, ok := re.rules[scannerType]
	if !ok {
		return []models.Rule{}
	}

	if !enabledOnly {
		return rules
	}

	// Filter enabled rules only
	var enabled []models.Rule
	for _, r := range rules {
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	return enabled
}

// GetRuleByID returns a rule by its rule_id
func (re *RuleEngine) GetRuleByID(scannerType, ruleID string) *models.Rule {
	rules, ok := re.rules[scannerType]
	if !ok {
		return nil
	}
	for _, r := range rules {
		if r.RuleID == ruleID {
			return &r
		}
	}
	return nil
}

// GetSupportedRuleTypes returns the rule types supported by this engine
func (re *RuleEngine) GetSupportedRuleTypes() []string {
	return []string{"ast_match", "regex", "config_check", "live_query", "dependency"}
}
