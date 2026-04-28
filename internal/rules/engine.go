package rules

import (
	"secscan/pkg/models"
)

// Rule struct with YAML tags (same as models.Rule but with YAML support)
// This is used for YAML parsing before converting to models.Rule
type YamlRule struct {
	ID          string                 `yaml:"id"`
	Scanner     string                 `yaml:"scanner"`
	Title       string                 `yaml:"title"`
	Description string                 `yaml:"description"`
	Severity    string                 `yaml:"severity"`
	Category    string                 `yaml:"category"`
	CWEID       string                 `yaml:"cwe_id,omitempty"`
	Enabled     bool                   `yaml:"enabled"`
	Pattern     YamlRulePattern       `yaml:"pattern"`
	Confidence  string                 `yaml:"confidence,omitempty"`
	Remediation string                 `yaml:"remediation,omitempty"`
	References  []string               `yaml:"references,omitempty"`
}

// YamlRulePattern defines the pattern to match for a rule
type YamlRulePattern struct {
	Type       string                 `yaml:"type"`
	Value      string                 `yaml:"value,omitempty"`
	Language   string                 `yaml:"language,omitempty"`
	NodeType   string                 `yaml:"node_type,omitempty"`
	Constraints map[string]string     `yaml:"constraints,omitempty"`
}

// ToModel converts a YamlRule to models.Rule
func (r *YamlRule) ToModel() models.Rule {
	return models.Rule{
		RuleID:      r.ID,
		Scanner:     r.Scanner,
		Title:       r.Title,
		Description: r.Description,
		Severity:    models.Severity(r.Severity),
		Category:    r.Category,
		CWEID:       r.CWEID,
		Enabled:     r.Enabled,
		Pattern: models.RulePattern{
			Type:       r.Pattern.Type,
			Value:      r.Pattern.Value,
			Language:   r.Pattern.Language,
			NodeType:   r.Pattern.NodeType,
			Constraints: r.Pattern.Constraints,
		},
		Confidence:  r.Confidence,
		Remediation: r.Remediation,
		References:  r.References,
	}
}

// RuleEngine loads and evaluates rules
type RuleEngine struct {
	rules map[string][]models.Rule // scannerType -> rules
}

// NewRuleEngine creates a new RuleEngine
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		rules: make(map[string][]models.Rule),
	}
}
