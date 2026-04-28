package report

import (
	"context"
	"encoding/json"
	"secscan/pkg/models"
)

// SARIFReportGenerator generates SARIF 2.1.0 reports
type SARIFReportGenerator struct{}

// NewSARIFReportGenerator creates a new SARIF report generator
func NewSARIFReportGenerator() *SARIFReportGenerator {
	return &SARIFReportGenerator{}
}

// Generate creates a SARIF report from scan results
func (g *SARIFReportGenerator) Generate(ctx context.Context, scan *models.Scan, findings []models.Finding) ([]byte, error) {
	// Build SARIF structure
	sarif := SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:    "SecScan",
						Version: scan.ScannerVersion,
						Rules:   g.buildRules(findings),
					},
				},
				Results: g.buildResults(findings),
			},
		},
	}

	data, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return nil, err
	}
	return data, nil
}

// Format returns the format name
func (g *SARIFReportGenerator) Format() string {
	return "sarif"
}

// SARIF structures
type SARIFReport struct {
	Schema  string      `json:"$schema"`
	Version string      `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool    `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name    string       `json:"name"`
	Version string       `json:"version"`
	Rules   []SARIFRule `json:"rules,omitempty"`
}

type SARIFRule struct {
	ID              string          `json:"id"`
	ShortDescription SARIFDescription `json:"shortDescription"`
	DefaultConfiguration SARIFConfiguration `json:"defaultConfiguration,omitempty"`
	Help            SARIFHelp       `json:"help,omitempty"`
}

type SARIFDescription struct {
	Text string `json:"text"`
}

type SARIFConfiguration struct {
	Level string `json:"level"`
}

type SARIFHelp struct {
	Text  string `json:"text,omitempty"`
	URI   string `json:"uri,omitempty"`
}

type SARIFResult struct {
	RuleID  string       `json:"ruleId"`
	Level   string       `json:"level"`
	Message SARIFMessage `json:"message"`
	Locations []SARIFLocation `json:"locations"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region,omitempty"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
	EndLine   int `json:"endLine,omitempty"`
}

// buildRules extracts unique rules from findings
func (g *SARIFReportGenerator) buildRules(findings []models.Finding) []SARIFRule {
	ruleMap := make(map[string]SARIFRule)
	for _, f := range findings {
		if _, exists := ruleMap[f.RuleID]; exists {
			continue
		}
		rule := SARIFRule{
			ID: f.RuleID,
			ShortDescription: SARIFDescription{
				Text: f.Title,
			},
			DefaultConfiguration: SARIFConfiguration{
				Level: mapSeverityToSARIF(f.Severity),
			},
		}
		if f.Remediation.Description != "" {
			rule.Help = SARIFHelp{Text: f.Remediation.Description}
		}
		ruleMap[f.RuleID] = rule
	}

	rules := make([]SARIFRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	return rules
}

// buildResults converts findings to SARIF results
func (g *SARIFReportGenerator) buildResults(findings []models.Finding) []SARIFResult {
	results := make([]SARIFResult, len(findings))
	for i, f := range findings {
		results[i] = SARIFResult{
			RuleID: f.RuleID,
			Level:  mapSeverityToSARIF(f.Severity),
			Message: SARIFMessage{
				Text: f.Description,
			},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: f.Location.File,
						},
						Region: SARIFRegion{
							StartLine: f.Location.StartLine,
							EndLine:   f.Location.EndLine,
						},
					},
				},
			},
		}
	}
	return results
}

// mapSeverityToSARIF maps SecScan severity to SARIF level
func mapSeverityToSARIF(severity models.Severity) string {
	switch severity {
	case models.SeverityCritical:
		return "error"
	case models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	case models.SeverityLow:
		return "note"
	case models.SeverityInfo:
		return "note"
	default:
		return "warning"
	}
}
