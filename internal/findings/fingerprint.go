package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"secscan/pkg/models"
)

// GenerateFingerprint creates a unique fingerprint for a finding
// Uses SHA256 of rule_id + file path + start line
func GenerateFingerprint(f models.Finding) string {
	data := fmt.Sprintf("%s:%s:%d", f.RuleID, f.Location.File, f.Location.StartLine)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// FingerprintGenerator provides methods for fingerprint generation
type FingerprintGenerator struct{}

// Generate creates a fingerprint for a finding
func (fg *FingerprintGenerator) Generate(finding models.Finding) string {
	return GenerateFingerprint(finding)
}
