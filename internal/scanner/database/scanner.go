package database

import (
	"context"
	"fmt"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"secscan/internal/rules"
	"secscan/pkg/models"
)

// DatabaseScanner implements the Scanner interface for database scanning
type DatabaseScanner struct {
	config    DatabaseConfig
	rules     []models.Rule
	client    *mongo.Client
}

// DatabaseConfig holds configuration for database scanner
type DatabaseConfig struct {
	Enabled     bool
	ConnectionURI string
	CheckLive   bool
	ConfigPath  string
}

// NewDatabaseScanner creates a new DatabaseScanner
func NewDatabaseScanner(config DatabaseConfig, rules []models.Rule) *DatabaseScanner {
	return &DatabaseScanner{
		config: config,
		rules:  rules,
	}
}

// Name returns the scanner name
func (s *DatabaseScanner) Name() string {
	return "database"
}

// Scan performs a security scan on MongoDB
func (s *DatabaseScanner) Scan(ctx context.Context, target models.ScanTarget, rules []models.Rule) ([]models.Finding, error) {
	if !s.config.Enabled {
		return []models.Finding{}, nil
	}

	var findings []models.Finding

	// Live connection audit if enabled
	if s.config.CheckLive && target.MongoURI != "" {
		liveFindings, err := s.performLiveAudit(ctx, target.MongoURI)
		if err != nil {
			// Log error but continue with static analysis
			fmt.Printf("Warning: Live audit failed: %v\n", err)
		} else {
			findings = append(findings, liveFindings...)
		}
	}

	// Static analysis of mongod.conf if path provided
	if target.ConfigPath != "" {
		staticFindings, err := s.analyzeConfigFile(ctx, target.ConfigPath)
		if err != nil {
			fmt.Printf("Warning: Config analysis failed: %v\n", err)
		} else {
			findings = append(findings, staticFindings...)
		}
	}

	// Analyze Go code for NoSQL injection patterns
	if target.Path != "" {
		codeFindings, err := s.analyzeCode(ctx, target.Path)
		if err != nil {
			fmt.Printf("Warning: Code analysis failed: %v\n", err)
		} else {
			findings = append(findings, codeFindings...)
		}
	}

	return findings, nil
}

// SupportedRuleTypes returns the rule types this scanner supports
func (s *DatabaseScanner) SupportedRuleTypes() []string {
	return []string{"config_check", "live_query", "ast_match", "regex"}
}

// performLiveAudit connects to MongoDB and performs security audit
func (s *DatabaseScanner) performLiveAudit(ctx context.Context, uri string) ([]models.Finding, error) {
	findings := []models.Finding{}

	// Connect to MongoDB
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to MongoDB: %w", err)
	}
	defer client.Disconnect(ctx)

	s.client = client

	// Check authentication
	findings = append(findings, s.checkAuth(ctx)...)

	// Check TLS configuration
	findings = append(findings, s.checkTLS(ctx)...)

	// Check encryption at rest
	findings = append(findings, s.checkEncryption(ctx)...)

	// Check network exposure
	findings = append(findings, s.checkNetworkExposure(ctx)...)

	// Check user privileges
	findings = append(findings, s.checkUserPrivileges(ctx)...)

	// Check audit logging
	findings = append(findings, s.checkAuditLogging(ctx)...)

	// Check scripting
	findings = append(findings, s.checkScripting(ctx)...)

	// Check version
	findings = append(findings, s.checkVersion(ctx)...)

	// Check indexes on auth fields
	findings = append(findings, s.checkAuthIndexes(ctx)...)

	// Check backup encryption
	findings = append(findings, s.checkBackupEncryption(ctx)...)

	return findings, nil
}

// checkAuth checks if authentication is enabled (DB-001)
func (s *DatabaseScanner) checkAuth(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	// Get command line options
	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check if authorization is enabled
	security, ok := cmdLineOpts["security"].(bson.M)
	if !ok || security["authorization"] != "enabled" {
		findings = append(findings, models.Finding{
			RuleID:     "DB-001",
			Title:      "MongoDB Authentication Disabled",
			Description: "MongoDB is running without authentication enabled",
			Severity:   models.SeverityCritical,
			Category:    "auth-disabled",
			Location: models.FindingLocation{
				File: "MongoDB Server",
			},
			Metadata: models.FindingMetadata{
				Status: models.FindingStatusOpen,
			},
		})
	}

	return findings
}

// checkTLS checks TLS configuration (DB-005)
func (s *DatabaseScanner) checkTLS(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check net.tls.mode
	net, ok := cmdLineOpts["net"].(bson.M)
	if ok {
		tls, ok := net["tls"].(bson.M)
		if !ok || tls["mode"] != "requireSSL" {
			findings = append(findings, models.Finding{
				RuleID:     "DB-005",
				Title:      "MongoDB TLS Not Required",
				Description: "MongoDB is not enforcing TLS/SSL connections",
				Severity:   models.SeverityHigh,
				Category:    "tls-missing",
				Location: models.FindingLocation{
					File: "MongoDB Server",
				},
				Metadata: models.FindingMetadata{
					Status: models.FindingStatusOpen,
				},
			})
		}
	}

	return findings
}

// checkEncryption checks encryption at rest (DB-004)
func (s *DatabaseScanner) checkEncryption(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check security.encryptionKeyFile
	security, ok := cmdLineOpts["security"].(bson.M)
	if !ok || security["encryptionKeyFile"] == nil {
		findings = append(findings, models.Finding{
			RuleID:     "DB-004",
			Title:      "MongoDB Encryption at Rest Not Enabled",
			Description: "WiredTiger encryption is not configured",
			Severity:   models.SeverityHigh,
			Category:    "encryption-missing",
			Location: models.FindingLocation{
				File: "MongoDB Server",
			},
			Metadata: models.FindingMetadata{
				Status: models.FindingStatusOpen,
			},
		})
	}

	return findings
}

// checkNetworkExposure checks network binding (DB-006)
func (s *DatabaseScanner) checkNetworkExposure(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check net.bindIp
	net, ok := cmdLineOpts["net"].(bson.M)
	if ok {
		bindIp, ok := net["bindIp"].(string)
		if ok && strings.Contains(bindIp, "0.0.0.0") {
			findings = append(findings, models.Finding{
				RuleID:     "DB-006",
				Title:      "MongoDB Bound to All Interfaces",
				Description: "MongoDB is bound to 0.0.0.0 without IP whitelist",
				Severity:   models.SeverityMedium,
				Category:    "network-exposure",
				Location: models.FindingLocation{
					File: "MongoDB Server",
				},
				Metadata: models.FindingMetadata{
					Status: models.FindingStatusOpen,
				},
			})
		}
	}

	return findings
}

// checkUserPrivileges checks for excessive privileges (DB-003)
func (s *DatabaseScanner) checkUserPrivileges(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	// List users and check their roles
	users, err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "usersInfo", Value: 1}}).DecodeBytes()
	if err != nil {
		return findings
	}

	// Parse users and check for root role
	// This is simplified - real implementation would parse the response properly
	_ = users

	return findings
}

// checkAuditLogging checks if audit logging is enabled (DB-008)
func (s *DatabaseScanner) checkAuditLogging(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check auditLog configuration
	if cmdLineOpts["auditLog"] == nil {
		findings = append(findings, models.Finding{
			RuleID:     "DB-008",
			Title:      "MongoDB Audit Logging Disabled",
			Description: "MongoDB audit logging is not configured",
			Severity:   models.SeverityMedium,
			Category:    "audit-disabled",
			Location: models.FindingLocation{
				File: "MongoDB Server",
			},
			Metadata: models.FindingMetadata{
				Status: models.FindingStatusOpen,
			},
		})
	}

	return findings
}

// checkScripting checks if server-side JS is enabled (DB-009)
func (s *DatabaseScanner) checkScripting(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var cmdLineOpts bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}).Decode(&cmdLineOpts)
	if err != nil {
		return findings
	}

	// Check security.javascriptEnabled
	security, ok := cmdLineOpts["security"].(bson.M)
	if ok {
		if jsEnabled, ok := security["javascriptEnabled"].(bool); ok && jsEnabled {
			findings = append(findings, models.Finding{
				RuleID:     "DB-009",
				Title:      "MongoDB Scripting Enabled",
				Description: "Server-side JavaScript execution is enabled",
				Severity:   models.SeverityMedium,
				Category:    "scripting-enabled",
				Location: models.FindingLocation{
					File: "MongoDB Server",
				},
				Metadata: models.FindingMetadata{
					Status: models.FindingStatusOpen,
				},
			})
		}
	}

	return findings
}

// checkVersion checks for outdated MongoDB version (DB-012)
func (s *DatabaseScanner) checkVersion(ctx context.Context) []models.Finding {
	findings := []models.Finding{}

	var buildInfo bson.M
	err := s.client.Database("admin").RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Decode(&buildInfo)
	if err != nil {
		return findings
	}

	// Get version string
	version, ok := buildInfo["version"].(string)
	if !ok {
		return findings
	}

	// Compare with known CVE versions (simplified)
	// In real implementation, would check against CVE database
	_ = version

	return findings
}

// checkAuthIndexes checks for indexes on auth fields (DB-010)
func (s *DatabaseScanner) checkAuthIndexes(ctx context.Context) []models.Finding {
	// Placeholder - would check indexes on user collections
	return []models.Finding{}
}

// checkBackupEncryption checks backup encryption settings (DB-011)
func (s *DatabaseScanner) checkBackupEncryption(ctx context.Context) []models.Finding {
	// Placeholder - would check backup configuration
	return []models.Finding{}
}

// analyzeConfigFile analyzes mongod.conf for security issues
func (s *DatabaseScanner) analyzeConfigFile(ctx context.Context, configPath string) ([]models.Finding, error) {
	// Placeholder - would parse YAML config file
	return []models.Finding{}, nil
}

// analyzeCode scans Go code for NoSQL injection patterns
func (s *DatabaseScanner) analyzeCode(ctx context.Context, path string) ([]models.Finding, error) {
	// Placeholder - would use go/ast to find NoSQL injection patterns
	return []models.Finding{}, nil
}
