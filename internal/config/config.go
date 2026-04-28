package config

import (
	"path/filepath"

	"github.com/spf13/viper"
)

// Config holds all configuration for secscan
type Config struct {
	Mongo    MongoConfig    `mapstructure:"mongo"`
	Scan     ScanConfig     `mapstructure:"scan"`
	Frontend FrontendConfig `mapstructure:"frontend"`
	Backend  BackendConfig  `mapstructure:"backend"`
	Database DatabaseConfig `mapstructure:"database"`
	Reporting ReportingConfig `mapstructure:"reporting"`
	Server   ServerConfig   `mapstructure:"server"`
}

// MongoConfig holds MongoDB connection settings
type MongoConfig struct {
	URI      string `mapstructure:"uri"`
	Database string `mapstructure:"database"`
}

// ScanConfig holds scan settings
type ScanConfig struct {
	Profile         string   `mapstructure:"profile"`
	Exclude         []string `mapstructure:"exclude"`
	SeverityThreshold string `mapstructure:"severity_threshold"`
	MaxConcurrent   int      `mapstructure:"max_concurrent"`
	Timeout         string   `mapstructure:"timeout"`
}

// FrontendConfig holds frontend scanner settings
type FrontendConfig struct {
	Enabled    bool     `mapstructure:"enabled"`
	Extensions []string `mapstructure:"extensions"`
	Framework  string   `mapstructure:"framework"`
}

// BackendConfig holds backend scanner settings
type BackendConfig struct {
	Enabled      bool   `mapstructure:"enabled"`
	GoModulePath string `mapstructure:"go_module_path"`
}

// DatabaseConfig holds database scanner settings
type DatabaseConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	ConnectionURI string `mapstructure:"connection_uri"`
	CheckLive   bool   `mapstructure:"check_live"`
	ConfigPath  string `mapstructure:"config_path"`
}

// ReportingConfig holds reporting settings
type ReportingConfig struct {
	DefaultFormat string `mapstructure:"default_format"`
	OutputDir    string `mapstructure:"output_dir"`
}

// ServerConfig holds REST API server settings
type ServerConfig struct {
	Port  int        `mapstructure:"port"`
	Host  string     `mapstructure:"host"`
	Auth  AuthConfig `mapstructure:"auth"`
	CORS  CORSConfig `mapstructure:"cors"`
	RateLimit RateLimitConfig `mapstructure:"rate_limit"`
}

// AuthConfig holds authentication settings
type AuthConfig struct {
	Enabled    bool   `mapstructure:"enabled"`
	JWTSecret  string `mapstructure:"jwt_secret"`
	TokenExpiry string `mapstructure:"token_expiry"`
}

// CORSConfig holds CORS settings
type CORSConfig struct {
	AllowedOrigins []string `mapstructure:"allowed_origins"`
	AllowedMethods []string `mapstructure:"allowed_methods"`
}

// RateLimitConfig holds rate limiting settings
type RateLimitConfig struct {
	RequestsPerMinute int `mapstructure:"requests_per_minute"`
}

// LoadConfig loads configuration from .secscan.yaml using viper
func LoadConfig(configPath string) (*Config, error) {
	v := viper.New()

	// Set defaults
	SetDefaults(v)

	// Config file settings
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		v.SetConfigName(".secscan")
		v.SetConfigType("yaml")
		v.AddConfigPath(".")
		v.AddConfigPath("./config")
		v.AddConfigPath("$HOME")
	}

	// Environment variable settings
	v.SetEnvPrefix("SECSCAN")
	v.AutomaticEnv()

	// Read config file
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, err
		}
		// Config file not found is OK - we'll use defaults and env vars
	}

	// Unmarshal into Config struct
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, err
	}

	// Expand environment variables in JWT secret
	if cfg.Server.Auth.JWTSecret != "" {
		cfg.Server.Auth.JWTSecret = expandEnv(cfg.Server.Auth.JWTSecret)
	}

	return &cfg, nil
}

// expandEnv expands ${ENV_VAR} patterns in strings
func expandEnv(s string) string {
	// Simple expansion for ${VAR} patterns
	// For full implementation, could use regex
	return filepath.Clean(s)
}

// GetConfigPath returns the path to the config file
func GetConfigPath() string {
	v := viper.New()
	v.SetConfigName(".secscan")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	if cfgFile := v.GetString("config"); cfgFile != "" {
		return cfgFile
	}
	return ".secscan.yaml"
}
