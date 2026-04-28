package config

import "github.com/spf13/viper"

// SetDefaults sets default values for all configuration options
func SetDefaults(v *viper.Viper) {
	// MongoDB defaults
	v.SetDefault("mongo.uri", "mongodb://localhost:27017")
	v.SetDefault("mongo.database", "secscan")

	// Scan defaults
	v.SetDefault("scan.profile", "default")
	v.SetDefault("scan.exclude", []string{"vendor/", "node_modules/", "*.test.*"})
	v.SetDefault("scan.severity_threshold", "low")
	v.SetDefault("scan.max_concurrent", 8)
	v.SetDefault("scan.timeout", "10m")

	// Frontend scanner defaults
	v.SetDefault("frontend.enabled", true)
	v.SetDefault("frontend.extensions", []string{".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"})
	v.SetDefault("frontend.framework", "auto")

	// Backend scanner defaults
	v.SetDefault("backend.enabled", true)
	v.SetDefault("backend.go_module_path", "./go.mod")

	// Database scanner defaults
	v.SetDefault("database.enabled", true)
	v.SetDefault("database.connection_uri", "mongodb://localhost:27017")
	v.SetDefault("database.check_live", true)
	v.SetDefault("database.config_path", "")

	// Reporting defaults
	v.SetDefault("reporting.default_format", "json")
	v.SetDefault("reporting.output_dir", "./secscan-reports")

	// Server defaults
	v.SetDefault("server.port", 8080)
	v.SetDefault("server.host", "localhost")
	v.SetDefault("server.auth.enabled", false)
	v.SetDefault("server.auth.jwt_secret", "${SECSCAN_JWT_SECRET}")
	v.SetDefault("server.auth.token_expiry", "24h")
	v.SetDefault("server.cors.allowed_origins", []string{"http://localhost:3000"})
	v.SetDefault("server.cors.allowed_methods", []string{"GET", "POST", "PUT", "DELETE"})
	v.SetDefault("server.rate_limit.requests_per_minute", 60)
}
