package main

import (
	"bytes"
	"testing"
)

// TestScanCommand_Flags tests scan command flags
func TestScanCommand_Flags(t *testing.T) {
	// Create a new root command for testing
	root := NewRootCommand()
	
	// Test --help flag
	root.SetArgs([]string{"scan", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("scan --help error = %v", err)
	}
	
	if !bytes.Contains(buf.Bytes(), []byte("Run a security scan")) {
		t.Error("scan --help should contain description")
	}
}

// TestFindingsCommand tests findings subcommand
func TestFindingsCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test findings list --help
	root.SetArgs([]string{"findings", "list", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("findings list --help error = %v", err)
	}
}

// TestReportCommand tests report subcommand
func TestReportCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test report generate --help
	root.SetArgs([]string{"report", "generate", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("report generate --help error = %v", err)
	}
}

// TestRulesCommand tests rules subcommand
func TestRulesCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test rules list --help
	root.SetArgs([]string{"rules", "list", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("rules list --help error = %v", err)
	}
}

// TestConfigCommand tests config subcommand
func TestConfigCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test config init --help
	root.SetArgs([]string{"config", "init", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("config init --help error = %v", err)
	}
}

// TestHistoryCommand tests history command
func TestHistoryCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test history --help
	root.SetArgs([]string{"history", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("history --help error = %v", err)
	}
}

// TestServeCommand tests serve command
func TestServeCommand(t *testing.T) {
	root := NewRootCommand()
	
	// Test serve --help
	root.SetArgs([]string{"serve", "--help"})
	var buf bytes.Buffer
	root.SetOutput(&buf)
	
	err := root.Execute()
	if err != nil {
		t.Fatalf("serve --help error = %v", err)
	}
}
