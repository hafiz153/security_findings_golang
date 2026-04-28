package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spf13/cobra"
)

// TestScanCommand tests the scan command
func TestScanCommand(t *testing.T) {
	// Create a new command
	cmd := newScanCommand()
	
	// Test with --help flag
	cmd.SetArgs([]string{"--help"})
	var buf bytes.Buffer
	cmd.SetOutput(&buf)
	
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("ScanCommand --help error = %v", err)
	}
	
	if !bytes.Contains(buf.Bytes(), "Run a security scan") {
		t.Error("ScanCommand --help should contain description")
	}
}

// TestFindingsListCommand tests the findings list command
func TestFindingsListCommand(t *testing.T) {
	cmd := newFindingsListCommand()
	
	// Test with --help
	cmd.SetArgs([]string{"--help"})
	var buf bytes.Buffer
	cmd.SetOutput(&buf)
	
	err := cmd.Execute()
	if err != nil {
		t.Fatalf("FindingsListCommand --help error = %v", err)
	}
}

// TestAPIServer_HealthCheck tests the health endpoint
func TestAPIServer_HealthCheck(t *testing.T) {
	// Create a test server (placeholder - would use actual server)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	
	ts := httptest.NewServer(handler)
	defer ts.Close()
	
	// Make request
	resp, err := http.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("Health check request error = %v", err)
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Health check status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// TestJWTAuthMiddleware tests the JWT authentication middleware
func TestJWTAuthMiddleware(t *testing.T) {
	// Create a simple handler
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	
	// Wrap with JWT middleware (using a test secret)
	middleware := JWTAuthMiddleware("test-secret")
	protected := middleware(handler)
	
	ts := httptest.NewServer(protected)
	defer ts.Close()
	
	// Test without token
	resp, err := http.Get(ts.URL)
	if err != nil {
		t.Fatalf("Request error = %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Without token status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	
	// Test with invalid token
	client := &http.Client{}
	req, _ := http.NewRequest("GET", ts.URL, nil)
	req.Header.Set("Authorization", "Bearer invalid-token")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("Request error = %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Invalid token status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
}

// TestWebSocketManager tests WebSocket functionality
func TestWebSocketManager(t *testing.T) {
	// Create manager
	manager := NewWebSocketManager()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	
	manager.Start(ctx)
	
	// Create test server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manager.HandleWebSocket(w, r, "test-scan-1")
	}))
	defer ts.Close()
	
	// Connect to WebSocket
	url := "ws" + ts.URL[4:] // Convert http to ws
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("WebSocket dial error = %v", err)
	}
	defer conn.Close()
	
	// Send a test message
	err = conn.WriteMessage(websocket.TextMessage, []byte("test"))
	if err != nil {
		t.Fatalf("WebSocket write error = %v", err)
	}
	
	// Note: In real test, would verify server response
}
