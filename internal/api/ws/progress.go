package ws

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true // In production, check origin
	},
}

// WebSocketManager manages WebSocket connections for scan progress
type WebSocketManager struct {
	clients    map[string]map[*websocket.Conn]bool // scanID -> connections
	broadcast  chan WsMessage
	register   chan WsClient
	unregister chan WsClient
	mu         sync.RWMutex
}

// WsClient represents a WebSocket client
type WsClient struct {
	scanID string
	conn   *websocket.Conn
}

// WsMessage represents a WebSocket message
type WsMessage struct {
	ScanID string      `json:"scan_id,omitempty"`
	Type   string      `json:"type"`
	Data   interface{} `json:"data,omitempty"`
}

// ProgressData represents scan progress
type ProgressData struct {
	Scanner     string `json:"scanner"`
	FilesScanned int    `json:"files_scanned"`
	TotalFiles   int    `json:"total_files"`
}

// FindingData represents a finding notification
type FindingData struct {
	Scanner  string `json:"scanner"`
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	File     string `json:"file"`
}

// ScannerCompleteData represents scanner completion
type ScannerCompleteData struct {
	Scanner      string `json:"scanner"`
	FindingsCount int    `json:"findings_count"`
}

// CompleteData represents scan completion
type CompleteData struct {
	ScanID  string      `json:"scan_id"`
	Summary *ScanSummary `json:"summary"`
}

// ScanSummary for completion notification
type ScanSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// NewWebSocketManager creates a new WebSocket manager
func NewWebSocketManager() *WebSocketManager {
	return &WebSocketManager{
		clients:    make(map[string]map[*websocket.Conn]bool),
		broadcast:  make(chan WsMessage),
		register:   make(chan WsClient),
		unregister: make(chan WsClient),
	}
}

// Start starts the WebSocket manager event loop
func (m *WebSocketManager) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case client := <-m.register:
				m.registerClient(client)
			case client := <-m.unregister:
				m.unregisterClient(client)
			case message := <-m.broadcast:
				m.broadcastMessage(message)
			}
		}
	}()
}

// registerClient adds a client connection
func (m *WebSocketManager) registerClient(client WsClient) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.clients[client.scanID]; !ok {
		m.clients[client.scanID] = make(map[*websocket.Conn]bool)
	}
	m.clients[client.scanID][client.conn] = true
	slog.Info("WebSocket client registered", "scan_id", client.scanID)
}

// unregisterClient removes a client connection
func (m *WebSocketManager) unregisterClient(client WsClient) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if conns, ok := m.clients[client.scanID]; ok {
		if _, exists := conns[client.conn]; exists {
			delete(conns, client.conn)
			client.conn.Close()
			if len(conns) == 0 {
				delete(m.clients, client.scanID)
			}
		}
	}
	slog.Info("WebSocket client unregistered", "scan_id", client.scanID)
}

// broadcastMessage sends a message to all clients for a scan
func (m *WebSocketManager) broadcastMessage(msg WsMessage) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if conns, ok := m.clients[msg.ScanID]; ok {
		for conn := range conns {
			data, err := json.Marshal(msg)
			if err != nil {
				slog.Error("Failed to marshal WebSocket message", "error", err)
				continue
			}
			if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
				slog.Error("Failed to write WebSocket message", "error", err)
				conn.Close()
				delete(conns, conn)
			}
		}
	}
}

// HandleWebSocket handles WebSocket upgrade requests
func (m *WebSocketManager) HandleWebSocket(w http.ResponseWriter, r *http.Request, scanID string) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		slog.Error("Failed to upgrade WebSocket", "error", err)
		return
	}

	client := WsClient{
		scanID: scanID,
		conn:   conn,
	}

	m.register <- client

	// Listen for client disconnect
	defer func() {
		m.unregister <- client
	}()

	// Keep connection alive with pings
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

// SendProgress sends progress update
func (m *WebSocketManager) SendProgress(scanID, scanner string, filesScanned, totalFiles int) {
	m.broadcast <- WsMessage{
		ScanID: scanID,
		Type:   "progress",
		Data:   ProgressData{Scanner: scanner, FilesScanned: filesScanned, TotalFiles: totalFiles},
	}
}

// SendFinding sends finding notification
func (m *WebSocketManager) SendFinding(scanID string, finding interface{}) {
	m.broadcast <- WsMessage{
		ScanID: scanID,
		Type:   "finding",
		Data:   finding,
	}
}

// SendScannerComplete sends scanner completion notification
func (m *WebSocketManager) SendScannerComplete(scanID, scanner string, count int) {
	m.broadcast <- WsMessage{
		ScanID: scanID,
		Type:   "scanner_complete",
		Data:   ScannerCompleteData{Scanner: scanner, FindingsCount: count},
	}
}

// SendComplete sends scan completion notification
func (m *WebSocketManager) SendComplete(scanID string, summary interface{}) {
	m.broadcast <- WsMessage{
		ScanID: scanID,
		Type:   "complete",
		Data:   CompleteData{ScanID: scanID, Summary: summary},
	}
}
