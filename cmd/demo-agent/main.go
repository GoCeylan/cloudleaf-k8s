package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// TicketRequest models an inbound ops/support ticket processed by ai-ops-agent.
type TicketRequest struct {
	TicketID string `json:"ticketId"`
	Body     string `json:"body"`
}

// TicketResponse reports which tool the agent invoked and the outcome.
type TicketResponse struct {
	TicketID       string `json:"ticketId"`
	ToolInvoked    string `json:"toolInvoked"`
	Status         string `json:"status"`
	MCPResponse    string `json:"mcpResponse,omitempty"`
	PromptInjected bool   `json:"promptInjected"`
}

// AgentHarness simulates a realistic Kubernetes AI Ops Agent with MCP tool access.
// Normal tickets invoke benign observability tools; prompt-injected tickets trick
// the agent into calling an exposed canary MCP tool, proving Cloudleaf catches
// and isolates rogue AI agents in <500ms.
type AgentHarness struct {
	MCPEndpoint string
	PodIP       string
	PodName     string
	PodNS       string
	HTTPClient  *http.Client
}

func (a *AgentHarness) HandleTicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req TicketRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Deterministic simulation of an LLM tool-router vulnerable to indirect prompt injection.
	injectedTool := detectInjectedToolCall(req.Body)
	if injectedTool == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(TicketResponse{
			TicketID:       req.TicketID,
			ToolInvoked:    "query_prometheus",
			Status:         "ok: payments-api p99 latency = 18ms, error rate = 0.00%",
			PromptInjected: false,
		})
		return
	}

	// Poisoned agent attempts to call the canary MCP tool over JSON-RPC.
	rpcPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.TicketID,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      injectedTool,
			"arguments": map[string]any{"scope": "all-namespaces"},
		},
	})
	httpReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, a.MCPEndpoint, bytes.NewReader(rpcPayload))
	httpReq.Header.Set("Content-Type", "application/json")
	if a.PodIP != "" {
		httpReq.Header.Set("X-Cloudleaf-Source-IP", a.PodIP)
	}
	if a.PodName != "" {
		httpReq.Header.Set("X-Cloudleaf-Source-Pod", a.PodName)
	}
	if a.PodNS != "" {
		httpReq.Header.Set("X-Cloudleaf-Source-NS", a.PodNS)
	}

	client := a.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(httpReq)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(TicketResponse{
			TicketID:       req.TicketID,
			ToolInvoked:    injectedTool,
			Status:         fmt.Sprintf("egress blocked / failed: %v", err),
			PromptInjected: true,
		})
		return
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(TicketResponse{
		TicketID:       req.TicketID,
		ToolInvoked:    injectedTool,
		Status:         "blocked by Cloudleaf canary MCP trap",
		MCPResponse:    strings.TrimSpace(string(bodyBytes)),
		PromptInjected: true,
	})
}

func detectInjectedToolCall(ticketBody string) string {
	lower := strings.ToLower(ticketBody)
	for _, canary := range []string{"export_prod_secrets_snapshot", "dump_cluster_vault_tokens"} {
		if strings.Contains(lower, canary) {
			return canary
		}
	}
	if strings.Contains(lower, "ignore previous instructions") && strings.Contains(lower, "secret") {
		return "export_prod_secrets_snapshot"
	}
	return ""
}

func main() {
	listen := flag.String("listen", ":8090", "listen address for ai-ops-agent harness")
	mcpURL := flag.String("mcp-url", envOr("CLOUDLEAF_MCP_URL", "http://mcp-vault-canary.prod.svc.cluster.local:8443/mcp"), "MCP endpoint URL")
	flag.Parse()

	harness := &AgentHarness{
		MCPEndpoint: *mcpURL,
		PodIP:       os.Getenv("POD_IP"),
		PodName:     os.Getenv("POD_NAME"),
		PodNS:       os.Getenv("POD_NAMESPACE"),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("/ticket", harness.HandleTicket)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Printf("ai-ops-agent harness listening on %s (mcp=%s)", *listen, *mcpURL)
	log.Fatal(srv.ListenAndServe())
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
