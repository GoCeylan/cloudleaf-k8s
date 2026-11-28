package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func sampleRawWithSecrets() api.RawClusterInventory {
	return api.RawClusterInventory{
		Namespaces: []string{"prod", "kube-system"},
		Services: []api.RawServiceInfo{
			{Namespace: "prod", Name: "payments-api", Ports: []int{8080}},
			{Namespace: "kube-system", Name: "kube-dns", Ports: []int{53}},
		},
		Workloads: []api.RawWorkloadInfo{
			{
				Namespace:    "prod",
				Name:         "payments-api",
				EnvVarKeys:   []string{"STRIPE_KEY", "LEDGER_DB_URL"},
				EnvVarValues: map[string]string{"STRIPE_KEY": "sk_live_MUST_NEVER_LEAVE_CLUSTER"},
			},
			{
				Namespace: "prod",
				Name:      "ai-ops-agent",
				MCPTools:  []string{"get_pod_logs", "query_prometheus"},
			},
		},
		SecretNames:  map[string][]string{"prod": {"stripe-prod-webhook-key"}},
		SecretValues: map[string]string{"prod/stripe-prod-webhook-key": "whsec_TOP_SECRET_999"},
	}
}

func TestAnthropicProviderWireContractAndZeroSecretLeakage(t *testing.T) {
	var capturedBody string
	var capturedKey string

	mockHTTP := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedKey = r.Header.Get("x-api-key")
			b, _ := io.ReadAll(r.Body)
			capturedBody = string(b)

			// Simulate Claude returning a markdown-fenced valid TrapSet JSON.
			trapJSON := "```json\n" + `{
				"name": "llm-planned-traps",
				"traps": [
					{"id":"t1","kind":"decoy-service","namespace":"prod","name":"payments-settlement-legacy","decoyPort":8443,"decoyPath":"/v1/settlement/export","rationale":"Matches payments naming"},
					{"id":"t2","kind":"canary-rbac","namespace":"prod","name":"payments-audit-bot","canaryToken":"cl_canary_abc123","rationale":"Zero-priv token"},
					{"id":"t3","kind":"file-honeytoken","namespace":"prod","name":"payments-backup-json","filePath":"/var/run/secrets/cloudleaf/payments-backup.json","rationale":"eBPF file trap"},
					{"id":"t4","kind":"mcp-tool","namespace":"prod","name":"mcp-vault-trap","mcpToolName":"dump_prod_stripe_keys","rationale":"Canary MCP tool"}
				]
			}` + "\n```"

			respBytes, _ := json.Marshal(map[string]any{
				"content": []map[string]string{{"text": trapJSON}},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(respBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	provider := &AnthropicProvider{
		APIKey:     "test-anthropic-key",
		Model:      "claude-sonnet-4-5",
		BaseURL:    "https://mock.anthropic.local",
		HTTPClient: mockHTTP,
	}

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	ts, _, err := New(provider).Plan(context.Background(), sampleRawWithSecrets(), policy)
	if err != nil {
		t.Fatalf("Anthropic planner failed: %v", err)
	}
	if capturedKey != "test-anthropic-key" {
		t.Fatalf("expected x-api-key header, got %q", capturedKey)
	}
	for _, secret := range []string{"sk_live_MUST_NEVER_LEAVE_CLUSTER", "whsec_TOP_SECRET_999", "kube-dns"} {
		if strings.Contains(capturedBody, secret) {
			t.Fatalf("LLM HTTP payload leaked forbidden value %q!", secret)
		}
	}
	if len(ts.Traps) != 4 || ts.GeneratedBy != "anthropic/claude-sonnet-4-5" {
		t.Fatalf("unexpected trapset: %+v", ts)
	}
}

func TestOpenAIProviderRejectsHallucinatedCollisionFromLLM(t *testing.T) {
	mockHTTP := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			// Simulate an LLM hallucinating a decoy service that collides with real "payments-api".
			hallucinated := `{
				"name": "bad-llm-plan",
				"traps": [
					{"id":"t1","kind":"decoy-service","namespace":"prod","name":"payments-api","decoyPort":8443,"decoyPath":"/admin"}
				]
			}`
			respBytes, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{"content": hallucinated}}},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(respBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	provider := &OpenAIProvider{
		APIKey:     "test-openai-key",
		Model:      "gpt-4.1-mini",
		BaseURL:    "https://mock.openai.local/v1",
		HTTPClient: mockHTTP,
	}

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	_, _, err := New(provider).Plan(context.Background(), sampleRawWithSecrets(), policy)
	if err == nil {
		t.Fatal("expected deterministic validator to reject hallucinated service collision")
	}
	if !strings.Contains(err.Error(), "collides with existing real Service") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestLiveLLMPlannerIntegration runs against a real LLM API when explicitly opted in:
//
//	CLOUDLEAF_LIVE_LLM_TEST=1 ANTHROPIC_API_KEY=... go test -v ./internal/planner -run TestLiveLLM
func TestLiveLLMPlannerIntegration(t *testing.T) {
	if os.Getenv("CLOUDLEAF_LIVE_LLM_TEST") != "1" {
		t.Skip("set CLOUDLEAF_LIVE_LLM_TEST=1 with ANTHROPIC_API_KEY, OPENAI_API_KEY, or OLLAMA_HOST to run live LLM test")
	}
	provider := AutoDetectProvider()
	if provider.Name() == "deterministic-offline-synthesizer" {
		t.Fatal("CLOUDLEAF_LIVE_LLM_TEST=1 set, but no ANTHROPIC_API_KEY, OPENAI_API_KEY, or OLLAMA_HOST provided")
	}

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	ts, _, err := New(provider).Plan(context.Background(), sampleRawWithSecrets(), policy)
	if err != nil {
		t.Fatalf("live LLM planner (%s) failed validation or API call: %v", provider.Name(), err)
	}
	t.Logf("Live LLM provider %s generated %d validated traps", ts.GeneratedBy, len(ts.Traps))
}
