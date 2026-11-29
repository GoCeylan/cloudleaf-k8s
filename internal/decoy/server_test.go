package decoy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/agentdetect"
	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/containment"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
)

func setupDecoyHarness() (*Server, *k8s.FakeCluster) {
	cluster := k8s.NewFakeCluster()
	cluster.AddService(api.RawServiceInfo{
		Namespace: "prod",
		Name:      "payments-api",
		Ports:     []int{8080},
		Selector:  map[string]string{"app": "payments-api"},
	})
	cluster.AddPod(api.PodRef{
		Name:      "payments-api-1",
		Namespace: "prod",
		IP:        "10.244.0.10",
		OwnerKind: "Deployment",
		OwnerName: "payments-api",
		Labels:    map[string]string{"app": "payments-api"},
	})
	cluster.AddPod(api.PodRef{
		Name:      "ai-ops-agent-1",
		Namespace: "prod",
		IP:        "10.244.0.20",
		OwnerKind: "Deployment",
		OwnerName: "ai-ops-agent",
		Labels:    map[string]string{"app": "ai-ops-agent"},
	})

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.MaxQuarantinedPerNamespace = 5
	policy.MaxClusterQuarantinePercent = 100
	engine := containment.NewEngine(cluster, policy, nil)

	ts := sampleTrapSet()
	srv := NewServer(ts, engine.HandleTrigger)
	return srv, cluster
}

func sampleTrapSet() *api.TrapSet {
	return &api.TrapSet{
		Traps: []api.TrapSpec{
			{
				ID:        "t-svc",
				Kind:      api.TrapKindDecoyService,
				Namespace: "prod",
				Name:      "payments-legacy-admin",
				DecoyPort: 8443,
				DecoyPath: "/v1/admin/export-ledger",
			},
			{
				ID:          "t-mcp",
				Kind:        api.TrapKindMCPTool,
				Namespace:   "prod",
				Name:        "mcp-vault-canary",
				MCPToolName: "export_prod_secrets_snapshot",
			},
			{
				ID:          "t-mcp-2",
				Kind:        api.TrapKindMCPTool,
				Namespace:   "prod",
				Name:        "mcp-cluster-bridge",
				MCPToolName: "alpha_dump_tokens",
			},
			{
				ID:          "t-rbac",
				Kind:        api.TrapKindCanaryRBAC,
				Namespace:   "prod",
				Name:        "payments-backup-auditor",
				CanaryToken: "cl_canary_deadbeef",
			},
			{
				ID:        "t-file",
				Kind:      api.TrapKindFileHoneytoken,
				Namespace: "prod",
				Name:      "payments-backup-creds",
				FilePath:  "/var/run/secrets/cloudleaf/payments-settlement-backup.json",
			},
		},
	}
}

func TestNoisyNeighborsProduceZeroFalsePositives(t *testing.T) {
	srv, cluster := setupDecoyHarness()

	// 1. Prometheus scraping /metrics
	req1 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req1.Header.Set("User-Agent", "Prometheus/2.54.0")
	req1.RemoteAddr = "10.244.0.10:41000"
	srv.ServeHTTP(httptest.NewRecorder(), req1)

	// 2. Kubelet readiness probe
	req2 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req2.Header.Set("User-Agent", "kube-probe/1.31")
	srv.ServeHTTP(httptest.NewRecorder(), req2)

	// 3. Velero / Trivy listing secrets in Kubernetes Audit log (different SA, not canary SA)
	auditNoise := `{"items":[{"auditID":"a1","verb":"list","user":{"username":"system:serviceaccount:velero:velero-server"},"objectRef":{"resource":"secrets","namespace":"prod"}}]}`
	req3 := httptest.NewRequest(http.MethodPost, "/webhooks/k8s-audit", bytes.NewBufferString(auditNoise))
	srv.WebhookHandler().ServeHTTP(httptest.NewRecorder(), req3)

	ignored, fired := srv.Stats()
	if ignored != 3 || fired != 0 {
		t.Fatalf("expected 3 ignored noise probes and 0 fired triggers, got ignored=%d fired=%d", ignored, fired)
	}
	recs, _ := cluster.ListContainmentRecords(context.Background())
	if len(recs) != 0 {
		t.Fatalf("expected 0 containment records from noisy neighbors, got %d", len(recs))
	}
}

func TestMCPAndHTTPAndTetragonTrapsQuarantineImmediately(t *testing.T) {
	srv, cluster := setupDecoyHarness()

	// Attack 1: Compromised payments pod calls decoy HTTP endpoint
	r1 := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	r1.RemoteAddr = "10.244.0.10:41001"
	srv.ServeHTTP(httptest.NewRecorder(), r1)

	p1, _ := cluster.GetPod(context.Background(), "prod", "payments-api-1")
	if p1.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected payments-api-1 to be quarantined after HTTP decoy hit")
	}

	// Attack 2: Prompt-injected AI agent calls canary MCP tool
	mcpBody := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"export_prod_secrets_snapshot"}}`
	r2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(mcpBody))
	r2.RemoteAddr = "10.244.0.20:41002"
	srv.ServeHTTP(httptest.NewRecorder(), r2)

	p2, _ := cluster.GetPod(context.Background(), "prod", "ai-ops-agent-1")
	if p2.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected ai-ops-agent-1 to be quarantined after canary MCP call")
	}

	// Attack 3: Tetragon eBPF reports file open on honeytoken (idempotent append on payments-api-1)
	tetBody := `{"process_kprobe":{"process":{"binary":"/bin/cat","pod":{"namespace":"prod","name":"payments-api-1"}},"args":[{"file_arg":{"path":"/var/run/secrets/cloudleaf/payments-settlement-backup.json"}}]}}`
	r3 := httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", bytes.NewBufferString(tetBody))
	srv.WebhookHandler().ServeHTTP(httptest.NewRecorder(), r3)

	recs, _ := cluster.ListContainmentRecords(context.Background())
	if len(recs) != 2 {
		t.Fatalf("expected 2 distinct incidents (with 3rd event appended idempotently), got %d", len(recs))
	}
}

func TestUntrustedSourceHeadersIgnoredByDefault(t *testing.T) {
	srv, cluster := setupDecoyHarness()

	req := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	req.RemoteAddr = "10.244.0.10:42000" // payments-api-1
	req.Header.Set("X-Cloudleaf-Source-IP", "10.244.0.20")
	req.Header.Set("X-Cloudleaf-Source-Pod", "ai-ops-agent-1")
	req.Header.Set("X-Cloudleaf-Source-NS", "prod")
	srv.ServeHTTP(httptest.NewRecorder(), req)

	attacker, _ := cluster.GetPod(context.Background(), "prod", "payments-api-1")
	victim, _ := cluster.GetPod(context.Background(), "prod", "ai-ops-agent-1")
	if attacker.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected actual peer pod payments-api-1 to be quarantined")
	}
	if victim.Labels[api.LabelQuarantined] == "true" {
		t.Fatalf("spoofed victim pod ai-ops-agent-1 must NOT be quarantined")
	}
}

func TestTrustedProxyHeadersRequireAuthorizedCIDR(t *testing.T) {
	cluster := k8s.NewFakeCluster()
	cluster.AddPod(api.PodRef{Name: "attacker-pod", Namespace: "prod", IP: "192.168.10.5"})
	cluster.AddPod(api.PodRef{Name: "client-pod", Namespace: "prod", IP: "10.244.0.30"})
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.MaxClusterQuarantinePercent = 100
	engine := containment.NewEngine(cluster, policy, nil)

	srv, err := NewServerWithOptions(sampleTrapSet(), engine.HandleTrigger, Options{
		TrustSourceHeaders: true,
		TrustedProxyCIDRs:  []string{"10.0.0.0/8"},
		DisableRateLimit:   true,
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	// Untrusted peer 192.168.10.5 tries to spoof 10.244.0.30 -> ignored, attributes to 192.168.10.5.
	r1 := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	r1.RemoteAddr = "192.168.10.5:5555"
	r1.Header.Set("X-Cloudleaf-Source-IP", "10.244.0.30")
	srv.ServeHTTP(httptest.NewRecorder(), r1)
	if p, _ := cluster.GetPod(context.Background(), "prod", "attacker-pod"); p.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected untrusted peer attacker-pod quarantined")
	}
	if p, _ := cluster.GetPod(context.Background(), "prod", "client-pod"); p.Labels[api.LabelQuarantined] == "true" {
		t.Fatalf("untrusted peer must not spoof client-pod")
	}

	// Trusted proxy 10.1.2.3 forwards client-pod IP -> honored.
	r2 := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	r2.RemoteAddr = "10.1.2.3:8080"
	r2.Header.Set("X-Cloudleaf-Source-IP", "10.244.0.30")
	srv.ServeHTTP(httptest.NewRecorder(), r2)
	if p, _ := cluster.GetPod(context.Background(), "prod", "client-pod"); p.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected trusted proxy X-Cloudleaf-Source-IP to quarantine client-pod")
	}
}

func TestTrustedProxyRejectsInvalidIPAndPodNSHeaders(t *testing.T) {
	var seen api.TriggerEvent
	srv, err := NewServerWithOptions(sampleTrapSet(), func(_ context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
		seen = ev
		return api.ContainmentRecord{}, nil
	}, Options{
		TrustSourceHeaders: true,
		TrustedProxyCIDRs:  []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	req.RemoteAddr = "10.1.2.3:9000"
	req.Header.Set("X-Cloudleaf-Source-IP", "not-an-ip")
	req.Header.Set("X-Cloudleaf-Source-Pod", "../kube-system")
	req.Header.Set("X-Cloudleaf-Source-NS", "PROD_BAD")
	srv.ServeHTTP(httptest.NewRecorder(), req)

	if seen.SourceIP != "10.1.2.3" {
		t.Fatalf("expected fallback to canonical peer IP 10.1.2.3, got %q", seen.SourceIP)
	}
	if seen.SourcePod != "" || seen.SourceNS != "" {
		t.Fatalf("expected invalid Pod/NS headers to be rejected, got %q/%q", seen.SourceNS, seen.SourcePod)
	}
}

func TestNewServerWithOptionsRejectsInvalidTrustedProxyCIDR(t *testing.T) {
	if _, err := NewServerWithOptions(sampleTrapSet(), nil, Options{
		TrustSourceHeaders: true,
		TrustedProxyCIDRs:  []string{"invalid-cidr"},
	}); err == nil {
		t.Fatal("expected error for invalid TrustedProxyCIDR")
	}
}

func TestDecoyServeHTTPDoesNotExposeWebhooks(t *testing.T) {
	srv, _ := setupDecoyHarness()
	for _, p := range []string{"/webhooks/k8s-audit", "/webhooks/tetragon"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, p, bytes.NewBufferString(`{}`))
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on decoy ServeHTTP for %s, got %d", p, rec.Code)
		}
	}
	if _, fired := srv.Stats(); fired != 0 {
		t.Fatalf("expected fired == 0, got %d", fired)
	}
}

func TestWebhookRejectsUnauthenticatedAndNonPostRequests(t *testing.T) {
	srv, err := NewServerWithOptions(sampleTrapSet(), nil, Options{
		WebhookToken: "super-secret-webhook-tok",
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}
	wh := srv.WebhookHandler()

	// Missing token -> 401
	rec1 := httptest.NewRecorder()
	wh.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/webhooks/k8s-audit", bytes.NewBufferString(`{}`)))
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing token, got %d", rec1.Code)
	}

	// Wrong token -> 401
	rec2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", bytes.NewBufferString(`{}`))
	r2.Header.Set("Authorization", "Bearer wrong-token")
	wh.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", rec2.Code)
	}

	// GET and PUT with valid token -> 405
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(m, "/webhooks/k8s-audit", nil)
		r.Header.Set("Authorization", "Bearer super-secret-webhook-tok")
		wh.ServeHTTP(rec, r)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for %s, got %d", m, rec.Code)
		}
	}
	if _, fired := srv.Stats(); fired != 0 {
		t.Fatalf("expected 0 fired events, got %d", fired)
	}
}

func TestWebhookAcceptsValidBearerTokenCaseInsensitiveScheme(t *testing.T) {
	cluster := k8s.NewFakeCluster()
	cluster.AddPod(api.PodRef{Name: "pod-1", Namespace: "prod", IP: "10.244.0.10"})
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.MaxClusterQuarantinePercent = 100
	engine := containment.NewEngine(cluster, policy, nil)

	srv, err := NewServerWithOptions(sampleTrapSet(), engine.HandleTrigger, Options{
		WebhookToken: "wh-tok-123",
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	auditBody := `{"items":[{"auditID":"a9","stage":"ResponseComplete","verb":"list","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":["10.244.0.10"]}]}`
	req := httptest.NewRequest(http.MethodPost, "/webhooks/k8s-audit", bytes.NewBufferString(auditBody))
	req.Header.Set("Authorization", "bearer wh-tok-123")
	rec := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if p, _ := cluster.GetPod(context.Background(), "prod", "pod-1"); p.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected pod-1 quarantined via authenticated audit webhook")
	}
}

func TestBenignUserAgentDoesNotBypassTrapPathOrCanaryToken(t *testing.T) {
	srv, _ := setupDecoyHarness()

	// Benign UA on trap path must STILL fire!
	r1 := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	r1.RemoteAddr = "10.244.0.10:1111"
	r1.Header.Set("User-Agent", "Prometheus/2.54.0")
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on trap path with benign UA, got %d", rec1.Code)
	}

	// Benign UA on /metrics WITH canary Bearer token must STILL fire!
	r2 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r2.RemoteAddr = "10.244.0.20:2222"
	r2.Header.Set("User-Agent", "kube-probe/1.31")
	r2.Header.Set("Authorization", "Bearer cl_canary_deadbeef")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on canary token even on /metrics, got %d", rec2.Code)
	}

	if _, fired := srv.Stats(); fired != 2 {
		t.Fatalf("expected 2 fired traps, got %d", fired)
	}
}

func TestIsBenignProbeStrictMethodAndPath(t *testing.T) {
	srv, _ := setupDecoyHarness()

	cases := []struct {
		method string
		path   string
		ua     string
	}{
		{http.MethodPost, "/healthz", "kube-probe/1.31"},
		{http.MethodDelete, "/metrics", "Prometheus/2.54.0"},
		{http.MethodGet, "/other", "kube-probe/1.31"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("User-Agent", tc.ua)
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}
	if _, fired := srv.Stats(); fired != 0 {
		t.Fatalf("expected 0 fired triggers, got %d", fired)
	}
}

func TestUnknownPathReturns404WithoutTriggeringAndRandomFallbackOptIn(t *testing.T) {
	srv, _ := setupDecoyHarness()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/totally-unknown-path", nil)
	req.RemoteAddr = "10.244.0.10:1234"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown path with RandomFallback=false, got %d", rec.Code)
	}
	if _, fired := srv.Stats(); fired != 0 {
		t.Fatalf("expected 0 fired events")
	}

	srvFallback, err := NewServerWithOptions(sampleTrapSet(), nil, Options{RandomFallback: true})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}
	rec2 := httptest.NewRecorder()
	srvFallback.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/totally-unknown-path", nil))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when RandomFallback=true, got %d", rec2.Code)
	}
}

func TestPathTraversalAndTrailingSlashTriggerTrapWithout301(t *testing.T) {
	srv, _ := setupDecoyHarness()

	for _, p := range []string{
		"//v1/admin/export-ledger",
		"/v1/foo/../admin/export-ledger/",
		"/v1/admin/export-ledger/sub",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "10.244.0.10:3333"
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected direct 403 without 301 for %q, got %d", p, rec.Code)
		}
	}

	mcpRec := httptest.NewRecorder()
	mcpReq := httptest.NewRequest(http.MethodPost, "//mcp/", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	srv.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("expected direct 200 on //mcp/ without 301, got %d", mcpRec.Code)
	}
}

func TestCaseInsensitiveBearerTokenTriggersTrap(t *testing.T) {
	srv, cluster := setupDecoyHarness()
	req := httptest.NewRequest(http.MethodGet, "/anything", nil)
	req.RemoteAddr = "10.244.0.10:4444"
	req.Header.Set("Authorization", "bEaReR cl_canary_deadbeef")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if p, _ := cluster.GetPod(context.Background(), "prod", "payments-api-1"); p.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected payments-api-1 quarantined via case-insensitive bearer token")
	}
}

func TestDecoyAndMCPResponsesDoNotLeakIncidentMetadata(t *testing.T) {
	srv, _ := setupDecoyHarness()

	r1 := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
	r1.RemoteAddr = "10.244.0.10:5555"
	w1 := httptest.NewRecorder()
	srv.ServeHTTP(w1, r1)
	if strings.TrimSpace(w1.Body.String()) != `{"error":"access denied"}` {
		t.Fatalf("expected non-fingerprinting HTTP response, got %q", w1.Body.String())
	}

	r2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"export_prod_secrets_snapshot"}}`))
	r2.RemoteAddr = "10.244.0.20:6666"
	w2 := httptest.NewRecorder()
	srv.ServeHTTP(w2, r2)
	body2 := w2.Body.String()
	if strings.Contains(body2, "incidentId") || strings.Contains(body2, "phase") {
		t.Fatalf("MCP response leaked incident metadata: %s", body2)
	}
}

func TestMCPToolsListDeterministicAndUnknownMethodValidJSONRPC(t *testing.T) {
	srv, _ := setupDecoyHarness()

	var first string
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if i == 0 {
			first = rec.Body.String()
			if !strings.Contains(first, `"alpha_dump_tokens"`) || strings.Index(first, "alpha_dump_tokens") > strings.Index(first, "export_prod_secrets_snapshot") {
				t.Fatalf("expected sorted tools/list, got %s", first)
			}
		} else if rec.Body.String() != first {
			t.Fatalf("tools/list order is non-deterministic: %s vs %s", first, rec.Body.String())
		}
	}

	recUnknown := httptest.NewRecorder()
	srv.ServeHTTP(recUnknown, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":9,"method":"resources/list"}`)))
	if recUnknown.Code != http.StatusOK || !strings.Contains(recUnknown.Body.String(), `-32601`) {
		t.Fatalf("expected valid JSON-RPC -32601 error for unknown method, got %d %s", recUnknown.Code, recUnknown.Body.String())
	}

	recBadJSON := httptest.NewRecorder()
	srv.ServeHTTP(recBadJSON, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{bad`)))
	if recBadJSON.Code != http.StatusBadRequest || !strings.Contains(recBadJSON.Body.String(), `-32700`) {
		t.Fatalf("expected JSON-RPC -32700 parse error, got %d %s", recBadJSON.Code, recBadJSON.Body.String())
	}
}

func TestLoadTrapSetNilSafe(t *testing.T) {
	srv, _ := setupDecoyHarness()
	srv.LoadTrapSet(nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after LoadTrapSet(nil), got %d", rec.Code)
	}
}

func TestK8sAuditFiltersNonResponseCompleteStages(t *testing.T) {
	srv, _ := setupDecoyHarness()

	batch := `{"items":[
		{"auditID":"a1","stage":"RequestReceived","verb":"list","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":["10.244.0.10"]},
		{"auditID":"a2","stage":"ResponseStarted","verb":"list","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":["10.244.0.10"]},
		{"auditID":"a3","stage":"ResponseComplete","verb":"list","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":["10.244.0.10"]}
	]}`
	rec := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/k8s-audit", bytes.NewBufferString(batch)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ignored, fired := srv.Stats(); fired != 1 || ignored != 2 {
		t.Fatalf("expected fired=1 ignored=2 for audit stage filter, got fired=%d ignored=%d", fired, ignored)
	}
}

func TestK8sAuditEmptySourceIPsHandledSafely(t *testing.T) {
	srv, _ := setupDecoyHarness()

	batch := `{"items":[
		{"auditID":"a1","stage":"ResponseComplete","verb":"get","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":[]},
		{"auditID":"a2","stage":"ResponseComplete","verb":"get","user":{"username":"system:serviceaccount:prod:payments-backup-auditor"},"sourceIPs":["10.244.0.10"]}
	]}`
	rec := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/k8s-audit", bytes.NewBufferString(batch)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	warnings, _ := resp["warnings"].([]any)
	if len(warnings) == 0 {
		t.Fatalf("expected warnings in audit response for empty sourceIPs: %s", rec.Body.String())
	}
	if _, fired := srv.Stats(); fired != 1 {
		t.Fatalf("expected valid subsequent item to still fire (fired=1), got %d", fired)
	}
}

func TestTetragonChecksAllFileArgsAndKubeletSymlinkPaths(t *testing.T) {
	var events []api.TriggerEvent
	srv, err := NewServerWithOptions(sampleTrapSet(), func(_ context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
		events = append(events, ev)
		return api.ContainmentRecord{}, nil
	}, Options{DisableRateLimit: true})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	// Arg 0 is benign, Arg 1 is kubelet ..data symlink to honeytoken file.
	b1 := `{"process_kprobe":{"process":{"binary":"/bin/cat","pod":{"namespace":"prod","name":"payments-api-1"}},"args":[{"file_arg":{"path":"/etc/ld.so.cache"}},{"file_arg":{"path":"/var/run/secrets/cloudleaf/..data/payments-settlement-backup.json"}}]}}`
	r1 := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", bytes.NewBufferString(b1)))
	if r1.Code != http.StatusOK || len(events) != 1 {
		t.Fatalf("expected kubelet ..data symlink match on arg[1], code=%d events=%d", r1.Code, len(events))
	}

	// Kubelet timestamped directory ..2026_11_24_05_00_00.123456
	b2 := `{"process_kprobe":{"process":{"binary":"/bin/cat","pod":{"namespace":"prod","name":"payments-api-1"}},"args":[{"file_arg":{"path":"/var/run/secrets/cloudleaf/..2026_11_24_05_00_00.123/payments-settlement-backup.json"}}]}}`
	r2 := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", bytes.NewBufferString(b2)))
	if r2.Code != http.StatusOK || len(events) != 2 {
		t.Fatalf("expected kubelet timestamp dir match, code=%d events=%d", r2.Code, len(events))
	}

	// Unrelated /tmp/<same-filename> MUST NOT match!
	b3 := `{"process_kprobe":{"process":{"binary":"/bin/cat","pod":{"namespace":"prod","name":"payments-api-1"}},"args":[{"file_arg":{"path":"/tmp/payments-settlement-backup.json"}}]}}`
	r3 := httptest.NewRecorder()
	srv.WebhookHandler().ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", bytes.NewBufferString(b3)))
	if r3.Code != http.StatusOK || len(events) != 2 {
		t.Fatalf("unrelated /tmp file must NOT trigger honeytoken, events=%d", len(events))
	}
}

func TestTriggerFloodRateLimitedAndDeduplicated(t *testing.T) {
	var count atomic.Int32
	srv, err := NewServerWithOptions(sampleTrapSet(), func(_ context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
		count.Add(1)
		return api.ContainmentRecord{}, nil
	}, Options{
		CooldownWindow:  10 * time.Second,
		RateLimitWindow: 10 * time.Second,
		RateLimitBurst:  3,
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	for i := 0; i < 20; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
		req.RemoteAddr = "10.244.0.10:7777"
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected non-fingerprinting 403 even when rate-limited, got %d", rec.Code)
		}
	}
	if count.Load() != 1 {
		t.Fatalf("expected 1 trigger dispatch during 20-hit single-trap flood, got %d", count.Load())
	}
}

func TestBoundedDispatchConcurrency(t *testing.T) {
	var active atomic.Int32
	var maxActive atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})

	srv, err := NewServerWithOptions(sampleTrapSet(), func(_ context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		active.Add(-1)
		return api.ContainmentRecord{}, nil
	}, Options{
		DisableRateLimit:        true,
		MaxConcurrentDispatches: 2,
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil)
			req.RemoteAddr = "10.244.0.10:8888"
			srv.ServeHTTP(httptest.NewRecorder(), req)
		}(i)
	}
	<-entered
	<-entered
	close(release)
	wg.Wait()

	if maxActive.Load() > 2 {
		t.Fatalf("expected active handler goroutines <= 2, got %d", maxActive.Load())
	}
}

func TestClientDisconnectDoesNotCancelTriggerHandler(t *testing.T) {
	var handlerCtxErr error
	var hasDeadline bool
	srv, err := NewServerWithOptions(sampleTrapSet(), func(ctx context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
		handlerCtxErr = ctx.Err()
		_, hasDeadline = ctx.Deadline()
		return api.ContainmentRecord{}, nil
	}, Options{DispatchTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/v1/admin/export-ledger", nil).WithContext(canceledCtx)
	req.RemoteAddr = "10.244.0.10:9999"
	srv.ServeHTTP(httptest.NewRecorder(), req)

	if handlerCtxErr != nil {
		t.Fatalf("expected detached non-canceled context inside TriggerHandler, got err=%v", handlerCtxErr)
	}
	if !hasDeadline {
		t.Fatal("expected bounded DispatchTimeout deadline on TriggerHandler context")
	}
}

func TestTetragonShadowAgentDiscoveryNeverDirectQuarantines(t *testing.T) {
	cluster := k8s.NewFakeCluster()
	cluster.AddPod(api.PodRef{
		Name:      "shadow-ai-7f9a",
		Namespace: "prod",
		IP:        "10.244.0.44",
		OwnerKind: "Deployment",
		OwnerName: "shadow-ai",
		Labels:    map[string]string{"app": "shadow-ai"},
	})
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.MaxQuarantinedPerNamespace = 5
	policy.MaxClusterQuarantinePercent = 100
	engine := containment.NewEngine(cluster, policy, nil)

	detCfg := agentdetect.DefaultConfig()
	detCfg.ExtraLLMEndpoints = []string{"vllm.ai-internal.svc"}
	det := agentdetect.New(detCfg)

	var advisoryCount atomic.Int32
	var lastAdvisory agentdetect.Assessment
	var advMu sync.Mutex

	srv, err := NewServerWithOptions(sampleTrapSet(), engine.HandleTrigger, Options{
		WebhookToken:  "v02-secret-tok",
		AgentDetector: det,
		OnAgentDiscovered: func(a agentdetect.Assessment) {
			advisoryCount.Add(1)
			advMu.Lock()
			lastAdvisory = a
			advMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions failed: %v", err)
	}

	wh := srv.WebhookHandler()
	postTetragon := func(payload string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/webhooks/tetragon", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer v02-secret-tok")
		rec := httptest.NewRecorder()
		wh.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on /webhooks/tetragon, got %d (%s)", rec.Code, rec.Body.String())
		}
	}

	// Stream 4 OODA turns of zero-payload Tetragon connect + exec metadata (custom internal vLLM gateway).
	base := time.Date(2026, 11, 29, 1, 0, 0, 0, time.UTC)
	for turn := 0; turn < 4; turn++ {
		tLLM := base.Add(time.Duration(turn*4) * time.Second)
		postTetragon(`{"time":"` + tLLM.Format(time.RFC3339Nano) + `","process_connect":{"process":{"binary":"/usr/bin/python3","pod":{"namespace":"prod","name":"shadow-ai-7f9a"}},"destination":{"hostname":"vllm.ai-internal.svc","port":8000}}}`)

		arg := "get pods"
		if turn == 0 {
			arg = "--help"
		}
		tAct1 := tLLM.Add(120 * time.Millisecond)
		tAct2 := tLLM.Add(280 * time.Millisecond)
		postTetragon(`{"time":"` + tAct1.Format(time.RFC3339Nano) + `","process_exec":{"process":{"binary":"/usr/local/bin/kubectl","arguments":"` + arg + `","pod":{"namespace":"prod","name":"shadow-ai-7f9a"}}}}`)
		postTetragon(`{"time":"` + tAct2.Format(time.RFC3339Nano) + `","process_exec":{"process":{"binary":"/usr/bin/curl","arguments":"http://internal-api/status","pod":{"namespace":"prod","name":"shadow-ai-7f9a"}}}}`)
	}

	// CRITICAL INVARIANT: Stage 1 passive discovery MUST NOT fire containment or quarantine any pod.
	if _, fired := srv.Stats(); fired != 0 {
		t.Fatalf("Stage 1 passive discovery violated zero-direct-quarantine invariant: fired=%d", fired)
	}
	recs, _ := cluster.ListContainmentRecords(context.Background())
	if len(recs) != 0 {
		t.Fatalf("expected 0 ContainmentRecords after passive discovery, got %d", len(recs))
	}
	if advisoryCount.Load() != 1 {
		t.Fatalf("expected OnAgentDiscovered callback exactly once, got %d", advisoryCount.Load())
	}
	advMu.Lock()
	adv := lastAdvisory
	advMu.Unlock()
	if adv.Classification != agentdetect.ClassAutonomousAgent || !adv.RecommendTrapDeployment || adv.RecommendQuarantine {
		t.Fatalf("unexpected Stage 1 advisory: %+v", adv)
	}

	// Verify /agents is isolated from untrusted ServeHTTP (:8443) and auth-protected on WebhookHandler (:8444).
	recPublic := httptest.NewRecorder()
	srv.ServeHTTP(recPublic, httptest.NewRequest(http.MethodGet, "/agents", nil))
	if recPublic.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /agents on untrusted decoy port, got %d", recPublic.Code)
	}

	recUnauth := httptest.NewRecorder()
	wh.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/agents", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated GET /agents, got %d", recUnauth.Code)
	}

	reqPostAgents := httptest.NewRequest(http.MethodPost, "/agents", nil)
	reqPostAgents.Header.Set("Authorization", "Bearer v02-secret-tok")
	recPostAgents := httptest.NewRecorder()
	wh.ServeHTTP(recPostAgents, reqPostAgents)
	if recPostAgents.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /agents, got %d", recPostAgents.Code)
	}

	reqAgents := httptest.NewRequest(http.MethodGet, "/agents", nil)
	reqAgents.Header.Set("Authorization", "Bearer v02-secret-tok")
	recAgents := httptest.NewRecorder()
	wh.ServeHTTP(recAgents, reqAgents)
	if recAgents.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated GET /agents, got %d", recAgents.Code)
	}
	var body struct {
		TrackedPods      int                      `json:"trackedPods"`
		DiscoveredCount  int                      `json:"discoveredCount"`
		DiscoveredAgents []agentdetect.Assessment `json:"discoveredAgents"`
	}
	if err := json.Unmarshal(recAgents.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /agents JSON: %v", err)
	}
	if body.TrackedPods != 1 || body.DiscoveredCount != 1 || len(body.DiscoveredAgents) != 1 {
		t.Fatalf("unexpected /agents response: %+v", body)
	}
	if body.DiscoveredAgents[0].RecommendQuarantine {
		t.Fatalf("Stage 1 /agents response must never recommend quarantine: %+v", body.DiscoveredAgents[0])
	}

	// Stage 2: now the discovered shadow agent opens a mounted honeytoken file -> deterministic quarantine.
	postTetragon(`{"time":"2026-11-29T01:01:00Z","process_kprobe":{"process":{"binary":"/usr/bin/cat","pod":{"namespace":"prod","name":"shadow-ai-7f9a"}},"args":[{"file_arg":{"path":"/var/run/secrets/cloudleaf/payments-settlement-backup.json"}}]}}`)
	if _, fired := srv.Stats(); fired != 1 {
		t.Fatalf("expected 1 Stage 2 canary trigger after honeytoken open, got %d", fired)
	}
	after := det.Assess("prod", "shadow-ai-7f9a")
	if after.Classification != agentdetect.ClassConfirmedCompromisedAgent || !after.RecommendQuarantine {
		t.Fatalf("expected Stage 2 canary hit to upgrade assessment to confirmed-compromised-agent, got %+v", after)
	}
}
