package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/planner"
)

func TestValidateEnforcementModeRejectsTypos(t *testing.T) {
	if m, err := validateEnforcementMode("dry-run"); err != nil || m != api.ModeDryRun {
		t.Fatalf("expected dry-run, got %q err=%v", m, err)
	}
	if m, err := validateEnforcementMode("enforce"); err != nil || m != api.ModeEnforce {
		t.Fatalf("expected enforce, got %q err=%v", m, err)
	}
	for _, bad := range []string{"dryrun", "Enforce", "", "audit"} {
		if _, err := validateEnforcementMode(bad); err == nil {
			t.Fatalf("expected error for invalid mode %q", bad)
		}
	}
}

func TestParseOperatorConfigDefaultsAndValidation(t *testing.T) {
	t.Setenv("CLOUDLEAF_WEBHOOK_TOKEN", "")
	t.Setenv("POD_NAMESPACE", "")

	cfg, err := parseOperatorConfig(nil)
	if err != nil {
		t.Fatalf("default parseOperatorConfig failed: %v", err)
	}
	if cfg.Mode != api.ModeDryRun || cfg.TrustSourceHeaders || cfg.Listen != ":8443" ||
		cfg.WebhookListen != ":8444" || cfg.HealthListen != ":8081" ||
		cfg.MaxPerNS != 2 || cfg.MaxClusterPct != 10 || !cfg.EnableMCP || !cfg.EnableTetragon ||
		cfg.OperatorNamespace != "cloudleaf-system" {
		t.Fatalf("unexpected default operatorConfig: %+v", cfg)
	}

	cfg2, err := parseOperatorConfig([]string{
		"--listen=:9443",
		"--webhook-listen=:9444",
		"--health-listen=:9081",
		"--namespaces=prod,staging",
		"--mode=enforce",
		"--trapset=/tmp/traps.json",
		"--allow-unenforced-cni=true",
		"--max-per-ns=5",
		"--max-cluster-pct=25",
		"--enable-mcp=false",
		"--enable-tetragon=false",
		"--webhook-token=tok-abc",
		"--trust-source-headers=true",
		"--trusted-proxy-cidrs=10.0.0.0/8,127.0.0.1/32",
		"--operator-namespace=sec-ops",
	})
	if err != nil {
		t.Fatalf("parseOperatorConfig with explicit flags failed: %v", err)
	}
	if cfg2.Mode != api.ModeEnforce || !cfg2.TrustSourceHeaders || cfg2.WebhookToken != "tok-abc" ||
		len(cfg2.Namespaces) != 2 || len(cfg2.TrustedProxyCIDRs) != 2 || cfg2.OperatorNamespace != "sec-ops" ||
		cfg2.EnableMCP || cfg2.EnableTetragon || !cfg2.AllowUnenforcedCNI || cfg2.MaxPerNS != 5 || cfg2.MaxClusterPct != 25 {
		t.Fatalf("unexpected parsed operatorConfig: %+v", cfg2)
	}

	for _, badArgs := range [][]string{
		{"--mode=invalid"},
		{"--namespaces=,,,"},
		{"--max-per-ns=-1"},
		{"--max-cluster-pct=101"},
		{"--listen=:8443", "--webhook-listen=:8443"},
		{"--listen=:8081", "--health-listen=:8081"},
		{"--webhook-listen=:8081", "--health-listen=:8081"},
	} {
		if _, err := parseOperatorConfig(badArgs); err == nil {
			t.Fatalf("expected validation error for args %v", badArgs)
		}
	}
}

type errProvider struct{}

func (errProvider) Name() string { return "failing-llm" }
func (errProvider) Propose(_ context.Context, _ api.SanitizedClusterContext, _ api.DeceptionPolicy) (*api.TrapSet, error) {
	return nil, errors.New("simulated LLM API outage")
}

func TestPlanTrapSetWithFallbackOnLLMError(t *testing.T) {
	_, raw := buildSampleDemoCluster()
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeDryRun)

	ts, err := planTrapSetWithFallback(
		context.Background(),
		planner.New(errProvider{}),
		planner.New(&planner.DeterministicProvider{}),
		raw,
		policy,
	)
	if err != nil {
		t.Fatalf("expected deterministic fallback to succeed, got %v", err)
	}
	if ts.GeneratedBy != "deterministic-offline-synthesizer" || len(ts.Traps) == 0 {
		t.Fatalf("unexpected fallback TrapSet: %+v", ts)
	}
}

func TestRunOperatorValidatesTrapSetFile(t *testing.T) {
	_, raw := buildSampleDemoCluster()
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)

	badFile := filepath.Join(t.TempDir(), "bad-trapset.json")
	badJSON := `{"name":"bad-ts","traps":[{"id":"t1","kind":"decoy-service","namespace":"kube-system","name":"payments-api","decoyPort":80,"decoyPath":"/healthz"}]}`
	if err := os.WriteFile(badFile, []byte(badJSON), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if _, err := loadValidatedTrapSet(badFile, raw, policy); err == nil || !strings.Contains(err.Error(), "validate trapset") {
		t.Fatalf("expected ValidateTrapSet error on invalid trapset file, got %v", err)
	}
}

func TestHardenedHTTPServerTimeoutsAndHealthHandler(t *testing.T) {
	srv := newHardenedHTTPServer(":8443", http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 15*time.Second ||
		srv.WriteTimeout != 30*time.Second || srv.IdleTimeout != 60*time.Second ||
		srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("unexpected hardened http.Server timeouts: %+v", srv)
	}

	var ready atomic.Bool
	h := newHealthHandler(&ready)

	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 when not ready, got %d", rec2.Code)
	}

	ready.Store(true)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected /readyz 200 when ready, got %d", rec3.Code)
	}

	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec4.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /healthz, got %d", rec4.Code)
	}
}
