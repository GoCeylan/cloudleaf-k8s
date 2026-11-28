package materializer

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
	"github.com/goceylan/cloudleaf-k8s/internal/planner"
)

func testClusterAndPlan(t *testing.T, tetragonInstalled bool) (*k8s.FakeCluster, *api.TrapSet, api.RawClusterInventory, api.DeceptionPolicy) {
	t.Helper()
	c := k8s.NewFakeCluster()
	c.TetragonInstalled = tetragonInstalled
	c.AddService(api.RawServiceInfo{Namespace: "prod", Name: "payments-api", Ports: []int{8080}})
	c.AddWorkload(api.RawWorkloadInfo{Namespace: "prod", Name: "ai-ops-agent", MCPTools: []string{"get_pod_logs"}})

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	raw, _ := c.SnapshotInventory(context.Background(), []string{"prod"})
	ts, _, err := planner.New(&planner.DeterministicProvider{}).Plan(context.Background(), raw, policy)
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	return c, ts, raw, policy
}

func TestApplyMaterializesAllTrapsWithTetragon(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, true)

	mat := New(cluster)
	report, err := mat.Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(report.Actions) != 7 {
		t.Fatalf("expected 7 materialized actions (2 svcs, 1 SA, 2 secrets, 1 TracingPolicy, 1 TrapSet), got %d: %+v", len(report.Actions), report.Actions)
	}

	svcs, _ := cluster.ListServices(ctx, "prod")
	if len(svcs) != 3 { // 1 real + 2 decoy/MCP services
		t.Fatalf("expected 3 total services in prod, got %d", len(svcs))
	}
	if cluster.ServiceAccountCount() != 1 {
		t.Fatalf("expected 1 canary ServiceAccount, got %d", cluster.ServiceAccountCount())
	}
	if cluster.HoneytokenSecretCount() != 2 {
		t.Fatalf("expected 2 honeytoken secrets (canary token + file honeytoken), got %d", cluster.HoneytokenSecretCount())
	}
	if cluster.TracingPolicyCount() != 1 {
		t.Fatalf("expected 1 Tetragon TracingPolicy, got %d", cluster.TracingPolicyCount())
	}
	if cluster.TrapSetCount() != 1 {
		t.Fatalf("expected 1 TrapSet saved, got %d", cluster.TrapSetCount())
	}
}

func TestApplyGracefullySkipsTetragonWhenCRDNotInstalled(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, false)

	report, err := New(cluster).Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err != nil {
		t.Fatalf("Apply should succeed even without Tetragon CRD: %v", err)
	}
	if cluster.TracingPolicyCount() != 0 {
		t.Fatalf("expected 0 TracingPolicies when Tetragon not installed")
	}
	foundSkipped := false
	for _, a := range report.Actions {
		if a.Kind == "TracingPolicy" && a.Status == "skipped" {
			foundSkipped = true
		}
	}
	if !foundSkipped {
		t.Fatalf("expected TracingPolicy action to report status=skipped, got %+v", report.Actions)
	}
}

func TestApplyDryRunDoesNotMutateCluster(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, true)

	report, err := New(cluster).Apply(ctx, ts, raw, policy, Options{DryRun: true, EnableTetragon: true})
	if err != nil {
		t.Fatalf("DryRun Apply failed: %v", err)
	}
	if !report.DryRun {
		t.Fatalf("expected report.DryRun=true")
	}
	if cluster.ServiceAccountCount() != 0 || cluster.HoneytokenSecretCount() != 0 || cluster.TracingPolicyCount() != 0 {
		t.Fatalf("dry-run apply must not mutate cluster")
	}
}

func TestApplyCrossNamespaceUsesExternalNameAndStoresRedactedTrapSetInOperatorNS(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, true)

	var origToken string
	var decoySvcName string
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindCanaryRBAC {
			origToken = tr.CanaryToken
		}
		if tr.Kind == api.TrapKindDecoyService {
			decoySvcName = tr.Name
		}
	}
	if origToken == "" || decoySvcName == "" {
		t.Fatalf("expected canary RBAC and decoy service traps in plan")
	}

	_, err := New(cluster).Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	svc, ok := cluster.GetService("prod", decoySvcName)
	if !ok {
		t.Fatalf("expected decoy Service %s in prod", decoySvcName)
	}
	if svc.Type != "ExternalName" || svc.ExternalName != "cloudleaf-operator.cloudleaf-system.svc.cluster.local" || len(svc.Selector) != 0 {
		t.Fatalf("expected cross-NS ExternalName service without selector, got %+v", svc)
	}

	// Stored TrapSet must live in cloudleaf-system and have redacted CanaryToken.
	if _, inProd := cluster.GetTrapSet("prod", ts.Name); inProd {
		t.Fatalf("TrapSet CR must NOT be saved in prod when OperatorNamespace is cloudleaf-system")
	}
	stored, ok := cluster.GetTrapSet("cloudleaf-system", ts.Name)
	if !ok {
		t.Fatalf("expected TrapSet CR saved in cloudleaf-system")
	}
	for _, tr := range stored.Traps {
		if tr.Kind == api.TrapKindCanaryRBAC && tr.CanaryToken != "[REDACTED]" {
			t.Fatalf("expected redacted CanaryToken in stored TrapSet, got %q", tr.CanaryToken)
		}
	}
	// Caller's in-memory ts must retain original CanaryToken for decoy.Server.
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindCanaryRBAC && tr.CanaryToken != origToken {
			t.Fatalf("Apply mutated caller's in-memory CanaryToken")
		}
	}
}

func TestApplySameNamespaceUsesClusterIPAndCustomTargetPort(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, false)

	var decoySvcName string
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindDecoyService {
			decoySvcName = tr.Name
			break
		}
	}

	_, err := New(cluster).Apply(ctx, ts, raw, policy, Options{
		OperatorNamespace: "prod",
		TargetPort:        9443,
		OperatorSelector:  map[string]string{"app": "custom-op"},
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	svc, ok := cluster.GetService("prod", decoySvcName)
	if !ok {
		t.Fatalf("expected service %s", decoySvcName)
	}
	if svc.Type != "ClusterIP" || svc.TargetPort != 9443 || svc.Selector["app"] != "custom-op" {
		t.Fatalf("expected same-NS ClusterIP service with targetPort=9443 and custom selector, got %+v", svc)
	}
}

func TestApplyFileHoneytokenOmitsStaticCanaryFingerprint(t *testing.T) {
	ctx := context.Background()
	cluster, ts, raw, policy := testClusterAndPlan(t, true)

	_, err := New(cluster).Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	var fileTrap api.TrapSpec
	for _, tr := range ts.Traps {
		if tr.Kind == api.TrapKindFileHoneytoken {
			fileTrap = tr
			break
		}
	}
	data, ok := cluster.GetHoneytokenSecret("prod", fileTrap.Name)
	if !ok {
		t.Fatalf("expected honeytoken secret %s/%s", fileTrap.Namespace, fileTrap.Name)
	}
	var payload string
	for _, v := range data {
		payload = v
	}
	if strings.Contains(payload, "cl_file_canary_") || strings.Contains(payload, "authorized settlement backups only") {
		t.Fatalf("file honeytoken payload still contains static fingerprint: %s", payload)
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil || parsed["api_key"] == "" {
		t.Fatalf("expected valid JSON with non-empty api_key, got %q (err=%v)", payload, err)
	}
}

func TestApplyMultiNamespaceTracingPolicyNamesAreScoped(t *testing.T) {
	ctx := context.Background()
	cluster := k8s.NewFakeCluster()
	cluster.TetragonInstalled = true
	policy := api.DefaultPolicy([]string{"prod", "staging"}, api.ModeEnforce)
	raw, _ := cluster.SnapshotInventory(ctx, []string{"prod", "staging"})

	ts := &api.TrapSet{
		Name: "multi-ns-files",
		Traps: []api.TrapSpec{
			{
				ID:        "f1",
				Kind:      api.TrapKindFileHoneytoken,
				Namespace: "prod",
				Name:      "backup-creds",
				FilePath:  "/var/run/secrets/cloudleaf/prod-backup.json",
			},
			{
				ID:        "f2",
				Kind:      api.TrapKindFileHoneytoken,
				Namespace: "staging",
				Name:      "backup-creds",
				FilePath:  "/var/run/secrets/cloudleaf/staging-backup.json",
			},
		},
	}

	report, err := New(cluster).Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if cluster.TracingPolicyCount() != 2 {
		t.Fatalf("expected 2 namespace-scoped TracingPolicies, got %d", cluster.TracingPolicyCount())
	}
	var tpNames []string
	for _, a := range report.Actions {
		if a.Kind == "TracingPolicy" {
			tpNames = append(tpNames, a.Name)
		}
	}
	if len(tpNames) != 2 || tpNames[0] == tpNames[1] {
		t.Fatalf("expected distinct namespace-scoped TracingPolicy names, got %v", tpNames)
	}
}

type failingSaveTrapSetClient struct {
	*k8s.FakeCluster
}

func (f *failingSaveTrapSetClient) SaveTrapSet(_ context.Context, _ api.TrapSet, _ string) error {
	return errors.New("simulated CRD write failure")
}

func TestApplyPartialFailureRollsBackCreatedResources(t *testing.T) {
	ctx := context.Background()
	fc, ts, raw, policy := testClusterAndPlan(t, true)
	client := &failingSaveTrapSetClient{FakeCluster: fc}

	report, err := New(client).Apply(ctx, ts, raw, policy, Options{EnableTetragon: true})
	if err == nil {
		t.Fatal("expected Apply to fail on SaveTrapSet error")
	}

	svcs, _ := fc.ListServices(ctx, "prod")
	if len(svcs) != 1 { // only original real payments-api remains
		t.Fatalf("expected decoy services rolled back (only 1 real service remaining), got %d", len(svcs))
	}
	if fc.ServiceAccountCount() != 0 || fc.HoneytokenSecretCount() != 0 || fc.TracingPolicyCount() != 0 || fc.TrapSetCount() != 0 {
		t.Fatalf("expected all created resources rolled back: sa=%d sec=%d tp=%d ts=%d",
			fc.ServiceAccountCount(), fc.HoneytokenSecretCount(), fc.TracingPolicyCount(), fc.TrapSetCount())
	}
	for _, a := range report.Actions {
		if a.Status == "applied" {
			t.Fatalf("report must not claim status=applied after rollback: %+v", a)
		}
	}
}
