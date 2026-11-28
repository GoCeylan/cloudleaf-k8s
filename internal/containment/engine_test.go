package containment

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
)

func seedCluster() *k8s.FakeCluster {
	c := k8s.NewFakeCluster()
	c.AddService(api.RawServiceInfo{
		Namespace: "prod",
		Name:      "payments-api",
		Ports:     []int{8080},
		Selector:  map[string]string{"app": "payments-api"},
	})
	c.AddPod(api.PodRef{
		Name:           "payments-api-7b9f",
		Namespace:      "prod",
		IP:             "10.244.0.15",
		ServiceAccount: "payments-sa",
		OwnerKind:      "Deployment",
		OwnerName:      "payments-api",
		Labels:         map[string]string{"app": "payments-api", "tier": "backend"},
	})
	c.AddPod(api.PodRef{
		Name:      "coredns-01",
		Namespace: "kube-system",
		IP:        "10.244.0.2",
		Labels:    map[string]string{"k8s-app": "kube-dns"},
	})
	c.AddPod(api.PodRef{
		Name:      "trivy-scanner",
		Namespace: "prod",
		IP:        "10.244.0.99",
		Labels:    map[string]string{"app": "trivy", "cloudleaf.io/exempt": "true"},
	})
	// Seed 7 additional neutral running pods so 10 active pods exist (1/10 = 10% <= DefaultPolicy 10% cap).
	for i := 1; i <= 7; i++ {
		c.AddPod(api.PodRef{
			Name:      fmt.Sprintf("worker-%d", i),
			Namespace: "prod",
			IP:        fmt.Sprintf("10.244.1.%d", i),
			Labels:    map[string]string{"app": fmt.Sprintf("worker-%d", i)},
		})
	}
	return c
}

func TestQuarantineSpawnsCleanReplicaAndUndoRestoresExactState(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	engine := NewEngine(cluster, policy, nil)

	origPod, _ := cluster.GetPod(ctx, "prod", "payments-api-7b9f")
	origLabels := cloneMap(origPod.Labels)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:           "ev-1",
		TrapID:       "trap-svc-01",
		TrapKind:     api.TrapKindDecoyService,
		TrapName:     "payments-api-legacy-admin",
		SourceIP:     "10.244.0.15",
		ActionDetail: "GET /v1/admin/export-ledger",
	})
	if err != nil {
		t.Fatalf("HandleTrigger failed: %v", err)
	}
	if rec.Phase != api.PhaseQuarantined {
		t.Fatalf("expected phase Quarantined, got %s (reason: %s)", rec.Phase, rec.GuardReason)
	}

	// Verify compromised pod is isolated with Deny-All NetworkPolicy and detached from Service.
	qPod, _ := cluster.GetPod(ctx, "prod", "payments-api-7b9f")
	if qPod.Labels[api.LabelQuarantined] != "true" {
		t.Fatalf("expected quarantined label on pod, got %v", qPod.Labels)
	}
	if _, hasApp := qPod.Labels["app"]; hasApp {
		t.Fatalf("expected Service selector label 'app' to be detached")
	}

	nps, _ := cluster.ListNetworkPolicies(ctx, "prod")
	if len(nps) != 1 || !nps[0].DenyIngress || !nps[0].DenyEgress {
		t.Fatalf("expected 1 Deny-All NetworkPolicy, got %+v", nps)
	}

	// Verify Deployment spawned a clean replacement pod serving payments-api traffic!
	endpoints := cluster.HealthyEndpoints("prod", "payments-api")
	if len(endpoints) != 1 || endpoints[0].Name == "payments-api-7b9f" {
		t.Fatalf("expected 1 healthy replacement endpoint, got %+v", endpoints)
	}

	// Idempotency: second trigger on same pod does not overwrite snapshot or duplicate NetPol.
	rec2, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:           "ev-2",
		TrapID:       "trap-rbac-01",
		TrapKind:     api.TrapKindCanaryRBAC,
		SourceIP:     "10.244.0.15",
		ActionDetail: "used canary SA token",
	})
	if err != nil || rec2.IncidentID != rec.IncidentID || len(rec2.AdditionalEvents) != 1 {
		t.Fatalf("expected idempotent evidence append, got %+v err=%v", rec2, err)
	}

	// 100% Reversible Undo!
	restored, err := engine.Undo(ctx, rec.IncidentID, "sec-eng@company.com")
	if err != nil {
		t.Fatalf("Undo failed: %v", err)
	}
	if restored.Phase != api.PhaseRestored {
		t.Fatalf("expected Restored phase, got %s", restored.Phase)
	}

	podAfter, _ := cluster.GetPod(ctx, "prod", "payments-api-7b9f")
	if !reflect.DeepEqual(podAfter.Labels, origLabels) {
		t.Fatalf("labels not restored verbatim: want %v, got %v", origLabels, podAfter.Labels)
	}
	npsAfter, _ := cluster.ListNetworkPolicies(ctx, "prod")
	if len(npsAfter) != 0 {
		t.Fatalf("expected quarantine NetworkPolicy to be deleted on undo, found %d", len(npsAfter))
	}
}

func TestProtectedNamespaceAndAllowlistNeverQuarantined(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	engine := NewEngine(cluster, api.DefaultPolicy([]string{"prod"}, api.ModeEnforce), nil)

	rec1, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:       "ev-protected",
		SourceIP: "10.244.0.2", // coredns in kube-system
	})
	if err != nil || rec1.Phase != api.PhaseBlockedByGuard {
		t.Fatalf("expected kube-system pod to be blocked by guard, got %+v err=%v", rec1, err)
	}

	rec2, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:       "ev-exempt",
		SourceIP: "10.244.0.99", // trivy-scanner with cloudleaf.io/exempt=true
	})
	if err != nil || rec2.Phase != api.PhaseBlockedByGuard {
		t.Fatalf("expected allowlisted pod to be blocked by guard, got %+v err=%v", rec2, err)
	}
}

func TestCircuitBreakerCapsBlastRadius(t *testing.T) {
	ctx := context.Background()
	cluster := k8s.NewFakeCluster()
	for i, name := range []string{"pod-a", "pod-b"} {
		cluster.AddPod(api.PodRef{
			Name:      name,
			Namespace: "prod",
			IP:        "10.244.0.2" + string(rune('0'+i)),
			Labels:    map[string]string{"app": name},
		})
	}
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.MaxQuarantinedPerNamespace = 1
	policy.MaxClusterQuarantinePercent = 100
	engine := NewEngine(cluster, policy, nil)

	r1, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "e1", SourceNS: "prod", SourcePod: "pod-a"})
	if err != nil || r1.Phase != api.PhaseQuarantined {
		t.Fatalf("expected first pod quarantined, got %+v err=%v", r1, err)
	}
	r2, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "e2", SourceNS: "prod", SourcePod: "pod-b"})
	if err != nil || r2.Phase != api.PhaseBlockedByGuard {
		t.Fatalf("expected circuit breaker to block second pod, got %+v err=%v", r2, err)
	}
}

func TestDryRunModeDoesNotMutateCluster(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	engine := NewEngine(cluster, api.DefaultPolicy([]string{"prod"}, api.ModeDryRun), nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:        "ev-dry",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err != nil || rec.Phase != api.PhaseDryRunRecorded {
		t.Fatalf("expected DryRunRecorded, got %+v err=%v", rec, err)
	}
	nps, _ := cluster.ListNetworkPolicies(ctx, "prod")
	if len(nps) != 0 {
		t.Fatalf("dry-run should not create NetworkPolicies")
	}
}

func TestCiliumCNIPrefersCiliumNetworkPolicyAndCleanUndo(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	cluster.CNI = api.CNICapability{
		Kind:                  api.CNICilium,
		EnforcesNetworkPolicy: true,
		DropsEstablishedFlows: true,
		Detail:                "Cilium eBPF datapath",
	}
	engine := NewEngine(cluster, api.DefaultPolicy([]string{"prod"}, api.ModeEnforce), nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:        "ev-cilium",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err != nil {
		t.Fatalf("HandleTrigger failed: %v", err)
	}
	if rec.Phase != api.PhaseQuarantined || rec.PolicyKind != "CiliumNetworkPolicy" || rec.CNIKind != api.CNICilium {
		t.Fatalf("expected CiliumNetworkPolicy quarantine, got %+v", rec)
	}
	if cnps := cluster.ListCiliumNetworkPolicies("prod"); len(cnps) != 1 {
		t.Fatalf("expected 1 CiliumNetworkPolicy, got %d", len(cnps))
	}
	if stdNPs, _ := cluster.ListNetworkPolicies(ctx, "prod"); len(stdNPs) != 0 {
		t.Fatalf("expected 0 standard NetworkPolicies when Cilium is active, got %d", len(stdNPs))
	}

	if _, err := engine.Undo(ctx, rec.IncidentID, "sre"); err != nil {
		t.Fatalf("Undo failed: %v", err)
	}
	if cnps := cluster.ListCiliumNetworkPolicies("prod"); len(cnps) != 0 {
		t.Fatalf("expected CiliumNetworkPolicy deleted on undo, got %d", len(cnps))
	}
}

func TestUnenforcedCNIFailsLoudInEnforceMode(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	cluster.CNI = api.CNICapability{
		Kind:                  api.CNIUnenforced,
		EnforcesNetworkPolicy: false,
		DropsEstablishedFlows: false,
		Detail:                "kindnet ignores NetworkPolicies",
	}
	engine := NewEngine(cluster, api.DefaultPolicy([]string{"prod"}, api.ModeEnforce), nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:        "ev-kindnet",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.Phase != api.PhaseBlockedByGuard {
		t.Fatalf("expected fail-loud BlockedByGuard on unenforced CNI, got %s", rec.Phase)
	}
	if nps, _ := cluster.ListNetworkPolicies(ctx, "prod"); len(nps) != 0 {
		t.Fatalf("must not create silent no-op NetworkPolicy on unenforced CNI")
	}
}

func TestUnenforcedCNIAllowedOnlyWithExplicitOverride(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	cluster.CNI = api.CNICapability{
		Kind:                  api.CNIUnenforced,
		EnforcesNetworkPolicy: false,
		DropsEstablishedFlows: false,
		Detail:                "kindnet",
	}
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	policy.AllowUnenforcedCNI = true
	engine := NewEngine(cluster, policy, nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:        "ev-override",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err != nil || rec.Phase != api.PhaseQuarantined {
		t.Fatalf("expected quarantine when AllowUnenforcedCNI=true, got %+v err=%v", rec, err)
	}
}

func TestTargetNamespacesAllowlistAndOperatorSelfPodProtection(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	cluster.AddPod(api.PodRef{
		Name:      "staging-app-1",
		Namespace: "staging",
		IP:        "10.244.2.10",
		Labels:    map[string]string{"app": "staging-app"},
	})
	cluster.AddPod(api.PodRef{
		Name:      "operator-by-label",
		Namespace: "prod",
		IP:        "10.244.2.11",
		Labels:    map[string]string{api.LabelOperatorRole: api.OperatorRoleValue},
	})
	cluster.AddPod(api.PodRef{
		Name:      "operator-by-env",
		Namespace: "prod",
		IP:        "10.244.2.12",
		Labels:    map[string]string{"app": "cloudleaf"},
	})
	t.Setenv("POD_NAME", "operator-by-env")
	t.Setenv("POD_NAMESPACE", "prod")

	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	engine := NewEngine(cluster, policy, nil)

	r1, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "ev-staging", SourceIP: "10.244.2.10"})
	if err != nil || r1.Phase != api.PhaseBlockedByGuard || !strings.Contains(r1.GuardReason, "outside policy targetNamespaces") {
		t.Fatalf("expected staging pod blocked by TargetNamespaces allowlist, got %+v err=%v", r1, err)
	}
	r2, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "ev-op-label", SourceIP: "10.244.2.11"})
	if err != nil || r2.Phase != api.PhaseBlockedByGuard || !strings.Contains(r2.GuardReason, "operator") {
		t.Fatalf("expected operator role pod blocked, got %+v err=%v", r2, err)
	}
	r3, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "ev-op-env", SourceIP: "10.244.2.12"})
	if err != nil || r3.Phase != api.PhaseBlockedByGuard || !strings.Contains(r3.GuardReason, "operator") {
		t.Fatalf("expected POD_NAME/POD_NAMESPACE self-pod blocked, got %+v err=%v", r3, err)
	}
}

func TestCircuitBreakerBlocksFirstPodWhenSinglePodExceedsClusterCap(t *testing.T) {
	ctx := context.Background()
	cluster := k8s.NewFakeCluster()
	// 3 running pods -> 1/3 = 33% > 10% cap, plus 10 Succeeded pods that must NOT inflate denominator.
	for i := 1; i <= 3; i++ {
		cluster.AddPod(api.PodRef{
			Name:      fmt.Sprintf("app-%d", i),
			Namespace: "prod",
			IP:        fmt.Sprintf("10.244.0.%d", i),
			Phase:     "Running",
		})
	}
	for i := 1; i <= 10; i++ {
		cluster.AddPod(api.PodRef{
			Name:      fmt.Sprintf("completed-job-%d", i),
			Namespace: "prod",
			IP:        fmt.Sprintf("10.244.9.%d", i),
			Phase:     "Succeeded",
		})
	}
	policy := api.DefaultPolicy([]string{"prod"}, api.ModeEnforce)
	engine := NewEngine(cluster, policy, nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{ID: "e1", SourceNS: "prod", SourcePod: "app-1"})
	if err != nil || rec.Phase != api.PhaseBlockedByGuard || !strings.Contains(rec.GuardReason, "circuit breaker") {
		t.Fatalf("expected 1/3 pod to be blocked under 10%% cap even when quarantinedTotal==0, got %+v err=%v", rec, err)
	}
}

func TestGuardBlockRecordDeduplicationWithinCooldown(t *testing.T) {
	ctx := context.Background()
	cluster := seedCluster()
	now := time.Date(2026, 11, 24, 5, 0, 0, 0, time.UTC)
	engine := NewEngineWithOptions(
		cluster,
		api.DefaultPolicy([]string{"prod"}, api.ModeEnforce),
		nil,
		WithGuardCooldown(60*time.Second),
		WithClock(func() time.Time { return now }),
	)

	for i := 0; i < 10; i++ {
		rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
			ID:       fmt.Sprintf("ev-dup-%d", i),
			SourceIP: "10.244.0.2", // kube-system coredns
		})
		if err != nil || rec.Phase != api.PhaseBlockedByGuard {
			t.Fatalf("expected BlockedByGuard, got %+v err=%v", rec, err)
		}
	}
	recs, _ := cluster.ListContainmentRecords(ctx)
	if len(recs) != 1 {
		t.Fatalf("expected 1 deduplicated guard record within cooldown, got %d", len(recs))
	}

	now = now.Add(61 * time.Second)
	_, _ = engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:       "ev-after-cooldown",
		SourceIP: "10.244.0.2",
	})
	recsAfter, _ := cluster.ListContainmentRecords(ctx)
	if len(recsAfter) != 2 {
		t.Fatalf("expected 2nd guard record after cooldown elapsed, got %d", len(recsAfter))
	}
}

type failingPodClient struct {
	*k8s.FakeCluster
	failGetPodNotFound bool
	failUpdateErr      error
	cancelOnUpdate     func()
}

func (f *failingPodClient) GetPod(ctx context.Context, ns, name string) (api.PodRef, error) {
	if f.failGetPodNotFound {
		return api.PodRef{}, k8s.ErrNotFound
	}
	return f.FakeCluster.GetPod(ctx, ns, name)
}

func (f *failingPodClient) UpdatePodMetadata(ctx context.Context, ns, name string, labels, annotations map[string]string) error {
	if f.cancelOnUpdate != nil {
		f.cancelOnUpdate()
	}
	if f.failUpdateErr != nil {
		return f.failUpdateErr
	}
	return f.FakeCluster.UpdatePodMetadata(ctx, ns, name, labels, annotations)
}

func TestUndoCleansUpNetworkPolicyWhenPodAlreadyDeleted(t *testing.T) {
	ctx := context.Background()
	fc := seedCluster()
	client := &failingPodClient{FakeCluster: fc}
	engine := NewEngine(client, api.DefaultPolicy([]string{"prod"}, api.ModeEnforce), nil)

	rec, err := engine.HandleTrigger(ctx, api.TriggerEvent{
		ID:        "ev-del",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err != nil || rec.Phase != api.PhaseQuarantined {
		t.Fatalf("expected quarantine, got %+v err=%v", rec, err)
	}

	// Simulate pod deleted out-of-band before Undo runs.
	client.failGetPodNotFound = true
	restored, err := engine.Undo(ctx, rec.IncidentID, "sre")
	if err != nil {
		t.Fatalf("expected Undo to succeed when pod already deleted, got %v", err)
	}
	if restored.Phase != api.PhaseRestored {
		t.Fatalf("expected PhaseRestored, got %s", restored.Phase)
	}
	if nps, _ := fc.ListNetworkPolicies(ctx, "prod"); len(nps) != 0 {
		t.Fatalf("expected quarantine NetworkPolicy cleaned up even when pod deleted, got %d", len(nps))
	}
}

func TestRollbackSucceedsWhenCallerContextCanceledDuringPodMutation(t *testing.T) {
	reqCtx, cancel := context.WithCancel(context.Background())
	fc := seedCluster()
	client := &failingPodClient{
		FakeCluster:    fc,
		failUpdateErr:  errors.New("simulated kubelet conflict"),
		cancelOnUpdate: cancel,
	}
	engine := NewEngine(client, api.DefaultPolicy([]string{"prod"}, api.ModeEnforce), nil)

	_, err := engine.HandleTrigger(reqCtx, api.TriggerEvent{
		ID:        "ev-cancel",
		SourceNS:  "prod",
		SourcePod: "payments-api-7b9f",
	})
	if err == nil {
		t.Fatal("expected error from failed pod mutation")
	}
	if nps, _ := fc.ListNetworkPolicies(context.Background(), "prod"); len(nps) != 0 {
		t.Fatalf("expected orphaned NetworkPolicy rolled back via detached context, found %d", len(nps))
	}
}
