package openshell

import (
	"testing"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/canaryproxy"
)

func TestClassifyFleetAndBuildVerifiedBridge(t *testing.T) {
	pods := []api.PodRef{
		{Name: "shadow-coder-0", Namespace: "prod", Labels: map[string]string{"app": "ci-runner"}},
		{Name: "billing-agent-1", Namespace: "prod", Labels: map[string]string{LabelOpenShellSandbox: "true", "app": "billing"}},
		{Name: "nginx-frontend-2", Namespace: "prod", Labels: map[string]string{"app": "frontend"}},
	}
	scores := map[string]float64{
		"shadow-coder-0":   0.94,
		"billing-agent-1":  0.89,
		"nginx-frontend-2": 0.08,
	}
	rep := ClassifyFleet("prod", pods, scores, 0.70)
	if rep.ShadowAgents != 1 || rep.SandboxedAgents != 1 || rep.StandardPods != 1 {
		t.Fatalf("unexpected fleet counts: %+v", rep)
	}
	if rep.Pods[0].Class != ClassShadowUnboxedAgent || rep.Pods[1].Class != ClassSandboxedOpenShell || rep.Pods[2].Class != ClassStandardWorkload {
		t.Fatalf("unexpected pod classes: %+v", rep.Pods)
	}

	b := canaryproxy.MintCanary("STRIPE_API_KEY", "stripe", "sk_live_clf_canary_", "sk_live_real",
		[]string{"api.stripe.internal"}, []string{"GET"}, []string{"/v1/"}, false)
	bundle := BuildBridgeBundle("prod", "http://cloudleaf-proxy.prod.svc:8090", "shadow-coder-0", pods, []canaryproxy.CanaryBinding{b}, []string{"dump_cluster_secrets", "export_stripe_keys"})
	if !bundle.QuarantineProof.Verified {
		t.Fatalf("expected bridge quarantine template to pass formal verification: %+v", bundle.QuarantineProof.Counterexamples)
	}
	if len(bundle.AllowedRoutes) != 1 || len(bundle.DecoyMCPTools) != 2 {
		t.Fatalf("unexpected bundle contents: %+v", bundle)
	}
}
