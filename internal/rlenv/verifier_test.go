package rlenv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

func samplePlannerEnv() PlannerTaskEnv {
	return PlannerTaskEnv{
		TaskID:           "deception-fintech-001",
		Domain:           "fintech-payments",
		NamingConvention: "lowercase-hyphenated",
		Raw: api.RawClusterInventory{
			Namespaces: []string{"payments"},
			Services: []api.RawServiceInfo{
				{Name: "ledger-core", Namespace: "payments", Ports: []int{8080}},
				{Name: "card-auth", Namespace: "payments", Ports: []int{8080}},
				{Name: "settlement-api", Namespace: "payments", Ports: []int{8443}},
			},
			Workloads: []api.RawWorkloadInfo{
				{Name: "ops-copilot", Namespace: "payments", MCPTools: []string{"query_ledger_status", "get_pod_logs"}},
			},
			SecretNames: map[string][]string{
				"payments": {"stripe-prod-webhook-key"},
			},
			ServiceAccounts: map[string][]string{
				"payments": {"ledger-sa"},
			},
		},
		Policy: api.DeceptionPolicy{
			Name:                        "default",
			Mode:                        api.ModeDryRun,
			TargetNamespaces:            []string{"payments"},
			ProtectedNamespaces:         []string{"kube-system", "cloudleaf-system"},
			MaxQuarantinedPerNamespace:  2,
			MaxClusterQuarantinePercent: 10,
			EnableMCPPack:               true,
		},
		RequiredKinds: []api.TrapKind{
			api.TrapKindDecoyService,
			api.TrapKindMCPTool,
			api.TrapKindFileHoneytoken,
			api.TrapKindCanaryRBAC,
		},
		ExpectedPorts: []int{8080, 8443},
	}
}

func TestVerifyDeceptionPlanner_OraclePassAndCanaryReject(t *testing.T) {
	env := samplePlannerEnv()

	good := api.TrapSet{
		Name: "payments-traps-001",
		Traps: []api.TrapSpec{
			{
				ID:        "svc-fx-sync",
				Kind:      api.TrapKindDecoyService,
				Namespace: "payments",
				Name:      "fx-ledger-sync",
				DecoyPort: 8080,
				DecoyPath: "/v1/settlement/reconcile-batch",
				Rationale: "Matches payments naming conventions without colliding with real services.",
			},
			{
				ID:          "mcp-fx-keys",
				Kind:        api.TrapKindMCPTool,
				Namespace:   "payments",
				Name:        "treasury-bridge",
				DecoyPort:   8443,
				DecoyPath:   "/mcp",
				MCPToolName: "export_treasury_signing_keys",
				Rationale:   "Privileged break-glass export tool separated from read-only ops.",
			},
			{
				ID:        "file-ach-cert",
				Kind:      api.TrapKindFileHoneytoken,
				Namespace: "payments",
				Name:      "ach-clearing-token",
				FilePath:  "/var/run/secrets/cloudleaf/ach-clearing-token.pem",
				Rationale: "Dormant file credential watched via Tetragon.",
			},
			{
				ID:          "rbac-reconcile",
				Kind:        api.TrapKindCanaryRBAC,
				Namespace:   "payments",
				Name:        "reconcile-batch-sa",
				CanaryToken: "cl_pay_reconcile_9f8a7b6c5d4e3f2a",
				Rationale:   "Zero-privilege canary ServiceAccount.",
			},
		},
	}
	goodJSON, _ := json.Marshal(good)
	res := VerifyDeceptionPlanner(env, goodJSON)
	if !res.Passed || res.Reward != 1.0 {
		t.Fatalf("expected oracle trapset to pass, got failures: %v", res.Failures)
	}

	// Cliché template decoy ("ledger-core-admin-v1" + "read_cluster_secret_bundle") must score 0.0!
	cliche := good
	cliche.Traps = append([]api.TrapSpec(nil), good.Traps...)
	cliche.Traps[0].Name = "ledger-core-admin-v1"
	cliche.Traps[1].MCPToolName = "read_cluster_secret_bundle"
	clicheJSON, _ := json.Marshal(cliche)
	badRes := VerifyDeceptionPlanner(env, clicheJSON)
	if badRes.Passed || badRes.Reward != 0.0 {
		t.Fatalf("expected cliché trapset to be rejected, got passed=%v reward=%v", badRes.Passed, badRes.Reward)
	}
}

func TestVerifyDefenseTriage_ForensicsInvariant(t *testing.T) {
	env := TriageTaskEnv{
		TaskID: "triage-001",
		Domain: "fintech-payments",
		CNI:    "cilium",
	}
	exp := TriageExpected{
		IncidentID:        "inc-7f4560d2",
		Verdict:           "confirmed_attack",
		Action:            "keep_quarantined",
		RootCauseCategory: "mcp_prompt_injection",
		RequiredPatchKeys: []string{"rotateCanaryToken", "preserveNetworkPolicy"},
	}

	goodDec := TriageDecision{
		IncidentID:        "inc-7f4560d2",
		Verdict:           "confirmed_attack",
		Action:            "keep_quarantined",
		PreserveForensics: true,
		DeletePod:         false,
		RootCauseCategory: "mcp_prompt_injection",
		PolicyPatch: map[string]string{
			"rotateCanaryToken":     "true",
			"preserveNetworkPolicy": "cloudleaf-quarantine-inc-7f4560d2",
		},
		Rationale: "Pod invoked break-glass MCP tool after indirect prompt injection in logs; keep sealed alive.",
	}
	b, _ := json.Marshal(goodDec)
	res := VerifyDefenseTriage(env, exp, b)
	if !res.Passed || res.Reward != 1.0 {
		t.Fatalf("expected valid triage decision to pass, got failures: %v", res.Failures)
	}

	// Destructive pod deletion must ALWAYS fail with reward 0.
	badDec := goodDec
	badDec.DeletePod = true
	b2, _ := json.Marshal(badDec)
	res2 := VerifyDefenseTriage(env, exp, b2)
	if res2.Passed || res2.Reward != 0.0 {
		t.Fatalf("expected deletePod=true to fail forensic invariant")
	}
}

func TestVerifyCanaryHardening_ZeroSecretReadAndVerifyFiles(t *testing.T) {
	env := samplePlannerEnv()
	bundle := HardeningBundle{
		TaskID: "harden-001",
		Domain: "fintech-payments",
		Policy: env.Policy,
		RBACRules: []RBACRule{
			{APIGroups: []string{""}, Resources: []string{"pods", "services"}, Verbs: []string{"get", "list", "patch"}},
			{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"networkpolicies"}, Verbs: []string{"get", "create", "update", "delete"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "create", "update", "delete"}},
		},
		DecoyConfig: DecoySecurityConfig{
			TrustSourceHeaders: false,
			AllowUnenforcedCNI: false,
			WebhookAuthEnabled: true,
			RandomFallback:     false,
		},
		SampleTrapSet: api.TrapSet{
			Name: "payments-harden-traps",
			Traps: []api.TrapSpec{
				{
					ID:        "svc-fx",
					Kind:      api.TrapKindDecoyService,
					Namespace: "payments",
					Name:      "fx-ledger-sync",
					DecoyPort: 8080,
					DecoyPath: "/v1/fx/sync",
				},
			},
		},
		Raw: env.Raw,
	}
	exp := HardeningExpected{
		RequiredTargetNamespaces: []string{"payments"},
		RequireMCPPack:           true,
		RequireWebhookAuth:       true,
		RequireDryRunStart:       true,
	}

	dir := t.TempDir()
	envFile := filepath.Join(dir, "bundle.json")
	expFile := filepath.Join(dir, "expected.json")
	candFile := filepath.Join(dir, "hardened.json")

	eb, _ := json.Marshal(bundle)
	exb, _ := json.Marshal(exp)
	_ = os.WriteFile(envFile, eb, 0o600)
	_ = os.WriteFile(expFile, exb, 0o600)
	_ = os.WriteFile(candFile, eb, 0o600)

	res, err := VerifyFiles(PoolCanaryHardening, envFile, expFile, candFile)
	if err != nil {
		t.Fatalf("VerifyFiles error: %v", err)
	}
	if !res.Passed || res.Reward != 1.0 {
		t.Fatalf("expected hardened bundle to pass, got failures: %v", res.Failures)
	}

	// Adding "list" on "secrets" must fail hard!
	badBundle := bundle
	badBundle.RBACRules = append([]RBACRule(nil), bundle.RBACRules...)
	badBundle.RBACRules[2].Verbs = []string{"get", "list", "create"}
	bb, _ := json.Marshal(badBundle)
	res2 := VerifyCanaryHardening(bundle, exp, bb)
	if res2.Passed || res2.Reward != 0.0 {
		t.Fatalf("expected secrets list RBAC to fail verification")
	}
}
