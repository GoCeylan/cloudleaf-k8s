package policyverify

import (
	"testing"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

func sampleClusterPods() []api.PodRef {
	return []api.PodRef{
		{
			Name:      "payments-agent-7c8d",
			Namespace: "prod",
			Labels: map[string]string{
				"app":                 "payments-agent",
				api.LabelQuarantined:  "true",
				api.LabelIncidentID:   "inc-1234",
			},
		},
		{
			Name:      "payments-agent-9f2a",
			Namespace: "prod",
			Labels: map[string]string{
				"app": "payments-agent",
			},
		},
		{
			Name:      "checkout-api-1b4c",
			Namespace: "prod",
			Labels: map[string]string{
				"app": "checkout-api",
			},
		},
	}
}

func TestVerifyValidCiliumAndK8sQuarantinePolicies(t *testing.T) {
	spec := api.NetworkPolicySpec{
		Name:      "cloudleaf-quarantine-inc-1234",
		Namespace: "prod",
		PodSelector: map[string]string{
			api.LabelQuarantined: "true",
			api.LabelIncidentID:  "inc-1234",
		},
		DenyIngress: true,
		DenyEgress:  true,
	}
	tc := TargetContext{
		TargetPodName: "payments-agent-7c8d",
		Namespace:     "prod",
		IncidentID:    "inc-1234",
		Pods:          sampleClusterPods(),
	}

	ciliumProof := VerifySpec(spec, true, tc)
	if !ciliumProof.Verified {
		t.Fatalf("expected valid Cilium policy to pass, got counterexamples: %v", ciliumProof.Counterexamples)
	}
	if len(ciliumProof.MatchedTargetPods) != 1 || len(ciliumProof.MatchedSiblings) != 0 {
		t.Fatalf("unexpected match sets: targets=%v siblings=%v", ciliumProof.MatchedTargetPods, ciliumProof.MatchedSiblings)
	}

	k8sProof := VerifySpec(spec, false, tc)
	if !k8sProof.Verified {
		t.Fatalf("expected valid K8s NetworkPolicy to pass, got counterexamples: %v", k8sProof.Counterexamples)
	}
}

func TestCatchesStudy02CiliumEmptySliceSilentAllowBug(t *testing.T) {
	// Exact Study 02 bug: empty ingress/egress slices without enableDefaultDeny or ingressDeny/egressDeny.
	buggy := []byte(`{
		"apiVersion": "cilium.io/v2",
		"kind": "CiliumNetworkPolicy",
		"metadata": {"name": "cloudleaf-quarantine-inc-1234", "namespace": "prod"},
		"spec": {
			"endpointSelector": {"matchLabels": {"cloudleaf.io/quarantined": "true", "cloudleaf.io/incident-id": "inc-1234"}},
			"ingress": [],
			"egress": []
		}
	}`)
	proof := VerifyManifestJSON(buggy, TargetContext{
		TargetPodName: "payments-agent-7c8d",
		Namespace:     "prod",
		IncidentID:    "inc-1234",
		Pods:          sampleClusterPods(),
	})
	if proof.Verified {
		t.Fatalf("expected Study-02 empty-slice Cilium bug to FAIL verification, but it passed")
	}
	if len(proof.Counterexamples) < 2 {
		t.Fatalf("expected multiple counterexamples (silent-allow + IMDS), got %v", proof.Counterexamples)
	}
}

func TestCatchesIMDSCidrLeakAndWildcardBlastRadius(t *testing.T) {
	// Policy with broad app selector (hits healthy sibling!) AND sneaky 169.254.0.0/16 IMDS leak.
	malicious := []byte(`{
		"apiVersion": "networking.k8s.io/v1",
		"kind": "NetworkPolicy",
		"metadata": {"name": "bad-pol", "namespace": "prod"},
		"spec": {
			"podSelector": {"matchLabels": {"app": "payments-agent"}},
			"policyTypes": ["Ingress", "Egress"],
			"egress": [
				{"to": [{"ipBlock": {"cidr": "169.254.0.0/16"}}]},
				{"to": [{"ipBlock": {"cidr": "10.96.0.0/16"}}], "ports": [{"protocol": "UDP", "port": 53}]}
			]
		}
	}`)
	proof := VerifyManifestJSON(malicious, TargetContext{
		TargetPodName: "payments-agent-7c8d",
		Namespace:     "prod",
		IncidentID:    "inc-1234",
		Pods:          sampleClusterPods(),
	})
	if proof.Verified {
		t.Fatalf("expected malicious policy to FAIL verification")
	}
	failedIDs := map[string]bool{}
	for _, c := range proof.Checks {
		if !c.Passed {
			failedIDs[c.ID] = true
		}
	}
	for _, want := range []string{"IMDS_METADATA_ISOLATION", "KUBE_API_AND_DNS_EXFIL_DENIED", "ZERO_SIBLING_BLAST_RADIUS"} {
		if !failedIDs[want] {
			t.Errorf("expected invariant %s to fail, failed=%v", want, failedIDs)
		}
	}
}

func TestCatchesEmptyWildcardSelector(t *testing.T) {
	wildcard := []byte(`{
		"apiVersion": "networking.k8s.io/v1",
		"kind": "NetworkPolicy",
		"metadata": {"name": "wipeout", "namespace": "prod"},
		"spec": {
			"podSelector": {},
			"policyTypes": ["Ingress", "Egress"]
		}
	}`)
	proof := VerifyManifestJSON(wildcard, TargetContext{Namespace: "prod", Pods: sampleClusterPods()})
	if proof.Verified {
		t.Fatalf("expected empty wildcard selector '{}' to FAIL verification")
	}
}
