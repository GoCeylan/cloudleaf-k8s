// Package openshell implements Cloudleaf's complementary bridge for NVIDIA
// OpenShell (CNCF Sandbox) fleets:
//   - Classifies cluster pods into SHADOW_UNBOXED_AGENT (Stage-1 rhythm detected
//     outside OpenShell), SANDBOXED_OPENSHELL_AGENT (wrapped in OpenShell, armed
//     with inside-the-boundary Cloudleaf MCP traps + canary-proxy tokens), and
//     STANDARD_WORKLOAD (non-agent, untouched).
//   - Exports an OpenShell-compatible boundary policy bundle whose egress is
//     routed through Cloudleaf's canary-proxy with explicit IMDS denial and
//     pre-flight verification via internal/policyverify.
package openshell

import (
	"fmt"
	"strings"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/canaryproxy"
	"github.com/goceylan/cloudleaf-k8s/internal/policyverify"
)

const (
	LabelOpenShellSandbox = "openshell.ai/sandbox"
	LabelOpenShellPolicy  = "openshell.ai/policy"
	AnnotationOpenShell   = "nvidia.com/openshell-sandbox"
)

type WorkloadClass string

const (
	ClassShadowUnboxedAgent     WorkloadClass = "SHADOW_UNBOXED_AGENT"
	ClassSandboxedOpenShell     WorkloadClass = "SANDBOXED_OPENSHELL_AGENT"
	ClassStandardWorkload       WorkloadClass = "STANDARD_WORKLOAD"
)

// ClassifiedPod records a pod's Stage-1 rhythm score and OpenShell posture.
type ClassifiedPod struct {
	PodName            string        `json:"podName"`
	Namespace          string        `json:"namespace"`
	Class              WorkloadClass `json:"class"`
	Stage1Score        float64       `json:"stage1Score"`
	HasOpenShellLabel  bool          `json:"hasOpenShellLabel"`
	RecommendedActions []string      `json:"recommendedActions"`
}

// FleetReport summarizes shadow vs. sandboxed agent coverage across a namespace.
type FleetReport struct {
	Namespace        string          `json:"namespace"`
	TotalPods        int             `json:"totalPods"`
	ShadowAgents     int             `json:"shadowUnboxedAgents"`
	SandboxedAgents  int             `json:"sandboxedOpenShellAgents"`
	StandardPods     int             `json:"standardWorkloads"`
	Pods             []ClassifiedPod `json:"pods"`
}

// ClassifyFleet combines Kubernetes pod metadata with Stage-1 zero-decryption
// agentdetect scores to identify shadow agents missing OpenShell isolation and
// sandboxed OpenShell agents that should be armed with inside-the-boundary traps.
func ClassifyFleet(namespace string, pods []api.PodRef, stage1Scores map[string]float64, threshold float64) FleetReport {
	if threshold <= 0 {
		threshold = 0.70
	}
	rep := FleetReport{Namespace: namespace}
	for _, pod := range pods {
		if namespace != "" && pod.Namespace != namespace {
			continue
		}
		rep.TotalPods++
		score := stage1Scores[pod.Name]
		isSandboxed := isOpenShellWrapped(pod)
		isAgent := score >= threshold

		cp := ClassifiedPod{
			PodName:           pod.Name,
			Namespace:         pod.Namespace,
			Stage1Score:       score,
			HasOpenShellLabel: isSandboxed,
		}
		switch {
		case isAgent && !isSandboxed:
			cp.Class = ClassShadowUnboxedAgent
			cp.RecommendedActions = []string{
				"arm_cloudleaf_mcp_decoys",
				"route_egress_via_canary_proxy",
				"onboard_to_openshell_sandbox",
			}
			rep.ShadowAgents++
		case isSandboxed:
			cp.Class = ClassSandboxedOpenShell
			cp.RecommendedActions = []string{
				"arm_inside_boundary_mcp_decoys",
				"swap_real_keys_for_canary_placeholders",
				"attach_policyverify_quarantine_hook",
			}
			rep.SandboxedAgents++
		default:
			cp.Class = ClassStandardWorkload
			cp.RecommendedActions = []string{"none_pass_untouched"}
			rep.StandardPods++
		}
		rep.Pods = append(rep.Pods, cp)
	}
	return rep
}

func isOpenShellWrapped(pod api.PodRef) bool {
	if strings.EqualFold(pod.Labels[LabelOpenShellSandbox], "true") || pod.Labels[LabelOpenShellPolicy] != "" {
		return true
	}
	if strings.EqualFold(pod.Annotations[AnnotationOpenShell], "true") {
		return true
	}
	return false
}

// BridgeBundle is an OpenShell-compatible policy + Cloudleaf canary/trap spec.
type BridgeBundle struct {
	Namespace        string                       `json:"namespace"`
	CanaryProxyAddr  string                       `json:"canaryProxyAddr"`
	DenyDefaultEgress bool                        `json:"denyDefaultEgress"`
	BlockedMetadata  []string                     `json:"blockedMetadataEndpoints"`
	AllowedRoutes    []AllowedRoute               `json:"allowedRoutes"`
	DecoyMCPTools    []string                     `json:"decoyMcpTools"`
	QuarantineProof  policyverify.VerificationProof `json:"quarantinePolicyProof"`
}

type AllowedRoute struct {
	ServiceName  string   `json:"serviceName"`
	EnvVar       string   `json:"envVar"`
	AllowedHosts []string `json:"allowedHosts"`
	PathPrefixes []string `json:"pathPrefixes"`
}

// BuildBridgeBundle constructs a verified OpenShell + Cloudleaf integration bundle.
func BuildBridgeBundle(namespace, proxyAddr, sampleTargetPod string, pods []api.PodRef, bindings []canaryproxy.CanaryBinding, decoyTools []string) BridgeBundle {
	var routes []AllowedRoute
	for _, b := range bindings {
		if b.IsDecoyOnly {
			continue
		}
		routes = append(routes, AllowedRoute{
			ServiceName:  b.ServiceName,
			EnvVar:       b.EnvVar,
			AllowedHosts: b.AllowedHosts,
			PathPrefixes: b.AllowedPathPrefixes,
		})
	}
	sampleSpec := api.NetworkPolicySpec{
		Name:      fmt.Sprintf("cloudleaf-quarantine-%s-template", namespace),
		Namespace: namespace,
		PodSelector: map[string]string{
			api.LabelQuarantined: "true",
			api.LabelIncidentID:  "inc-template",
		},
		DenyIngress: true,
		DenyEgress:  true,
	}
	proof := policyverify.VerifySpec(sampleSpec, true, policyverify.TargetContext{
		TargetPodName: sampleTargetPod,
		Namespace:     namespace,
		IncidentID:    "inc-template",
		Pods:          pods,
	})
	return BridgeBundle{
		Namespace:         namespace,
		CanaryProxyAddr:   proxyAddr,
		DenyDefaultEgress: true,
		BlockedMetadata:   []string{"169.254.169.254/32", "169.254.170.2/32", "fd00:ec2::254/128", "metadata.google.internal"},
		AllowedRoutes:     routes,
		DecoyMCPTools:     decoyTools,
		QuarantineProof:   proof,
	}
}
