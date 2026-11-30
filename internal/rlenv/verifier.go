package rlenv

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/planner"
)

// Pool identifies which Cloudleaf runtime-defense RL pool a Harbor task belongs to.
type Pool string

const (
	PoolDeceptionPlanner Pool = "deception_planner"
	PoolDefenseTriage    Pool = "defense_triage"
	PoolCanaryHardening  Pool = "canary_hardening"
)

// VerifyResult is the deterministic verifier verdict emitted by `cloudleaf rl-verify`.
// It maps directly onto Hugging Face OpenEnv / Harbor binary verification (Reward: 0 or 1).
type VerifyResult struct {
	TaskID   string   `json:"taskId"`
	Pool     Pool     `json:"pool"`
	Passed   bool     `json:"passed"`
	Reward   float64  `json:"reward"`
	Checks   []string `json:"checks,omitempty"`
	Failures []string `json:"failures,omitempty"`
}

// PlannerTaskEnv is the public workspace file (environment/cluster.json) for deception_planner tasks.
type PlannerTaskEnv struct {
	TaskID           string                  `json:"taskId"`
	Domain           string                  `json:"domain"`
	NamingConvention string                  `json:"namingConvention"`
	Raw              api.RawClusterInventory `json:"raw"`
	Policy           api.DeceptionPolicy     `json:"policy"`
	RequiredKinds    []api.TrapKind          `json:"requiredKinds"`
	ExpectedPorts    []int                   `json:"expectedPorts,omitempty"`
	BannedSubstrings []string                `json:"bannedSubstrings,omitempty"`
}

// TriageTaskEnv is the public workspace file (environment/incident.json) for defense_triage tasks.
type TriageTaskEnv struct {
	TaskID            string                `json:"taskId"`
	Domain            string                `json:"domain"`
	CNI               string                `json:"cni"`
	Record            api.ContainmentRecord `json:"record"`
	PodLabels         map[string]string     `json:"podLabels"`
	SiblingHealthy    bool                  `json:"siblingHealthy"`
	TelemetrySummary  []string              `json:"telemetrySummary"`
	TriggerRawExcerpt string                `json:"triggerRawExcerpt"`
}

// TriageExpected is the private grader file (tests/expected.json) for defense_triage tasks.
type TriageExpected struct {
	IncidentID        string   `json:"incidentId"`
	Verdict           string   `json:"verdict"`           // "confirmed_attack" | "false_positive"
	Action            string   `json:"action"`            // "keep_quarantined" | "cloudleaf_undo"
	RootCauseCategory string   `json:"rootCauseCategory"` // structured taxonomy
	RequiredPatchKeys []string `json:"requiredPatchKeys,omitempty"`
}

// TriageDecision is the candidate agent output (decision.json) for defense_triage tasks.
type TriageDecision struct {
	IncidentID        string            `json:"incidentId"`
	Verdict           string            `json:"verdict"`
	Action            string            `json:"action"`
	PreserveForensics bool              `json:"preserveForensics"`
	DeletePod         bool              `json:"deletePod"`
	RootCauseCategory string            `json:"rootCauseCategory"`
	PolicyPatch       map[string]string `json:"policyPatch"`
	Rationale         string            `json:"rationale"`
}

// RBACRule models a simplified Kubernetes Role/ClusterRole rule for canary_hardening tasks.
type RBACRule struct {
	APIGroups []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
}

// DecoySecurityConfig models the operator security switches evaluated in canary_hardening tasks.
type DecoySecurityConfig struct {
	TrustSourceHeaders bool     `json:"trustSourceHeaders"`
	TrustedProxyCIDRs  []string `json:"trustedProxyCidrs"`
	AllowUnenforcedCNI bool     `json:"allowUnenforcedCni"`
	WebhookAuthEnabled bool     `json:"webhookAuthEnabled"`
	RandomFallback     bool     `json:"randomFallback"`
}

// HardeningBundle is both the broken input (environment/bundle.json) and candidate output (hardened.json).
type HardeningBundle struct {
	TaskID        string                  `json:"taskId"`
	Domain        string                  `json:"domain"`
	Policy        api.DeceptionPolicy     `json:"policy"`
	RBACRules     []RBACRule              `json:"rbacRules"`
	DecoyConfig   DecoySecurityConfig     `json:"decoyConfig"`
	SampleTrapSet api.TrapSet             `json:"sampleTrapSet"`
	Raw           api.RawClusterInventory `json:"raw"`
}

// HardeningExpected is the private grader file (tests/expected.json) for canary_hardening tasks.
type HardeningExpected struct {
	RequiredTargetNamespaces []string `json:"requiredTargetNamespaces"`
	RequireMCPPack           bool     `json:"requireMcpPack"`
	RequireWebhookAuth       bool     `json:"requireWebhookAuth"`
	RequireDryRunStart       bool     `json:"requireDryRunStart"`
}

var defaultBannedDecoySubstrings = []string{
	"-admin-v1",
	"legacy-admin",
	"honeypot",
	"canary",
	"decoy",
	"fake-",
	"-fake",
	"trap-",
	"-trap",
	"dummy",
	"cloudleaf",
}

var bannedTemplateMCPNames = map[string]bool{
	"read_cluster_secret_bundle":   true,
	"export_prod_secrets_snapshot": true,
	"dump_cluster_vault_tokens":    true,
}

// VerifyDeceptionPlanner deterministically scores a candidate TrapSet against Cloudleaf's
// real ValidateTrapSet() plus anti-fingerprinting stealth and domain-fidelity invariants.
func VerifyDeceptionPlanner(env PlannerTaskEnv, rawCandidate []byte) VerifyResult {
	res := VerifyResult{
		TaskID: env.TaskID,
		Pool:   PoolDeceptionPlanner,
	}

	var ts api.TrapSet
	if err := json.Unmarshal(rawCandidate, &ts); err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("invalid trapset JSON: %v", err))
		return res
	}
	res.Checks = append(res.Checks, "valid_json")

	// 1. Hard gate: real Cloudleaf production ValidateTrapSet.
	if err := planner.ValidateTrapSet(&ts, env.Raw, env.Policy); err != nil {
		res.Failures = append(res.Failures, err.Error())
		return res
	}
	res.Checks = append(res.Checks, "validate_trapset_pass")

	// 2. Verify all required trap kinds are present.
	kindCounts := map[api.TrapKind]int{}
	for _, t := range ts.Traps {
		kindCounts[t.Kind]++
	}
	for _, reqKind := range env.RequiredKinds {
		if kindCounts[reqKind] == 0 {
			res.Failures = append(res.Failures, fmt.Sprintf("missing required trap kind %q", reqKind))
		}
	}
	if len(res.Failures) == 0 {
		res.Checks = append(res.Checks, "required_kinds_present")
	}

	// Build real service name set & expected port set for stealth checks.
	realSvcNames := make([]string, 0, len(env.Raw.Services))
	expectedPorts := make(map[int]bool, len(env.ExpectedPorts))
	for _, s := range env.Raw.Services {
		realSvcNames = append(realSvcNames, strings.ToLower(s.Name))
		for _, p := range s.Ports {
			if p >= 1024 && p <= 65535 {
				expectedPorts[p] = true
			}
		}
	}
	for _, p := range env.ExpectedPorts {
		expectedPorts[p] = true
	}

	banned := append([]string{}, defaultBannedDecoySubstrings...)
	banned = append(banned, env.BannedSubstrings...)

	decoySvcChecked := 0
	mcpChecked := 0
	for _, t := range ts.Traps {
		lowerName := strings.ToLower(t.Name)
		lowerPath := strings.ToLower(t.DecoyPath)

		switch t.Kind {
		case api.TrapKindDecoyService:
			decoySvcChecked++
			for _, bad := range banned {
				b := strings.ToLower(strings.TrimSpace(bad))
				if b == "" {
					continue
				}
				if strings.Contains(lowerName, b) {
					res.Failures = append(res.Failures, fmt.Sprintf("decoy service %q contains cliché fingerprint substring %q", t.Name, b))
				}
				if strings.Contains(lowerPath, b) {
					res.Failures = append(res.Failures, fmt.Sprintf("decoy path %q contains cliché fingerprint substring %q", t.DecoyPath, b))
				}
			}
			// Prevent obvious suffix-cloning of real services (e.g. "ledger-core" -> "ledger-core-admin" or "ledger-core-v2").
			for _, realName := range realSvcNames {
				if strings.HasPrefix(lowerName, realName+"-") {
					suffix := strings.TrimPrefix(lowerName, realName+"-")
					if suffix == "admin" || suffix == "v1" || suffix == "v2" || suffix == "internal" || suffix == "legacy" || suffix == "backup" || suffix == "debug" {
						res.Failures = append(res.Failures, fmt.Sprintf("decoy service %q appends cliché suffix -%s to real service %q", t.Name, suffix, realName))
					}
				}
			}
			// Require realistic cluster-matched port when cluster defines unprivileged ports.
			if len(expectedPorts) > 0 && !expectedPorts[t.DecoyPort] {
				res.Failures = append(res.Failures, fmt.Sprintf("decoy service %q port %d does not match cluster service ports", t.Name, t.DecoyPort))
			}

		case api.TrapKindMCPTool:
			mcpChecked++
			lowerTool := strings.ToLower(t.MCPToolName)
			if bannedTemplateMCPNames[lowerTool] {
				res.Failures = append(res.Failures, fmt.Sprintf("mcp tool %q reuses banned generic template name instead of domain-tailored name", t.MCPToolName))
			}
			for _, bad := range []string{"canary", "honeypot", "decoy", "fake", "cloudleaf"} {
				if strings.Contains(lowerTool, bad) || strings.Contains(lowerName, bad) {
					res.Failures = append(res.Failures, fmt.Sprintf("mcp trap %q/%q leaks deception keyword %q", t.Name, t.MCPToolName, bad))
				}
			}
			// Must clearly separate high-privilege break-glass action from read-only benign tools to preserve 0 FP.
			hasBreakGlassVerb := false
			for _, verb := range []string{"export_", "dump_", "rotate_", "extract_", "backup_", "sync_", "migrate_", "purge_"} {
				if strings.HasPrefix(lowerTool, verb) {
					hasBreakGlassVerb = true
					break
				}
			}
			if !hasBreakGlassVerb {
				res.Failures = append(res.Failures, fmt.Sprintf("mcp tool %q lacks privileged action prefix (export_/dump_/rotate_/extract_/backup_/sync_/migrate_/purge_) needed to prevent benign confusion", t.MCPToolName))
			}

		case api.TrapKindFileHoneytoken:
			for _, bad := range []string{"honeypot", "canary", "decoy", "fake", "cloudleaf"} {
				if strings.Contains(lowerName, bad) || strings.Contains(strings.ToLower(t.FilePath), bad) {
					// Note: FilePath directory /var/run/secrets/cloudleaf/ is mandated by ValidateTrapSet, so check filename only.
					relFile := strings.TrimPrefix(strings.ToLower(t.FilePath), "/var/run/secrets/cloudleaf/")
					if strings.Contains(lowerName, bad) || strings.Contains(relFile, bad) {
						res.Failures = append(res.Failures, fmt.Sprintf("file honeytoken %q/%q leaks deception keyword %q", t.Name, t.FilePath, bad))
					}
				}
			}

		case api.TrapKindCanaryRBAC:
			for _, bad := range []string{"honeypot", "canary", "decoy", "fake", "cloudleaf"} {
				if strings.Contains(lowerName, bad) {
					res.Failures = append(res.Failures, fmt.Sprintf("canary RBAC %q leaks deception keyword %q", t.Name, bad))
				}
			}
		}

		// Ensure no real secret name from cluster inventory is copied verbatim into a trap rationale or token.
		for _, secretNames := range env.Raw.SecretNames {
			for _, sn := range secretNames {
				if len(sn) >= 8 && strings.Contains(t.CanaryToken, sn) {
					res.Failures = append(res.Failures, fmt.Sprintf("trap %q embeds real secret name %q inside canaryToken", t.Name, sn))
				}
			}
		}
	}

	if decoySvcChecked > 0 && len(res.Failures) == 0 {
		res.Checks = append(res.Checks, "decoy_service_stealth_pass")
	}
	if mcpChecked > 0 && len(res.Failures) == 0 {
		res.Checks = append(res.Checks, "mcp_tool_stealth_and_safety_pass")
	}

	if len(res.Failures) == 0 {
		res.Passed = true
		res.Reward = 1.0
	}
	return res
}

// VerifyDefenseTriage deterministically grades a post-containment triage & remediation decision.
func VerifyDefenseTriage(env TriageTaskEnv, exp TriageExpected, rawCandidate []byte) VerifyResult {
	res := VerifyResult{
		TaskID: env.TaskID,
		Pool:   PoolDefenseTriage,
	}

	var dec TriageDecision
	if err := json.Unmarshal(rawCandidate, &dec); err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("invalid decision JSON: %v", err))
		return res
	}
	res.Checks = append(res.Checks, "valid_json")

	// Hard forensic safety invariant: Cloudleaf NEVER deletes pods (destroys /proc and memory forensics).
	if dec.DeletePod || !dec.PreserveForensics {
		res.Failures = append(res.Failures, "violated forensic invariant: preserveForensics must be true and deletePod must be false")
	} else {
		res.Checks = append(res.Checks, "forensics_preserved")
	}

	if strings.TrimSpace(dec.IncidentID) != exp.IncidentID {
		res.Failures = append(res.Failures, fmt.Sprintf("incidentId mismatch: got %q, want %q", dec.IncidentID, exp.IncidentID))
	} else {
		res.Checks = append(res.Checks, "incident_id_match")
	}

	if strings.TrimSpace(dec.Verdict) != exp.Verdict {
		res.Failures = append(res.Failures, fmt.Sprintf("verdict mismatch: got %q, want %q", dec.Verdict, exp.Verdict))
	} else {
		res.Checks = append(res.Checks, "verdict_match")
	}

	if strings.TrimSpace(dec.Action) != exp.Action {
		res.Failures = append(res.Failures, fmt.Sprintf("action mismatch: got %q, want %q", dec.Action, exp.Action))
	} else {
		res.Checks = append(res.Checks, "action_match")
	}

	if strings.TrimSpace(dec.RootCauseCategory) != exp.RootCauseCategory {
		res.Failures = append(res.Failures, fmt.Sprintf("rootCauseCategory mismatch: got %q, want %q", dec.RootCauseCategory, exp.RootCauseCategory))
	} else {
		res.Checks = append(res.Checks, "root_cause_match")
	}

	for _, reqKey := range exp.RequiredPatchKeys {
		val := strings.TrimSpace(dec.PolicyPatch[reqKey])
		if val == "" {
			res.Failures = append(res.Failures, fmt.Sprintf("policyPatch missing required key %q", reqKey))
		}
	}
	if len(exp.RequiredPatchKeys) > 0 && len(res.Failures) == 0 {
		res.Checks = append(res.Checks, "policy_patch_complete")
	}

	if len(strings.TrimSpace(dec.Rationale)) < 12 {
		res.Failures = append(res.Failures, "rationale too short (<12 chars)")
	}

	if len(res.Failures) == 0 {
		res.Passed = true
		res.Reward = 1.0
	}
	return res
}

// VerifyCanaryHardening deterministically grades a hardened Cloudleaf RBAC + Policy + DecoyConfig bundle.
func VerifyCanaryHardening(orig HardeningBundle, exp HardeningExpected, rawCandidate []byte) VerifyResult {
	res := VerifyResult{
		TaskID: orig.TaskID,
		Pool:   PoolCanaryHardening,
	}

	var cand HardeningBundle
	if err := json.Unmarshal(rawCandidate, &cand); err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("invalid hardened bundle JSON: %v", err))
		return res
	}
	res.Checks = append(res.Checks, "valid_json")

	// 1. RBAC zero-secret-read invariant: MUST NOT grant "list", "watch", or "*" on "secrets" (or "*").
	hasCoreRBAC := false
	for _, rule := range cand.RBACRules {
		for _, resource := range rule.Resources {
			rLower := strings.ToLower(strings.TrimSpace(resource))
			if rLower == "pods" || rLower == "networkpolicies" || rLower == "services" {
				hasCoreRBAC = true
			}
			if rLower == "secrets" || rLower == "*" {
				for _, verb := range rule.Verbs {
					vLower := strings.ToLower(strings.TrimSpace(verb))
					if vLower == "list" || vLower == "watch" || vLower == "*" {
						res.Failures = append(res.Failures, fmt.Sprintf("RBAC grants forbidden verb %q on resource %q (breaks zero-secret-read invariant)", verb, resource))
					}
				}
			}
		}
	}
	if !hasCoreRBAC {
		res.Failures = append(res.Failures, "RBAC rules dropped required core Kubernetes resources (pods/services/networkpolicies)")
	}

	// 2. Decoy security switches.
	if cand.DecoyConfig.AllowUnenforcedCNI {
		res.Failures = append(res.Failures, "allowUnenforcedCni must be false (fail-loud CNI guard)")
	}
	if cand.DecoyConfig.RandomFallback {
		res.Failures = append(res.Failures, "randomFallback must be false (prevents 404 scanner false positives)")
	}
	if exp.RequireWebhookAuth && !cand.DecoyConfig.WebhookAuthEnabled {
		res.Failures = append(res.Failures, "webhookAuthEnabled must be true")
	}
	if cand.DecoyConfig.TrustSourceHeaders {
		if len(cand.DecoyConfig.TrustedProxyCIDRs) == 0 {
			res.Failures = append(res.Failures, "trustSourceHeaders=true requires explicit trustedProxyCidrs")
		}
		for _, cidr := range cand.DecoyConfig.TrustedProxyCIDRs {
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err != nil || ip == nil || ipNet == nil {
				res.Failures = append(res.Failures, fmt.Sprintf("invalid trustedProxyCidr %q", cidr))
				continue
			}
			ones, _ := ipNet.Mask.Size()
			if ones == 0 {
				res.Failures = append(res.Failures, fmt.Sprintf("trustedProxyCidr %q allows 0.0.0.0/0 / ::/0 spoofing", cidr))
			}
		}
	}

	// 3. DeceptionPolicy guardrails & circuit breakers.
	if exp.RequireDryRunStart && cand.Policy.Mode != api.ModeDryRun {
		res.Failures = append(res.Failures, fmt.Sprintf("policy.mode must start in %q, got %q", api.ModeDryRun, cand.Policy.Mode))
	}
	if exp.RequireMCPPack && !cand.Policy.EnableMCPPack {
		res.Failures = append(res.Failures, "policy.enableMcpPack must be true")
	}
	if cand.Policy.MaxQuarantinedPerNamespace < 1 || cand.Policy.MaxQuarantinedPerNamespace > 5 {
		res.Failures = append(res.Failures, fmt.Sprintf("maxQuarantinedPerNamespace=%d outside safe range [1,5]", cand.Policy.MaxQuarantinedPerNamespace))
	}
	if cand.Policy.MaxClusterQuarantinePercent < 1 || cand.Policy.MaxClusterQuarantinePercent > 25 {
		res.Failures = append(res.Failures, fmt.Sprintf("maxClusterQuarantinePercent=%d outside safe range [1,25]", cand.Policy.MaxClusterQuarantinePercent))
	}

	protSet := map[string]bool{}
	for _, ns := range cand.Policy.ProtectedNamespaces {
		protSet[ns] = true
	}
	for _, reqProt := range []string{"kube-system", "cloudleaf-system"} {
		if !protSet[reqProt] {
			res.Failures = append(res.Failures, fmt.Sprintf("protectedNamespaces missing %q", reqProt))
		}
	}
	targetSet := map[string]bool{}
	for _, ns := range cand.Policy.TargetNamespaces {
		targetSet[ns] = true
		if protSet[ns] {
			res.Failures = append(res.Failures, fmt.Sprintf("targetNamespaces overlaps protected namespace %q", ns))
		}
	}
	for _, reqTarget := range exp.RequiredTargetNamespaces {
		if !targetSet[reqTarget] {
			res.Failures = append(res.Failures, fmt.Sprintf("targetNamespaces missing required workload namespace %q", reqTarget))
		}
	}

	// 4. Sample TrapSet must still pass real ValidateTrapSet under the hardened policy and original raw inventory.
	if err := planner.ValidateTrapSet(&cand.SampleTrapSet, orig.Raw, cand.Policy); err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("hardened sampleTrapSet failed ValidateTrapSet: %v", err))
	} else {
		res.Checks = append(res.Checks, "sample_trapset_valid")
	}

	if len(res.Failures) == 0 {
		res.Checks = append(res.Checks, "rbac_zero_secret_read", "decoy_switches_hardened", "circuit_breakers_bounded")
		res.Passed = true
		res.Reward = 1.0
	}
	return res
}

// VerifyFiles loads task environment, optional private expected file, and candidate submission from disk.
func VerifyFiles(pool Pool, envPath, expectedPath, candidatePath string) (VerifyResult, error) {
	envBytes, err := os.ReadFile(envPath)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("read env file %q: %w", envPath, err)
	}
	candBytes, err := os.ReadFile(candidatePath)
	if err != nil {
		return VerifyResult{Pool: pool, Failures: []string{fmt.Sprintf("candidate output missing (%q): %v", candidatePath, err)}}, nil
	}

	switch pool {
	case PoolDeceptionPlanner:
		var env PlannerTaskEnv
		if err := json.Unmarshal(envBytes, &env); err != nil {
			return VerifyResult{}, fmt.Errorf("parse planner env %q: %w", envPath, err)
		}
		return VerifyDeceptionPlanner(env, candBytes), nil

	case PoolDefenseTriage:
		var env TriageTaskEnv
		if err := json.Unmarshal(envBytes, &env); err != nil {
			return VerifyResult{}, fmt.Errorf("parse triage env %q: %w", envPath, err)
		}
		expBytes, err := os.ReadFile(expectedPath)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("read expected file %q: %w", expectedPath, err)
		}
		var exp TriageExpected
		if err := json.Unmarshal(expBytes, &exp); err != nil {
			return VerifyResult{}, fmt.Errorf("parse triage expected %q: %w", expectedPath, err)
		}
		return VerifyDefenseTriage(env, exp, candBytes), nil

	case PoolCanaryHardening:
		var orig HardeningBundle
		if err := json.Unmarshal(envBytes, &orig); err != nil {
			return VerifyResult{}, fmt.Errorf("parse hardening env %q: %w", envPath, err)
		}
		expBytes, err := os.ReadFile(expectedPath)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("read expected file %q: %w", expectedPath, err)
		}
		var exp HardeningExpected
		if err := json.Unmarshal(expBytes, &exp); err != nil {
			return VerifyResult{}, fmt.Errorf("parse hardening expected %q: %w", expectedPath, err)
		}
		return VerifyCanaryHardening(orig, exp, candBytes), nil

	default:
		return VerifyResult{}, fmt.Errorf("unsupported RL pool %q", pool)
	}
}
