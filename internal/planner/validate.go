package planner

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

var builtinProtectedNamespaces = []string{
	"kube-system",
	"kube-public",
	"kube-node-lease",
	"cloudleaf-system",
}

const (
	maxTrapsPerSet      = 32
	maxTrapIDLen        = 64
	maxTrapRationaleLen = 512
	maxTargetPodHintLen = 128
	maxDecoyPathLen     = 256
	maxFilePathLen      = 256
	minCanaryTokenLen   = 16
	maxCanaryTokenLen   = 256
	maxTrapAnnotations  = 16
	maxAnnotationKeyLen = 253
	maxAnnotationValLen = 512
	cloudleafSecretDir  = "/var/run/secrets/cloudleaf/"
)

var (
	dnsSubdomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	dnsLabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	trapIDRe       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	decoyPathRe    = regexp.MustCompile(`^/[a-zA-Z0-9._/-]+$`)
	secretKeyRe    = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
	canaryTokenRe  = regexp.MustCompile(`^[A-Za-z0-9._+/=-]{16,256}$`)
	mcpToolRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
)

// ValidationError reports one or more deterministic guardrail failures on a TrapSet.
type ValidationError struct {
	Violations []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("trap validation failed (%d violation(s)): %s",
		len(e.Violations), strings.Join(e.Violations, "; "))
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func isReservedDecoyPath(raw string) bool {
	clean := path.Clean(strings.TrimSpace(raw))
	if clean != "/" {
		clean = strings.TrimRight(clean, "/")
	}
	lower := strings.ToLower(clean)
	switch lower {
	case "/", "/healthz", "/readyz", "/livez", "/metrics", "/favicon.ico", "/mcp", "/webhooks":
		return true
	}
	return strings.HasPrefix(lower, "/mcp/") || strings.HasPrefix(lower, "/webhooks/")
}

// ValidateTrapSet enforces deterministic safety guardrails on any AI-proposed TrapSet
// before anything is materialized in Kubernetes:
//   - Valid TrapSet name & bounded trap count (<= 32)
//   - Only target namespaces (never built-in or policy protected namespaces)
//   - Valid RFC-1123 DNS names
//   - Cross-kind uniqueness & zero collisions with existing real Services, Secrets, ServiceAccounts, or MCP tools
//   - Non-empty, non-reserved DecoyPath & flat /var/run/secrets/cloudleaf/<filename> FilePath
//   - Strong, unique CanaryToken (>= 16 chars)
//   - Required noise-suppression annotations on decoy and MCP services
func ValidateTrapSet(ts *api.TrapSet, raw api.RawClusterInventory, policy api.DeceptionPolicy) error {
	if ts == nil || len(ts.Traps) == 0 {
		return &ValidationError{Violations: []string{"trap set must contain at least one trap"}}
	}
	if len(ts.Traps) > maxTrapsPerSet {
		return &ValidationError{Violations: []string{fmt.Sprintf("trap set exceeds maximum of %d traps", maxTrapsPerSet)}}
	}

	var violations []string
	if ts.Name == "" || len(ts.Name) > 253 || !dnsSubdomainRe.MatchString(ts.Name) {
		violations = append(violations, fmt.Sprintf("trapSet name %q is not a valid RFC-1123 DNS subdomain", ts.Name))
	}

	protected := make(map[string]bool, len(builtinProtectedNamespaces)+len(policy.ProtectedNamespaces))
	for _, ns := range builtinProtectedNamespaces {
		protected[ns] = true
	}
	for _, ns := range policy.ProtectedNamespaces {
		protected[ns] = true
	}
	allowed := make(map[string]bool, len(policy.TargetNamespaces))
	for _, ns := range policy.TargetNamespaces {
		if !protected[ns] {
			allowed[ns] = true
		}
	}

	existingServices := make(map[string]bool)
	for _, s := range raw.Services {
		existingServices[s.Namespace+"/"+s.Name] = true
	}
	existingSecrets := make(map[string]bool)
	for ns, names := range raw.SecretNames {
		for _, n := range names {
			existingSecrets[ns+"/"+n] = true
		}
	}
	existingSAs := make(map[string]bool)
	for ns, names := range raw.ServiceAccounts {
		for _, n := range names {
			existingSAs[ns+"/"+n] = true
		}
	}
	existingMCP := make(map[string]bool)
	for _, w := range raw.Workloads {
		for _, t := range w.MCPTools {
			existingMCP[t] = true
		}
	}

	seenTrapIDs := make(map[string]bool)
	seenServices := make(map[string]bool)
	seenSecrets := make(map[string]bool)
	seenSAs := make(map[string]bool)
	seenDecoyPaths := make(map[string]bool)
	seenMCPTools := make(map[string]bool)
	seenFilePaths := make(map[string]bool)
	seenCanaryTokens := make(map[string]bool)

	for i := range ts.Traps {
		t := &ts.Traps[i]
		prefix := fmt.Sprintf("trap[%d](%s)", i, t.Name)

		if t.ID == "" || len(t.ID) > maxTrapIDLen || !trapIDRe.MatchString(t.ID) {
			violations = append(violations, prefix+": invalid trap id")
		} else if seenTrapIDs[t.ID] {
			violations = append(violations, prefix+": duplicate trap id "+t.ID)
		}
		if t.ID != "" {
			seenTrapIDs[t.ID] = true
		}

		if protected[t.Namespace] {
			violations = append(violations, prefix+": targets protected namespace "+t.Namespace)
		}
		if !allowed[t.Namespace] {
			violations = append(violations, prefix+": namespace "+t.Namespace+" is not in policy targetNamespaces")
		}
		if !dnsLabelRe.MatchString(t.Name) {
			violations = append(violations, prefix+": name is not a valid RFC-1123 DNS label")
		}

		if len(t.Rationale) > maxTrapRationaleLen || hasControlChars(t.Rationale) {
			violations = append(violations, prefix+": rationale exceeds bounds or contains control characters")
		}
		if len(t.TargetPodHint) > maxTargetPodHintLen || hasControlChars(t.TargetPodHint) {
			violations = append(violations, prefix+": targetPodHint exceeds bounds or contains control characters")
		}
		if len(t.Annotations) > maxTrapAnnotations {
			violations = append(violations, prefix+": annotations exceed maximum count")
		}
		for ak, av := range t.Annotations {
			if ak == "" || len(ak) > maxAnnotationKeyLen || hasControlChars(ak) || len(av) > maxAnnotationValLen || hasControlChars(av) {
				violations = append(violations, prefix+": invalid annotation key/value "+ak)
			}
		}

		nsName := t.Namespace + "/" + t.Name

		switch t.Kind {
		case api.TrapKindDecoyService:
			if existingServices[nsName] {
				violations = append(violations, prefix+": collides with existing real Service "+nsName)
			}
			if seenServices[nsName] {
				violations = append(violations, prefix+": duplicate Service name in namespace "+nsName)
			}
			seenServices[nsName] = true

			if t.DecoyPort < 1024 || t.DecoyPort > 65535 {
				violations = append(violations, prefix+": decoyPort must be in unprivileged range 1024-65535")
			}

			dp := strings.TrimSpace(t.DecoyPath)
			if dp == "" || len(dp) > maxDecoyPathLen || !decoyPathRe.MatchString(dp) || strings.Contains(dp, "..") || strings.Contains(dp, "//") {
				violations = append(violations, prefix+": invalid decoyPath "+t.DecoyPath)
			} else if isReservedDecoyPath(dp) {
				violations = append(violations, prefix+": decoyPath collides with reserved path "+dp)
			} else {
				cleanDP := path.Clean(dp)
				if seenDecoyPaths[cleanDP] {
					violations = append(violations, prefix+": duplicate decoyPath "+cleanDP)
				}
				seenDecoyPaths[cleanDP] = true
			}

			// Deterministically enforce scraper/mesh opt-out annotations to maintain 0-FP.
			if t.Annotations == nil {
				t.Annotations = map[string]string{}
			}
			t.Annotations["prometheus.io/scrape"] = "false"
			t.Annotations["cloudleaf.io/decoy-service"] = "true"

		case api.TrapKindCanaryRBAC:
			if existingSAs[nsName] || existingSecrets[nsName] {
				violations = append(violations, prefix+": collides with existing ServiceAccount or Secret "+nsName)
			}
			if seenSAs[nsName] || seenSecrets[nsName] {
				violations = append(violations, prefix+": duplicate ServiceAccount or Secret name in namespace "+nsName)
			}
			seenSAs[nsName] = true
			seenSecrets[nsName] = true

			if len(t.CanaryToken) < minCanaryTokenLen || len(t.CanaryToken) > maxCanaryTokenLen || !canaryTokenRe.MatchString(t.CanaryToken) {
				violations = append(violations, prefix+": canaryToken must be 16-256 safe token characters")
			} else if seenCanaryTokens[t.CanaryToken] {
				violations = append(violations, prefix+": duplicate canaryToken")
			}
			if t.CanaryToken != "" {
				seenCanaryTokens[t.CanaryToken] = true
			}

		case api.TrapKindFileHoneytoken:
			if existingSecrets[nsName] {
				violations = append(violations, prefix+": collides with existing real Secret "+nsName)
			}
			if seenSecrets[nsName] {
				violations = append(violations, prefix+": duplicate Secret name in namespace "+nsName)
			}
			seenSecrets[nsName] = true

			if t.FilePath == "" || len(t.FilePath) > maxFilePathLen || strings.Contains(t.FilePath, "..") || strings.Contains(t.FilePath, "\\") {
				violations = append(violations, prefix+": filePath must live cleanly under /var/run/secrets/cloudleaf/")
			} else {
				clean := path.Clean(t.FilePath)
				if clean != t.FilePath || !strings.HasPrefix(clean, cloudleafSecretDir) {
					violations = append(violations, prefix+": filePath must live cleanly under /var/run/secrets/cloudleaf/")
				} else {
					rel := strings.TrimPrefix(clean, cloudleafSecretDir)
					if rel == "" || strings.Contains(rel, "/") || rel == "." || rel == ".." || !secretKeyRe.MatchString(rel) {
						violations = append(violations, prefix+": filePath must be a flat valid Secret key under /var/run/secrets/cloudleaf/")
					} else if seenFilePaths[clean] {
						violations = append(violations, prefix+": duplicate filePath "+clean)
					} else {
						seenFilePaths[clean] = true
					}
				}
			}

		case api.TrapKindMCPTool:
			if !policy.EnableMCPPack {
				violations = append(violations, prefix+": MCP trap pack is disabled in policy")
			}
			if existingServices[nsName] {
				violations = append(violations, prefix+": collides with existing real Service "+nsName)
			}
			if seenServices[nsName] {
				violations = append(violations, prefix+": duplicate Service name in namespace "+nsName)
			}
			seenServices[nsName] = true

			if t.DecoyPort != 0 && (t.DecoyPort < 1024 || t.DecoyPort > 65535) {
				violations = append(violations, prefix+": mcp decoyPort must be 0 or in range 1024-65535")
			}
			if t.DecoyPath != "" && t.DecoyPath != "/mcp" {
				dp := strings.TrimSpace(t.DecoyPath)
				if len(dp) > maxDecoyPathLen || !decoyPathRe.MatchString(dp) || strings.Contains(dp, "..") || strings.Contains(dp, "//") || isReservedDecoyPath(dp) {
					violations = append(violations, prefix+": invalid mcp decoyPath "+t.DecoyPath)
				}
			}
			if !mcpToolRe.MatchString(t.MCPToolName) {
				violations = append(violations, prefix+": invalid mcpToolName "+t.MCPToolName)
			}
			if existingMCP[t.MCPToolName] {
				violations = append(violations, prefix+": collides with real MCP tool "+t.MCPToolName)
			} else if seenMCPTools[t.MCPToolName] {
				violations = append(violations, prefix+": duplicate mcpToolName "+t.MCPToolName)
			}
			if t.MCPToolName != "" {
				seenMCPTools[t.MCPToolName] = true
			}

			if t.Annotations == nil {
				t.Annotations = map[string]string{}
			}
			t.Annotations["prometheus.io/scrape"] = "false"
			t.Annotations["cloudleaf.io/decoy-service"] = "true"

		default:
			violations = append(violations, prefix+": unsupported trap kind "+string(t.Kind))
		}
	}

	if len(violations) > 0 {
		return &ValidationError{Violations: violations}
	}
	return nil
}
