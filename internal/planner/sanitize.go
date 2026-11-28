package planner

import (
	"regexp"
	"sort"
	"strings"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

const (
	maxSanitizedServices       = 50
	maxSanitizedWorkloads      = 50
	maxSanitizedPortsPerSvc    = 16
	maxSanitizedEnvKeys        = 32
	maxSanitizedMCPTools       = 32
	maxSanitizedSecretPatterns = 50
)

var (
	sanitizedNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	sanitizedEnvKeyRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	sanitizedMCPToolRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// Sanitize strips all secret values, env var values, protected namespaces, and
// raw annotations from RawClusterInventory so only safe structural metadata
// ever leaves the cluster toward an LLM planner.
func Sanitize(raw api.RawClusterInventory, policy api.DeceptionPolicy) api.SanitizedClusterContext {
	protected := make(map[string]bool, len(builtinProtectedNamespaces)+len(policy.ProtectedNamespaces))
	for _, ns := range builtinProtectedNamespaces {
		protected[ns] = true
	}
	for _, ns := range policy.ProtectedNamespaces {
		protected[ns] = true
	}
	allowed := make(map[string]bool, len(policy.TargetNamespaces))
	for _, ns := range policy.TargetNamespaces {
		if !protected[ns] && dnsLabelRe.MatchString(ns) {
			allowed[ns] = true
		}
	}

	targetNS := make([]string, 0, len(allowed))
	for ns := range allowed {
		targetNS = append(targetNS, ns)
	}
	sort.Strings(targetNS)

	ctx := api.SanitizedClusterContext{
		TargetNamespaces: targetNS,
	}

	svcSeen := make(map[string]bool)
	for _, svc := range raw.Services {
		if !allowed[svc.Namespace] || !sanitizedNameRe.MatchString(svc.Name) {
			continue
		}
		k := svc.Namespace + "/" + svc.Name
		if svcSeen[k] {
			continue
		}
		svcSeen[k] = true

		portSeen := make(map[int]bool)
		var ports []int
		for _, p := range svc.Ports {
			if p >= 1 && p <= 65535 && !portSeen[p] {
				portSeen[p] = true
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		if len(ports) > maxSanitizedPortsPerSvc {
			ports = ports[:maxSanitizedPortsPerSvc]
		}
		ctx.Services = append(ctx.Services, api.SanitizedServiceInfo{
			Namespace: svc.Namespace,
			Name:      svc.Name,
			Ports:     ports,
		})
	}
	sort.Slice(ctx.Services, func(i, j int) bool {
		if ctx.Services[i].Namespace != ctx.Services[j].Namespace {
			return ctx.Services[i].Namespace < ctx.Services[j].Namespace
		}
		return ctx.Services[i].Name < ctx.Services[j].Name
	})
	if len(ctx.Services) > maxSanitizedServices {
		ctx.Services = ctx.Services[:maxSanitizedServices]
	}

	wlSeen := make(map[string]bool)
	for _, w := range raw.Workloads {
		if !allowed[w.Namespace] || !sanitizedNameRe.MatchString(w.Name) {
			continue
		}
		k := w.Namespace + "/" + w.Name
		if wlSeen[k] {
			continue
		}
		wlSeen[k] = true

		// Copy ONLY validated env var key names, never values.
		keySeen := make(map[string]bool)
		keys := make([]string, 0, len(w.EnvVarKeys))
		for _, ek := range w.EnvVarKeys {
			if sanitizedEnvKeyRe.MatchString(ek) && !keySeen[ek] {
				keySeen[ek] = true
				keys = append(keys, ek)
			}
		}
		sort.Strings(keys)
		if len(keys) > maxSanitizedEnvKeys {
			keys = keys[:maxSanitizedEnvKeys]
		}

		toolSeen := make(map[string]bool)
		var tools []string
		for _, tool := range w.MCPTools {
			if sanitizedMCPToolRe.MatchString(tool) && !toolSeen[tool] {
				toolSeen[tool] = true
				tools = append(tools, tool)
			}
		}
		sort.Strings(tools)
		if len(tools) > maxSanitizedMCPTools {
			tools = tools[:maxSanitizedMCPTools]
		}

		ctx.Workloads = append(ctx.Workloads, api.SanitizedWorkloadInfo{
			Namespace:  w.Namespace,
			Name:       w.Name,
			EnvVarKeys: keys,
			MCPTools:   tools,
		})
	}
	sort.Slice(ctx.Workloads, func(i, j int) bool {
		if ctx.Workloads[i].Namespace != ctx.Workloads[j].Namespace {
			return ctx.Workloads[i].Namespace < ctx.Workloads[j].Namespace
		}
		return ctx.Workloads[i].Name < ctx.Workloads[j].Name
	})
	if len(ctx.Workloads) > maxSanitizedWorkloads {
		ctx.Workloads = ctx.Workloads[:maxSanitizedWorkloads]
	}

	// Extract abstract naming patterns from secret names (e.g., "stripe-*-key" or "*-secret")
	// without exposing raw values or exact secret identifiers.
	patternSet := make(map[string]bool)
	for ns, names := range raw.SecretNames {
		if !allowed[ns] {
			continue
		}
		for _, n := range names {
			patternSet[abstractNamePattern(n)] = true
		}
	}
	for p := range patternSet {
		ctx.SecretKeyPatterns = append(ctx.SecretKeyPatterns, p)
	}
	sort.Strings(ctx.SecretKeyPatterns)
	if len(ctx.SecretKeyPatterns) > maxSanitizedSecretPatterns {
		ctx.SecretKeyPatterns = ctx.SecretKeyPatterns[:maxSanitizedSecretPatterns]
	}

	return ctx
}

func sanitizePatternSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 24 {
				break
			}
		}
	}
	return b.String()
}

// abstractNamePattern converts "stripe-prod-webhook-key" -> "stripe-*-key" and
// single-token names like "masterkey" -> "*-secret" so an LLM learns naming
// conventions without seeing exact secret identifiers.
func abstractNamePattern(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/'
	})
	if len(parts) <= 1 {
		return "*-secret"
	}
	first := sanitizePatternSegment(parts[0])
	if first == "" {
		return "*-secret"
	}
	if len(parts) == 2 {
		return first + "-*"
	}
	last := sanitizePatternSegment(parts[len(parts)-1])
	if last == "" {
		return first + "-*"
	}
	return first + "-*-" + last
}
