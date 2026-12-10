package containment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
	"github.com/goceylan/cloudleaf-k8s/internal/k8s"
	"github.com/goceylan/cloudleaf-k8s/internal/policyverify"
)

const (
	defaultGuardCooldown = 60 * time.Second
	maxGuardCacheEntries = 1024
)

var builtinProtectedNamespaces = []string{
	"kube-system",
	"kube-public",
	"kube-node-lease",
	"cloudleaf-system",
}

// TriageHook is an optional async callback invoked AFTER deterministic containment completes.
type TriageHook func(rec api.ContainmentRecord) string

// EngineOption configures optional containment Engine behavior.
type EngineOption func(*Engine)

// WithGuardCooldown sets the deduplication window for BlockedByGuard record writes.
func WithGuardCooldown(d time.Duration) EngineOption {
	return func(e *Engine) {
		e.guardCooldown = d
	}
}

// WithClock overrides the Engine's clock (primarily for deterministic tests).
func WithClock(fn func() time.Time) EngineOption {
	return func(e *Engine) {
		if fn != nil {
			e.now = fn
		}
	}
}

// Engine executes deterministic, 100% reversible pod quarantine in response to
// verified deception TriggerEvents. Zero LLM calls ever run in this path.
type Engine struct {
	mu            sync.Mutex
	client        k8s.ClusterClient
	policy        api.DeceptionPolicy
	triageHook    TriageHook
	cni           api.CNICapability
	cniDetected   bool
	guardCooldown time.Duration
	now           func() time.Time
	guardCache    map[string]time.Time
}

// NewEngine constructs a containment Engine bound to a ClusterClient and DeceptionPolicy.
func NewEngine(client k8s.ClusterClient, policy api.DeceptionPolicy, triageHook TriageHook) *Engine {
	return NewEngineWithOptions(client, policy, triageHook)
}

// NewEngineWithOptions constructs a containment Engine with optional configuration.
func NewEngineWithOptions(client k8s.ClusterClient, policy api.DeceptionPolicy, triageHook TriageHook, opts ...EngineOption) *Engine {
	e := &Engine{
		client:        client,
		policy:        policy,
		triageHook:    triageHook,
		guardCooldown: defaultGuardCooldown,
		now:           time.Now,
		guardCache:    make(map[string]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// ProbeCNI detects and caches the cluster's CNI enforcement capability at startup.
func (e *Engine) ProbeCNI(ctx context.Context) (api.CNICapability, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ensureCNILocked(ctx)
}

func (e *Engine) ensureCNILocked(ctx context.Context) (api.CNICapability, error) {
	if e.cniDetected {
		return e.cni, nil
	}
	cap, err := e.client.DetectCNI(ctx)
	if err != nil {
		return api.CNICapability{}, err
	}
	e.cni = cap
	e.cniDetected = true
	return cap, nil
}

// HandleTrigger evaluates safety guards and deterministically quarantines the source pod.
func (e *Engine) HandleTrigger(ctx context.Context, ev api.TriggerEvent) (api.ContainmentRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	start := e.now()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = start.UTC()
	}

	// Resolve target pod by name or IP.
	pod, err := e.resolvePod(ctx, ev)
	if err != nil {
		return api.ContainmentRecord{}, fmt.Errorf("resolve source pod for trigger %s: %w", ev.ID, err)
	}
	ev.SourcePod = pod.Name
	ev.SourceNS = pod.Namespace
	if ev.SourceIP == "" {
		ev.SourceIP = pod.IP
	}
	if ev.SourceSA == "" {
		ev.SourceSA = pod.ServiceAccount
	}

	// Idempotency: if pod is already quarantined, append additional evidence without
	// overwriting its original pre-quarantine label snapshot.
	if existingID, ok := pod.Labels[api.LabelIncidentID]; ok && pod.Labels[api.LabelQuarantined] == "true" {
		if existing, getErr := e.client.GetContainmentRecord(ctx, existingID); getErr == nil {
			existing.AdditionalEvents = append(existing.AdditionalEvents, ev)
			if e.triageHook != nil {
				existing.TriageSummary = e.triageHook(existing)
			}
			saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = e.client.SaveContainmentRecord(saveCtx, existing)
			return existing, nil
		}
	}

	incidentID := newIncidentID()
	rec := api.ContainmentRecord{
		IncidentID:  incidentID,
		PodName:     pod.Name,
		Namespace:   pod.Namespace,
		TriggeredAt: ev.Timestamp,
		Trigger:     ev,
		Snapshot: api.PodSnapshot{
			OriginalLabels:    cloneMap(pod.Labels),
			DetachedSelectors: map[string]string{},
		},
	}

	// 1. Self-protection, protected namespace, target allowlist, & allowlisted pod label guard.
	if reason := e.checkProtected(pod); reason != "" {
		rec.Phase = api.PhaseBlockedByGuard
		rec.GuardReason = reason
		rec.ContainmentMillis = e.now().Sub(start).Milliseconds()
		if e.triageHook != nil {
			rec.TriageSummary = e.triageHook(rec)
		}
		e.recordGuardBlock(ctx, rec)
		return rec, nil
	}

	// 2. Blast-radius circuit breaker guard.
	if reason, cbErr := e.checkCircuitBreaker(ctx, pod.Namespace); cbErr != nil {
		return api.ContainmentRecord{}, cbErr
	} else if reason != "" {
		rec.Phase = api.PhaseBlockedByGuard
		rec.GuardReason = reason
		rec.ContainmentMillis = e.now().Sub(start).Milliseconds()
		if e.triageHook != nil {
			rec.TriageSummary = e.triageHook(rec)
		}
		e.recordGuardBlock(ctx, rec)
		return rec, nil
	}

	// 3. Dry-run mode: record full incident without mutating the cluster.
	if e.policy.Mode == api.ModeDryRun {
		rec.Phase = api.PhaseDryRunRecorded
		rec.ContainedAt = e.now().UTC()
		rec.ContainmentMillis = e.now().Sub(start).Milliseconds()
		if e.triageHook != nil {
			rec.TriageSummary = e.triageHook(rec)
		}
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := e.client.SaveContainmentRecord(saveCtx, rec); err != nil {
			return rec, err
		}
		return rec, nil
	}

	// 3b. CNI Enforcement Capability Guard: refuse silent fake quarantine on
	// non-enforcing CNIs (e.g. kindnet) unless explicitly overridden.
	cniCap, cniErr := e.ensureCNILocked(ctx)
	if cniErr != nil {
		return api.ContainmentRecord{}, fmt.Errorf("detect cluster CNI capability: %w", cniErr)
	}
	rec.CNIKind = cniCap.Kind
	if !cniCap.EnforcesNetworkPolicy && !e.policy.AllowUnenforcedCNI {
		rec.Phase = api.PhaseBlockedByGuard
		rec.GuardReason = fmt.Sprintf("fail-loud CNI guard: %s (install Cilium/Calico or set allowUnenforcedCNI=true)", cniCap.Detail)
		rec.ContainmentMillis = e.now().Sub(start).Milliseconds()
		if e.triageHook != nil {
			rec.TriageSummary = e.triageHook(rec)
		}
		e.recordGuardBlock(ctx, rec)
		return rec, nil
	}

	// 4. Identify Service selector labels to detach so live traffic drains cleanly
	// and the owning Deployment spawns a healthy replacement pod.
	svcs, err := e.client.ListServices(ctx, pod.Namespace)
	if err != nil {
		return api.ContainmentRecord{}, fmt.Errorf("list services in %s: %w", pod.Namespace, err)
	}
	detached := findMatchingSelectorLabels(pod.Labels, svcs)
	rec.Snapshot.DetachedSelectors = cloneMap(detached)

	// 5. Build updated Pod labels & rollback annotations.
	newLabels := cloneMap(pod.Labels)
	for k := range detached {
		delete(newLabels, k)
	}
	newLabels[api.LabelQuarantined] = "true"
	newLabels[api.LabelIncidentID] = incidentID

	newAnnotations := cloneMap(pod.Annotations)
	origJSON, err := json.Marshal(rec.Snapshot.OriginalLabels)
	if err != nil {
		return api.ContainmentRecord{}, fmt.Errorf("marshal original pod labels: %w", err)
	}
	detachedJSON, err := json.Marshal(rec.Snapshot.DetachedSelectors)
	if err != nil {
		return api.ContainmentRecord{}, fmt.Errorf("marshal detached selectors: %w", err)
	}
	newAnnotations[api.AnnotationOrigLabels] = string(origJSON)
	newAnnotations[api.AnnotationDetachedKey] = string(detachedJSON)

	// 6. Create Deny-All policy targeting this exact incident/pod BEFORE or
	// alongside label update so egress/ingress is locked down immediately.
	// Prefer CiliumNetworkPolicy on Cilium clusters to cut already-established TCP flows.
	netPolName := fmt.Sprintf("cloudleaf-quarantine-%s", incidentID)
	netPol := api.NetworkPolicySpec{
		Name:      netPolName,
		Namespace: pod.Namespace,
		PodSelector: map[string]string{
			api.LabelQuarantined: "true",
			api.LabelIncidentID:  incidentID,
		},
		DenyIngress: true,
		DenyEgress:  true,
		Labels: map[string]string{
			api.LabelManagedTrap: "quarantine",
			api.LabelIncidentID:  incidentID,
		},
	}

	// 6b. Pre-flight formal invariant verification (inspired by OpenShell's Cedar/SMT
	// check): prove IMDS isolation, Cilium entity-all deny, and zero sibling blast
	// radius before the policy touches the Kubernetes API.
	nsPods, _ := e.client.ListPods(ctx, pod.Namespace)
	proof := policyverify.VerifySpec(netPol, cniCap.Kind == api.CNICilium, policyverify.TargetContext{
		TargetPodName: pod.Name,
		Namespace:     pod.Namespace,
		IncidentID:    incidentID,
		Pods:          nsPods,
	})
	if !proof.Verified {
		return api.ContainmentRecord{}, fmt.Errorf("pre-flight policy verification failed: %v", proof.Counterexamples)
	}

	policyKind := "NetworkPolicy"
	if cniCap.Kind == api.CNICilium {
		policyKind = "CiliumNetworkPolicy"
		if err := e.client.CreateOrUpdateCiliumNetworkPolicy(ctx, netPol); err != nil {
			return api.ContainmentRecord{}, fmt.Errorf("create quarantine CiliumNetworkPolicy: %w", err)
		}
	} else {
		if err := e.client.CreateOrUpdateNetworkPolicy(ctx, netPol); err != nil {
			return api.ContainmentRecord{}, fmt.Errorf("create quarantine NetworkPolicy: %w", err)
		}
	}

	if err := e.client.UpdatePodMetadata(ctx, pod.Namespace, pod.Name, newLabels, newAnnotations); err != nil {
		// Roll back orphaned policy using detached context so client cancellation cannot strand it.
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if policyKind == "CiliumNetworkPolicy" {
			_ = e.client.DeleteCiliumNetworkPolicy(rbCtx, pod.Namespace, netPolName)
		} else {
			_ = e.client.DeleteNetworkPolicy(rbCtx, pod.Namespace, netPolName)
		}
		return api.ContainmentRecord{}, fmt.Errorf("mutate pod labels for quarantine: %w", err)
	}

	rec.Phase = api.PhaseQuarantined
	rec.NetworkPolicyName = netPolName
	rec.PolicyKind = policyKind
	rec.ContainedAt = e.now().UTC()
	rec.ContainmentMillis = e.now().Sub(start).Milliseconds()
	if e.triageHook != nil {
		rec.TriageSummary = e.triageHook(rec)
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.client.SaveContainmentRecord(saveCtx, rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// Undo 100% reverses a Quarantine action: deletes the Deny-All NetworkPolicy,
// restores the exact original Pod labels (if the pod still exists), strips Cloudleaf
// quarantine metadata, and marks the ContainmentRecord as Restored.
func (e *Engine) Undo(ctx context.Context, incidentID, actor string) (api.ContainmentRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	rec, err := e.client.GetContainmentRecord(ctx, incidentID)
	if err != nil {
		return api.ContainmentRecord{}, fmt.Errorf("lookup containment record %s: %w", incidentID, err)
	}
	if rec.Phase != api.PhaseQuarantined {
		return rec, fmt.Errorf("incident %s is in phase %s (not Quarantined)", incidentID, rec.Phase)
	}

	pod, err := e.client.GetPod(ctx, rec.Namespace, rec.PodName)
	if err != nil {
		if !errors.Is(err, k8s.ErrNotFound) {
			return rec, fmt.Errorf("fetch quarantined pod %s/%s: %w", rec.Namespace, rec.PodName, err)
		}
		// Pod was already deleted (e.g., evicted/terminated); still clean up NetworkPolicy below.
	} else {
		// Restore original labels verbatim.
		restoredLabels := cloneMap(rec.Snapshot.OriginalLabels)
		restoredAnnotations := cloneMap(pod.Annotations)
		delete(restoredAnnotations, api.AnnotationOrigLabels)
		delete(restoredAnnotations, api.AnnotationDetachedKey)

		if err := e.client.UpdatePodMetadata(ctx, rec.Namespace, rec.PodName, restoredLabels, restoredAnnotations); err != nil && !errors.Is(err, k8s.ErrNotFound) {
			return rec, fmt.Errorf("restore pod metadata: %w", err)
		}
	}

	if rec.NetworkPolicyName != "" {
		if rec.PolicyKind == "CiliumNetworkPolicy" {
			if err := e.client.DeleteCiliumNetworkPolicy(ctx, rec.Namespace, rec.NetworkPolicyName); err != nil {
				return rec, fmt.Errorf("delete quarantine CiliumNetworkPolicy: %w", err)
			}
		} else {
			if err := e.client.DeleteNetworkPolicy(ctx, rec.Namespace, rec.NetworkPolicyName); err != nil {
				return rec, fmt.Errorf("delete quarantine NetworkPolicy: %w", err)
			}
		}
	}

	now := e.now().UTC()
	rec.Phase = api.PhaseRestored
	rec.RestoredAt = &now
	if actor == "" {
		actor = "operator-cli"
	}
	rec.RestoredBy = actor
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.client.SaveContainmentRecord(saveCtx, rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func (e *Engine) resolvePod(ctx context.Context, ev api.TriggerEvent) (api.PodRef, error) {
	if ev.SourceNS != "" && ev.SourcePod != "" {
		return e.client.GetPod(ctx, ev.SourceNS, ev.SourcePod)
	}
	if ev.SourceIP != "" {
		return e.client.FindPodByIP(ctx, ev.SourceIP)
	}
	return api.PodRef{}, fmt.Errorf("trigger event missing both sourcePod/namespace and sourceIP")
}

func (e *Engine) checkProtected(pod api.PodRef) string {
	// 1. Unconditional operator self-pod protection.
	if pod.Labels[api.LabelOperatorRole] == api.OperatorRoleValue {
		return "pod carries protected operator role label"
	}
	opPod := os.Getenv("POD_NAME")
	opNS := os.Getenv("POD_NAMESPACE")
	if opPod != "" && opNS != "" && pod.Name == opPod && pod.Namespace == opNS {
		return "pod is the active Cloudleaf operator self-pod"
	}

	// 2. Built-in system namespaces and policy ProtectedNamespaces.
	for _, ns := range builtinProtectedNamespaces {
		if pod.Namespace == ns {
			return fmt.Sprintf("namespace %q is a built-in protected system namespace", ns)
		}
	}
	for _, ns := range e.policy.ProtectedNamespaces {
		if pod.Namespace == ns {
			return fmt.Sprintf("namespace %q is protected by DeceptionPolicy", ns)
		}
	}

	// 3. Enforce TargetNamespaces allowlist when configured.
	if len(e.policy.TargetNamespaces) > 0 {
		targeted := false
		for _, ns := range e.policy.TargetNamespaces {
			if pod.Namespace == ns {
				targeted = true
				break
			}
		}
		if !targeted {
			return fmt.Sprintf("namespace %q is outside policy targetNamespaces", pod.Namespace)
		}
	}

	// 4. Allowlisted pod labels.
	for k, v := range e.policy.AllowlistedPodLabels {
		if pod.Labels[k] == v {
			return fmt.Sprintf("pod carries allowlisted label %s=%s", k, v)
		}
	}
	return ""
}

func isActivePod(p api.PodRef) bool {
	return p.Phase != "Succeeded" && p.Phase != "Failed"
}

func (e *Engine) checkCircuitBreaker(ctx context.Context, ns string) (string, error) {
	nsPods, err := e.client.ListPods(ctx, ns)
	if err != nil {
		return "", err
	}
	quarantinedInNS := 0
	for _, p := range nsPods {
		if !isActivePod(p) {
			continue
		}
		if p.Labels[api.LabelQuarantined] == "true" {
			quarantinedInNS++
		}
	}
	if e.policy.MaxQuarantinedPerNamespace > 0 && quarantinedInNS >= e.policy.MaxQuarantinedPerNamespace {
		return fmt.Sprintf("circuit breaker: namespace %q already has %d/%d quarantined pods",
			ns, quarantinedInNS, e.policy.MaxQuarantinedPerNamespace), nil
	}

	if e.policy.MaxClusterQuarantinePercent > 0 && e.policy.MaxClusterQuarantinePercent < 100 {
		allPods, err := e.client.ListPods(ctx, "")
		if err != nil {
			return "", err
		}
		activeTotal := 0
		quarantinedTotal := 0
		for _, p := range allPods {
			if !isActivePod(p) {
				continue
			}
			activeTotal++
			if p.Labels[api.LabelQuarantined] == "true" {
				quarantinedTotal++
			}
		}
		if activeTotal > 0 && (quarantinedTotal+1)*100 > e.policy.MaxClusterQuarantinePercent*activeTotal {
			projectedPct := ((quarantinedTotal + 1) * 100) / activeTotal
			return fmt.Sprintf("circuit breaker: projected cluster quarantine ratio %d/%d (%d%%) exceeds %d%% cap",
				quarantinedTotal+1, activeTotal, projectedPct, e.policy.MaxClusterQuarantinePercent), nil
		}
	}
	return "", nil
}

func (e *Engine) recordGuardBlock(ctx context.Context, rec api.ContainmentRecord) {
	now := e.now()
	if e.guardCooldown > 0 {
		cacheKey := rec.Namespace + "/" + rec.PodName + "|" + rec.GuardReason
		if last, ok := e.guardCache[cacheKey]; ok && now.Sub(last) < e.guardCooldown {
			return
		}
		if len(e.guardCache) >= maxGuardCacheEntries {
			for k, ts := range e.guardCache {
				if now.Sub(ts) >= e.guardCooldown {
					delete(e.guardCache, k)
				}
			}
			if len(e.guardCache) >= maxGuardCacheEntries {
				var oldestKey string
				var oldestTS time.Time
				for k, ts := range e.guardCache {
					if oldestKey == "" || ts.Before(oldestTS) {
						oldestKey = k
						oldestTS = ts
					}
				}
				if oldestKey != "" {
					delete(e.guardCache, oldestKey)
				}
			}
		}
		e.guardCache[cacheKey] = now
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = e.client.SaveContainmentRecord(saveCtx, rec)
}

func findMatchingSelectorLabels(podLabels map[string]string, svcs []api.RawServiceInfo) map[string]string {
	detached := map[string]string{}
	for _, svc := range svcs {
		if len(svc.Selector) == 0 {
			continue
		}
		matches := true
		for k, v := range svc.Selector {
			if podLabels[k] != v {
				matches = false
				break
			}
		}
		if matches {
			for k, v := range svc.Selector {
				detached[k] = v
			}
		}
	}
	return detached
}

func newIncidentID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "inc-" + hex.EncodeToString(b)
}

func cloneMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
