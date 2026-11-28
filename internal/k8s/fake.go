package k8s

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

// FakeCluster is a thread-safe in-memory Kubernetes cluster used for fast,
// deterministic unit tests and the self-contained `cloudleaf demo`.
// It also simulates Deployment ReplicaSet replacement when a pod's Service
// selector label is detached during quarantine.
type FakeCluster struct {
	mu                sync.RWMutex
	pods              map[string]api.PodRef            // key: ns/name
	services          map[string]api.RawServiceInfo    // key: ns/name
	netPolicies       map[string]api.NetworkPolicySpec // key: ns/name
	ciliumPolicies    map[string]api.NetworkPolicySpec // key: ns/name
	records           map[string]api.ContainmentRecord // key: incidentID
	secretNames       map[string][]string
	secretVals        map[string]string
	extraSAs          map[string][]string // key: ns -> SA names
	workloads         []api.RawWorkloadInfo
	nextReplica       int
	TetragonInstalled bool
	CNI               api.CNICapability
	serviceAccounts   map[string]api.TrapSpec      // key: ns/name
	honeytokenSecrets map[string]map[string]string // key: ns/name -> data
	tracingPolicies   map[string]api.TrapSpec      // key: name
	trapSets          map[string]api.TrapSet       // key: ns/name
}

// NewFakeCluster creates an empty in-memory cluster (defaults to Calico-enforcing CNI).
func NewFakeCluster() *FakeCluster {
	return &FakeCluster{
		pods:           make(map[string]api.PodRef),
		services:       make(map[string]api.RawServiceInfo),
		netPolicies:    make(map[string]api.NetworkPolicySpec),
		ciliumPolicies: make(map[string]api.NetworkPolicySpec),
		records:        make(map[string]api.ContainmentRecord),
		secretNames:    make(map[string][]string),
		secretVals:     make(map[string]string),
		extraSAs:       make(map[string][]string),
		nextReplica:    1,
		CNI: api.CNICapability{
			Kind:                  api.CNICalico,
			EnforcesNetworkPolicy: true,
			DropsEstablishedFlows: false,
			Detail:                "FakeCluster default Calico CNI",
		},
		serviceAccounts:   make(map[string]api.TrapSpec),
		honeytokenSecrets: make(map[string]map[string]string),
		tracingPolicies:   make(map[string]api.TrapSpec),
		trapSets:          make(map[string]api.TrapSet),
	}
}

func key(ns, name string) string { return ns + "/" + name }

func (f *FakeCluster) AddPod(p api.PodRef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p.Labels = cloneMap(p.Labels)
	p.Annotations = cloneMap(p.Annotations)
	if p.Phase == "" {
		p.Phase = "Running"
	}
	f.pods[key(p.Namespace, p.Name)] = p
}

func (f *FakeCluster) AddService(s api.RawServiceInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s.Selector = cloneMap(s.Selector)
	s.Annotations = cloneMap(s.Annotations)
	f.services[key(s.Namespace, s.Name)] = s
}

func (f *FakeCluster) AddWorkload(w api.RawWorkloadInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.workloads = append(f.workloads, w)
}

func (f *FakeCluster) AddSecret(ns, name, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secretNames[ns] = append(f.secretNames[ns], name)
	f.secretVals[key(ns, name)] = value
}

func (f *FakeCluster) AddServiceAccount(ns, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extraSAs[ns] = append(f.extraSAs[ns], name)
}

// HealthyEndpoints returns all running pods matching a Service's selector.
func (f *FakeCluster) HealthyEndpoints(ns, svcName string) []api.PodRef {
	f.mu.RLock()
	defer f.mu.RUnlock()
	svc, ok := f.services[key(ns, svcName)]
	if !ok {
		return nil
	}
	var out []api.PodRef
	for _, p := range f.pods {
		if p.Namespace != ns {
			continue
		}
		if matchesSelector(p.Labels, svc.Selector) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func matchesSelector(labels, selector map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func (f *FakeCluster) ListPods(_ context.Context, namespace string) ([]api.PodRef, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]api.PodRef, 0, len(f.pods))
	for _, p := range f.pods {
		if namespace != "" && p.Namespace != namespace {
			continue
		}
		cp := p
		cp.Labels = cloneMap(p.Labels)
		cp.Annotations = cloneMap(p.Annotations)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *FakeCluster) GetPod(_ context.Context, namespace, name string) (api.PodRef, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.pods[key(namespace, name)]
	if !ok {
		return api.PodRef{}, ErrNotFound
	}
	cp := p
	cp.Labels = cloneMap(p.Labels)
	cp.Annotations = cloneMap(p.Annotations)
	return cp, nil
}

func (f *FakeCluster) FindPodByIP(_ context.Context, ip string) (api.PodRef, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return api.PodRef{}, fmt.Errorf("invalid pod IP %q", ip)
	}
	canonicalIP := parsed.String()

	f.mu.RLock()
	defer f.mu.RUnlock()
	var matches []api.PodRef
	for _, p := range f.pods {
		if !isActivePod(p) {
			continue
		}
		podIP := net.ParseIP(strings.TrimSpace(p.IP))
		if podIP == nil || !podIP.Equal(parsed) {
			continue
		}
		if p.HostNetwork {
			return api.PodRef{}, fmt.Errorf("refusing IP attribution for hostNetwork pod %s/%s (%s)", p.Namespace, p.Name, canonicalIP)
		}
		cp := p
		cp.Labels = cloneMap(p.Labels)
		cp.Annotations = cloneMap(p.Annotations)
		matches = append(matches, cp)
	}
	if len(matches) == 0 {
		return api.PodRef{}, ErrNotFound
	}
	if len(matches) > 1 {
		return api.PodRef{}, fmt.Errorf("ambiguous pod IP %s matched %d active pods", canonicalIP, len(matches))
	}
	return matches[0], nil
}

func (f *FakeCluster) UpdatePodMetadata(_ context.Context, namespace, name string, labels, annotations map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := key(namespace, name)
	p, ok := f.pods[k]
	if !ok {
		return ErrNotFound
	}
	wasApp := p.Labels["app"]
	p.Labels = cloneMap(labels)
	p.Annotations = cloneMap(annotations)
	f.pods[k] = p

	// Simulate Kubernetes Deployment controller spawning a clean replacement pod
	// when a managed pod is detached from its app selector.
	if p.OwnerKind == "Deployment" && wasApp != "" && p.Labels["app"] == "" {
		replacementName := fmt.Sprintf("%s-clean-%d", p.OwnerName, f.nextReplica)
		f.nextReplica++
		f.pods[key(namespace, replacementName)] = api.PodRef{
			Name:           replacementName,
			Namespace:      namespace,
			IP:             fmt.Sprintf("10.244.0.%d", 100+f.nextReplica),
			ServiceAccount: p.ServiceAccount,
			OwnerKind:      p.OwnerKind,
			OwnerName:      p.OwnerName,
			Labels:         map[string]string{"app": wasApp, "tier": "workload"},
			Annotations:    map[string]string{},
			Phase:          "Running",
		}
	}
	return nil
}

func (f *FakeCluster) ListServices(_ context.Context, namespace string) ([]api.RawServiceInfo, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []api.RawServiceInfo
	for _, s := range f.services {
		if namespace != "" && s.Namespace != namespace {
			continue
		}
		cp := s
		cp.Ports = append([]int(nil), s.Ports...)
		cp.Selector = cloneMap(s.Selector)
		cp.Annotations = cloneMap(s.Annotations)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *FakeCluster) CreateOrUpdateNetworkPolicy(_ context.Context, policy api.NetworkPolicySpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := policy
	cp.PodSelector = cloneMap(policy.PodSelector)
	cp.Labels = cloneMap(policy.Labels)
	f.netPolicies[key(policy.Namespace, policy.Name)] = cp
	return nil
}

func (f *FakeCluster) DeleteNetworkPolicy(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.netPolicies, key(namespace, name))
	return nil
}

func (f *FakeCluster) CreateOrUpdateCiliumNetworkPolicy(_ context.Context, policy api.NetworkPolicySpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := policy
	cp.PodSelector = cloneMap(policy.PodSelector)
	cp.Labels = cloneMap(policy.Labels)
	f.ciliumPolicies[key(policy.Namespace, policy.Name)] = cp
	return nil
}

func (f *FakeCluster) DeleteCiliumNetworkPolicy(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ciliumPolicies, key(namespace, name))
	return nil
}

func (f *FakeCluster) ListCiliumNetworkPolicies(namespace string) []api.NetworkPolicySpec {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []api.NetworkPolicySpec
	for _, np := range f.ciliumPolicies {
		if namespace != "" && np.Namespace != namespace {
			continue
		}
		out = append(out, np)
	}
	return out
}

func (f *FakeCluster) DetectCNI(_ context.Context) (api.CNICapability, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.CNI, nil
}

func (f *FakeCluster) ListNetworkPolicies(_ context.Context, namespace string) ([]api.NetworkPolicySpec, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []api.NetworkPolicySpec
	for _, np := range f.netPolicies {
		if namespace != "" && np.Namespace != namespace {
			continue
		}
		out = append(out, np)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *FakeCluster) SnapshotInventory(_ context.Context, namespaces []string) (api.RawClusterInventory, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	nsSet := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		nsSet[ns] = true
	}
	inv := api.RawClusterInventory{
		Namespaces:      append([]string(nil), namespaces...),
		SecretNames:     make(map[string][]string),
		SecretValues:    cloneMap(f.secretVals),
		ServiceAccounts: make(map[string][]string),
	}
	for _, s := range f.services {
		if len(nsSet) == 0 || nsSet[s.Namespace] {
			inv.Services = append(inv.Services, s)
		}
	}
	for _, w := range f.workloads {
		if len(nsSet) == 0 || nsSet[w.Namespace] {
			inv.Workloads = append(inv.Workloads, w)
		}
	}
	for ns, names := range f.secretNames {
		if len(nsSet) == 0 || nsSet[ns] {
			inv.SecretNames[ns] = append([]string(nil), names...)
		}
	}

	saByNS := make(map[string]map[string]bool)
	addSA := func(ns, name string) {
		if name == "" {
			return
		}
		if len(nsSet) > 0 && !nsSet[ns] {
			return
		}
		if saByNS[ns] == nil {
			saByNS[ns] = make(map[string]bool)
		}
		saByNS[ns][name] = true
	}
	for ns, names := range f.extraSAs {
		for _, n := range names {
			addSA(ns, n)
		}
	}
	for _, p := range f.pods {
		addSA(p.Namespace, p.ServiceAccount)
	}
	for _, t := range f.serviceAccounts {
		addSA(t.Namespace, t.Name)
	}
	for ns, set := range saByNS {
		list := make([]string, 0, len(set))
		for n := range set {
			list = append(list, n)
		}
		sort.Strings(list)
		inv.ServiceAccounts[ns] = list
	}

	return inv, nil
}

func (f *FakeCluster) SaveContainmentRecord(_ context.Context, rec api.ContainmentRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[rec.IncidentID] = cloneContainmentRecord(rec)
	return nil
}

func (f *FakeCluster) GetContainmentRecord(_ context.Context, incidentID string) (api.ContainmentRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, ok := f.records[incidentID]
	if !ok {
		return api.ContainmentRecord{}, ErrNotFound
	}
	return cloneContainmentRecord(rec), nil
}

func (f *FakeCluster) ListContainmentRecords(_ context.Context) ([]api.ContainmentRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]api.ContainmentRecord, 0, len(f.records))
	for _, rec := range f.records {
		out = append(out, cloneContainmentRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TriggeredAt.Before(out[j].TriggeredAt) })
	return out, nil
}

func (f *FakeCluster) ApplyDecoyService(_ context.Context, trap api.TrapSpec, target api.DecoyServiceTarget) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := key(trap.Namespace, trap.Name)
	if existing, exists := f.services[k]; exists && existing.Annotations["cloudleaf.io/decoy-service"] != "true" {
		return fmt.Errorf("refusing to overwrite unmanaged existing service %s", k)
	}
	port := trap.DecoyPort
	if port == 0 {
		port = 8443
	}
	targetPort := target.TargetPort
	if targetPort == 0 {
		targetPort = 8443
	}
	opNS := target.OperatorNamespace
	if opNS == "" {
		opNS = "cloudleaf-system"
	}
	opSvc := target.OperatorServiceName
	if opSvc == "" {
		opSvc = "cloudleaf-operator"
	}
	ann := cloneMap(trap.Annotations)
	ann["prometheus.io/scrape"] = "false"
	ann["cloudleaf.io/decoy-service"] = "true"
	ann["cloudleaf.io/trap-id"] = trap.ID

	svc := api.RawServiceInfo{
		Namespace:   trap.Namespace,
		Name:        trap.Name,
		Ports:       []int{port},
		TargetPort:  targetPort,
		Annotations: ann,
	}
	if opNS != trap.Namespace {
		svc.Type = "ExternalName"
		svc.ExternalName = fmt.Sprintf("%s.%s.svc.cluster.local", opSvc, opNS)
		svc.Selector = nil
	} else {
		sel := cloneMap(target.OperatorSelector)
		if len(sel) == 0 {
			sel = map[string]string{"app": "cloudleaf-operator"}
		}
		svc.Type = "ClusterIP"
		svc.Selector = sel
	}
	f.services[k] = svc
	return nil
}

func (f *FakeCluster) ApplyCanaryServiceAccount(_ context.Context, trap api.TrapSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serviceAccounts[key(trap.Namespace, trap.Name)] = trap
	return nil
}

func (f *FakeCluster) ApplyHoneytokenSecret(_ context.Context, trap api.TrapSpec, data map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.honeytokenSecrets[key(trap.Namespace, trap.Name)] = cloneMap(data)
	return nil
}

func (f *FakeCluster) ApplyTetragonTracingPolicy(_ context.Context, trap api.TrapSpec) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.TetragonInstalled {
		return false, nil
	}
	policyName := "cloudleaf-trap-" + trap.Namespace + "-" + trap.Name
	f.tracingPolicies[policyName] = trap
	return true, nil
}

func (f *FakeCluster) SaveTrapSet(_ context.Context, ts api.TrapSet, namespace string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trapSets[key(namespace, ts.Name)] = ts
	return nil
}

func (f *FakeCluster) DeleteService(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.services, key(namespace, name))
	return nil
}

func (f *FakeCluster) DeleteServiceAccount(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.serviceAccounts, key(namespace, name))
	return nil
}

func (f *FakeCluster) DeleteSecret(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.honeytokenSecrets, key(namespace, name))
	return nil
}

func (f *FakeCluster) DeleteTracingPolicy(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tracingPolicies, name)
	return nil
}

// Inspection helpers for tests.
func (f *FakeCluster) GetService(ns, name string) (api.RawServiceInfo, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s, ok := f.services[key(ns, name)]
	if !ok {
		return api.RawServiceInfo{}, false
	}
	cp := s
	cp.Ports = append([]int(nil), s.Ports...)
	cp.Selector = cloneMap(s.Selector)
	cp.Annotations = cloneMap(s.Annotations)
	return cp, true
}

func (f *FakeCluster) GetTrapSet(ns, name string) (api.TrapSet, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ts, ok := f.trapSets[key(ns, name)]
	return ts, ok
}

func (f *FakeCluster) GetHoneytokenSecret(ns, name string) (map[string]string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	data, ok := f.honeytokenSecrets[key(ns, name)]
	if !ok {
		return nil, false
	}
	return cloneMap(data), true
}

func (f *FakeCluster) ServiceAccountCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.serviceAccounts)
}

func (f *FakeCluster) HoneytokenSecretCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.honeytokenSecrets)
}

func (f *FakeCluster) TracingPolicyCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.tracingPolicies)
}

func (f *FakeCluster) TrapSetCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.trapSets)
}
