package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/goceylan/cloudleaf-k8s/internal/api"
)

// ErrNotFound is returned when a requested Kubernetes resource does not exist.
var ErrNotFound = errors.New("k8s resource not found")

// ErrForbidden is returned when the Kubernetes API denies access (HTTP 403).
var ErrForbidden = errors.New("k8s resource forbidden")

const (
	maxCachedRecords = 1024
	maxListPages     = 100
)

var (
	dns1123LabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dns1123SubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?)*$`)
)

type apiStatusError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *apiStatusError) Error() string {
	return fmt.Sprintf("k8s %s %s failed (%d): %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func (e *apiStatusError) Unwrap() error {
	switch e.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusForbidden:
		return ErrForbidden
	default:
		return nil
	}
}

func isStatusCode(err error, code int) bool {
	var se *apiStatusError
	return errors.As(err, &se) && se.StatusCode == code
}

func validateDNS1123Label(val, field string) error {
	if val == "" || len(val) > 63 || !dns1123LabelRe.MatchString(val) {
		return fmt.Errorf("invalid %s %q: must be an RFC-1123 DNS label", field, val)
	}
	return nil
}

func validateDNS1123Subdomain(val, field string) error {
	if val == "" || len(val) > 253 || !dns1123SubdomainRe.MatchString(val) {
		return fmt.Errorf("invalid %s %q: must be an RFC-1123 DNS subdomain", field, val)
	}
	return nil
}

// ClusterClient abstracts Kubernetes API operations so the operator, planner, and
// containment engine work identically against a live cluster (REST API) or FakeCluster.
type ClusterClient interface {
	ListPods(ctx context.Context, namespace string) ([]api.PodRef, error)
	GetPod(ctx context.Context, namespace, name string) (api.PodRef, error)
	FindPodByIP(ctx context.Context, ip string) (api.PodRef, error)
	UpdatePodMetadata(ctx context.Context, namespace, name string, labels, annotations map[string]string) error
	ListServices(ctx context.Context, namespace string) ([]api.RawServiceInfo, error)
	CreateOrUpdateNetworkPolicy(ctx context.Context, policy api.NetworkPolicySpec) error
	DeleteNetworkPolicy(ctx context.Context, namespace, name string) error
	ListNetworkPolicies(ctx context.Context, namespace string) ([]api.NetworkPolicySpec, error)
	CreateOrUpdateCiliumNetworkPolicy(ctx context.Context, policy api.NetworkPolicySpec) error
	DeleteCiliumNetworkPolicy(ctx context.Context, namespace, name string) error
	DetectCNI(ctx context.Context) (api.CNICapability, error)
	SnapshotInventory(ctx context.Context, namespaces []string) (api.RawClusterInventory, error)
	SaveContainmentRecord(ctx context.Context, rec api.ContainmentRecord) error
	GetContainmentRecord(ctx context.Context, incidentID string) (api.ContainmentRecord, error)
	ListContainmentRecords(ctx context.Context) ([]api.ContainmentRecord, error)

	// Trap materialization and rollback operations used by `cloudleaf apply`.
	ApplyDecoyService(ctx context.Context, trap api.TrapSpec, target api.DecoyServiceTarget) error
	ApplyCanaryServiceAccount(ctx context.Context, trap api.TrapSpec) error
	ApplyHoneytokenSecret(ctx context.Context, trap api.TrapSpec, data map[string]string) error
	ApplyTetragonTracingPolicy(ctx context.Context, trap api.TrapSpec) (applied bool, err error)
	SaveTrapSet(ctx context.Context, ts api.TrapSet, namespace string) error
	DeleteService(ctx context.Context, namespace, name string) error
	DeleteServiceAccount(ctx context.Context, namespace, name string) error
	DeleteSecret(ctx context.Context, namespace, name string) error
	DeleteTracingPolicy(ctx context.Context, name string) error
}

// RESTClient is a zero-dependency Kubernetes API client supporting both in-cluster
// ServiceAccount auth and local API proxy (`kubectl proxy` / CLOUDLEAF_KUBE_API).
type RESTClient struct {
	baseURL     string
	bearer      string
	httpClient  *http.Client
	recordsMu   sync.RWMutex
	records     map[string]api.ContainmentRecord // bounded fallback cache when CRD is not yet installed
	recordOrder []string
}

// NewInClusterClient configures a RESTClient from standard Kubernetes downward files.
func NewInClusterClient() (*RESTClient, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("in-cluster env vars KUBERNETES_SERVICE_HOST/PORT not set")
	}
	tokenBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("invalid serviceaccount CA certificate")
	}
	return &RESTClient{
		baseURL: fmt.Sprintf("https://%s:%s", host, port),
		bearer:  strings.TrimSpace(string(tokenBytes)),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		},
		records: make(map[string]api.ContainmentRecord),
	}, nil
}

// NewProxyClient connects to a local Kubernetes API endpoint (e.g., http://127.0.0.1:8001
// from `kubectl proxy`) with optional bearer token.
func NewProxyClient(baseURL, bearer string) *RESTClient {
	return &RESTClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		bearer:  bearer,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		records: make(map[string]api.ContainmentRecord),
	}
}

func (c *RESTClient) doJSON(ctx context.Context, method, reqPath, contentType string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+reqPath, r)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 512 {
			msg = msg[:512] + "..."
		}
		return &apiStatusError{
			StatusCode: resp.StatusCode,
			Method:     method,
			Path:       reqPath,
			Body:       msg,
		}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

type k8sPodList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []k8sPod `json:"items"`
}

type k8sPod struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccountName string `json:"serviceAccountName"`
		HostNetwork        bool   `json:"hostNetwork"`
	} `json:"spec"`
	Status struct {
		PodIP string `json:"podIP"`
		Phase string `json:"phase"`
	} `json:"status"`
}

func toPodRef(p k8sPod) api.PodRef {
	ref := api.PodRef{
		Name:           p.Metadata.Name,
		Namespace:      p.Metadata.Namespace,
		IP:             p.Status.PodIP,
		HostNetwork:    p.Spec.HostNetwork,
		ServiceAccount: p.Spec.ServiceAccountName,
		Labels:         cloneMap(p.Metadata.Labels),
		Annotations:    cloneMap(p.Metadata.Annotations),
		Phase:          p.Status.Phase,
	}
	if len(p.Metadata.OwnerReferences) > 0 {
		ref.OwnerKind = p.Metadata.OwnerReferences[0].Kind
		ref.OwnerName = p.Metadata.OwnerReferences[0].Name
	}
	return ref
}

func isActivePod(p api.PodRef) bool {
	return p.Phase != "Succeeded" && p.Phase != "Failed"
}

func (c *RESTClient) ListPods(ctx context.Context, namespace string) ([]api.PodRef, error) {
	basePath := "/api/v1/pods"
	if namespace != "" {
		if err := validateDNS1123Label(namespace, "namespace"); err != nil {
			return nil, err
		}
		basePath = fmt.Sprintf("/api/v1/namespaces/%s/pods", url.PathEscape(namespace))
	}
	return c.listPodsWithQuery(ctx, basePath, "")
}

func (c *RESTClient) listPodsWithQuery(ctx context.Context, basePath, extraQuery string) ([]api.PodRef, error) {
	var out []api.PodRef
	cont := ""
	for page := 0; page < maxListPages; page++ {
		q := url.Values{}
		if extraQuery != "" {
			q.Set("fieldSelector", extraQuery)
		}
		if cont != "" {
			q.Set("continue", cont)
		}
		reqPath := basePath
		if encoded := q.Encode(); encoded != "" {
			reqPath += "?" + encoded
		}
		var list k8sPodList
		if err := c.doJSON(ctx, http.MethodGet, reqPath, "", nil, &list); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			out = append(out, toPodRef(item))
		}
		if list.Metadata.Continue == "" {
			break
		}
		cont = list.Metadata.Continue
	}
	return out, nil
}

func (c *RESTClient) GetPod(ctx context.Context, namespace, name string) (api.PodRef, error) {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return api.PodRef{}, err
	}
	if err := validateDNS1123Subdomain(name, "pod name"); err != nil {
		return api.PodRef{}, err
	}
	var pod k8sPod
	reqPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name))
	if err := c.doJSON(ctx, http.MethodGet, reqPath, "", nil, &pod); err != nil {
		return api.PodRef{}, err
	}
	return toPodRef(pod), nil
}

func (c *RESTClient) FindPodByIP(ctx context.Context, ip string) (api.PodRef, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return api.PodRef{}, fmt.Errorf("invalid pod IP %q", ip)
	}
	canonicalIP := parsed.String()
	pods, err := c.listPodsWithQuery(ctx, "/api/v1/pods", "status.podIP="+canonicalIP)
	if err != nil {
		return api.PodRef{}, err
	}
	var matches []api.PodRef
	for _, p := range pods {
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
		matches = append(matches, p)
	}
	if len(matches) == 0 {
		return api.PodRef{}, ErrNotFound
	}
	if len(matches) > 1 {
		return api.PodRef{}, fmt.Errorf("ambiguous pod IP %s matched %d active pods", canonicalIP, len(matches))
	}
	return matches[0], nil
}

func (c *RESTClient) UpdatePodMetadata(ctx context.Context, namespace, name string, labels, annotations map[string]string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "pod name"); err != nil {
		return err
	}
	// Fetch current pod so deleted keys are explicitly nulled in merge patch.
	cur, err := c.GetPod(ctx, namespace, name)
	if err != nil {
		return err
	}
	labelPatch := make(map[string]any, len(labels)+len(cur.Labels))
	for k := range cur.Labels {
		if _, ok := labels[k]; !ok {
			labelPatch[k] = nil
		}
	}
	for k, v := range labels {
		labelPatch[k] = v
	}

	annPatch := make(map[string]any, len(annotations)+len(cur.Annotations))
	for k := range cur.Annotations {
		if _, ok := annotations[k]; !ok {
			annPatch[k] = nil
		}
	}
	for k, v := range annotations {
		annPatch[k] = v
	}

	patch := map[string]any{
		"metadata": map[string]any{
			"labels":      labelPatch,
			"annotations": annPatch,
		},
	}
	reqPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name))
	return c.doJSON(ctx, http.MethodPatch, reqPath, "application/merge-patch+json", patch, nil)
}

type k8sServiceList struct {
	Items []struct {
		Metadata struct {
			Name        string            `json:"name"`
			Namespace   string            `json:"namespace"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Type         string            `json:"type"`
			ExternalName string            `json:"externalName"`
			Selector     map[string]string `json:"selector"`
			Ports        []struct {
				Port       int `json:"port"`
				TargetPort any `json:"targetPort"`
			} `json:"ports"`
		} `json:"spec"`
	} `json:"items"`
}

func (c *RESTClient) ListServices(ctx context.Context, namespace string) ([]api.RawServiceInfo, error) {
	reqPath := "/api/v1/services"
	if namespace != "" {
		if err := validateDNS1123Label(namespace, "namespace"); err != nil {
			return nil, err
		}
		reqPath = fmt.Sprintf("/api/v1/namespaces/%s/services", url.PathEscape(namespace))
	}
	var list k8sServiceList
	if err := c.doJSON(ctx, http.MethodGet, reqPath, "", nil, &list); err != nil {
		return nil, err
	}
	out := make([]api.RawServiceInfo, 0, len(list.Items))
	for _, item := range list.Items {
		ports := make([]int, 0, len(item.Spec.Ports))
		targetPort := 0
		for _, p := range item.Spec.Ports {
			ports = append(ports, p.Port)
			if targetPort == 0 {
				if tp, ok := p.TargetPort.(float64); ok {
					targetPort = int(tp)
				}
			}
		}
		out = append(out, api.RawServiceInfo{
			Namespace:    item.Metadata.Namespace,
			Name:         item.Metadata.Name,
			Type:         item.Spec.Type,
			ExternalName: item.Spec.ExternalName,
			Ports:        ports,
			TargetPort:   targetPort,
			Selector:     cloneMap(item.Spec.Selector),
			Annotations:  cloneMap(item.Metadata.Annotations),
		})
	}
	return out, nil
}

func (c *RESTClient) CreateOrUpdateNetworkPolicy(ctx context.Context, policy api.NetworkPolicySpec) error {
	if err := validateDNS1123Label(policy.Namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(policy.Name, "networkPolicy name"); err != nil {
		return err
	}
	policyTypes := []string{}
	if policy.DenyIngress {
		policyTypes = append(policyTypes, "Ingress")
	}
	if policy.DenyEgress {
		policyTypes = append(policyTypes, "Egress")
	}
	labels := cloneMap(policy.Labels)
	if labels[api.LabelManagedTrap] == "" {
		labels[api.LabelManagedTrap] = "quarantine"
	}
	payload := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      policy.Name,
			"namespace": policy.Namespace,
			"labels":    labels,
		},
		"spec": map[string]any{
			"podSelector": map[string]any{
				"matchLabels": policy.PodSelector,
			},
			"policyTypes": policyTypes,
		},
	}
	collectionPath := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies", url.PathEscape(policy.Namespace))
	return c.createOrUpdateManaged(ctx, collectionPath, policy.Name, payload)
}

func (c *RESTClient) DeleteNetworkPolicy(ctx context.Context, namespace, name string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "networkPolicy name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies/%s", url.PathEscape(namespace), url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) CreateOrUpdateCiliumNetworkPolicy(ctx context.Context, policy api.NetworkPolicySpec) error {
	if err := validateDNS1123Label(policy.Namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(policy.Name, "ciliumNetworkPolicy name"); err != nil {
		return err
	}
	// Use explicit ingressDeny / egressDeny targeting entity "all" (cluster + host + world).
	// Unlike empty ingress:[] / egress:[] slices (which Cilium v2 omitempty ignores or allows
	// other cluster policies to override), explicit deny rules take absolute precedence and
	// cause the Cilium eBPF datapath to drop active established flows immediately.
	spec := map[string]any{
		"endpointSelector": map[string]any{
			"matchLabels": policy.PodSelector,
		},
		"enableDefaultDeny": map[string]bool{
			"ingress": policy.DenyIngress,
			"egress":  policy.DenyEgress,
		},
	}
	if policy.DenyIngress {
		spec["ingressDeny"] = []map[string]any{
			{"fromEntities": []string{"all"}},
		}
	}
	if policy.DenyEgress {
		spec["egressDeny"] = []map[string]any{
			{"toEntities": []string{"all"}},
		}
	}
	labels := cloneMap(policy.Labels)
	if labels[api.LabelManagedTrap] == "" {
		labels[api.LabelManagedTrap] = "quarantine"
	}
	payload := map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata": map[string]any{
			"name":      policy.Name,
			"namespace": policy.Namespace,
			"labels":    labels,
		},
		"spec": spec,
	}
	collectionPath := fmt.Sprintf("/apis/cilium.io/v2/namespaces/%s/ciliumnetworkpolicies", url.PathEscape(policy.Namespace))
	return c.createOrUpdateManaged(ctx, collectionPath, policy.Name, payload)
}

func (c *RESTClient) DeleteCiliumNetworkPolicy(ctx context.Context, namespace, name string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "ciliumNetworkPolicy name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/apis/cilium.io/v2/namespaces/%s/ciliumnetworkpolicies/%s", url.PathEscape(namespace), url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// DetectCNI probes Kubernetes API groups and kube-system pods to identify whether
// an enforcing CNI (Cilium, Calico) is active—preventing silent no-op isolation.
func (c *RESTClient) DetectCNI(ctx context.Context) (api.CNICapability, error) {
	// 1. Prefer Cilium (eBPF datapath drops established sockets immediately).
	if err := c.doJSON(ctx, http.MethodGet, "/apis/cilium.io/v2", "", nil, nil); err == nil {
		return api.CNICapability{
			Kind:                  api.CNICilium,
			EnforcesNetworkPolicy: true,
			DropsEstablishedFlows: true,
			Detail:                "Cilium eBPF CNI detected (/apis/cilium.io/v2); using CiliumNetworkPolicy for immediate active-flow cutoff",
		}, nil
	}

	// 2. Check Calico CRDs. Default iptables mode preserves established conntrack flows unless eBPF datapath is enabled.
	if err := c.doJSON(ctx, http.MethodGet, "/apis/crd.projectcalico.org/v1", "", nil, nil); err == nil {
		return api.CNICapability{
			Kind:                  api.CNICalico,
			EnforcesNetworkPolicy: true,
			DropsEstablishedFlows: false,
			Detail:                "Calico CNI detected (/apis/crd.projectcalico.org/v1); enforces NetworkPolicy (note: default iptables conntrack may preserve pre-existing flows unless Calico eBPF datapath is enabled)",
		}, nil
	}

	// 3. Fallback inspection of kube-system CNI pods to catch silent no-op CNIs like kindnet.
	pods, err := c.ListPods(ctx, "kube-system")
	if err == nil {
		for _, p := range pods {
			lower := strings.ToLower(p.Name)
			switch {
			case strings.Contains(lower, "cilium"):
				return api.CNICapability{
					Kind:                  api.CNICilium,
					EnforcesNetworkPolicy: true,
					DropsEstablishedFlows: true,
					Detail:                "Cilium pod detected in kube-system",
				}, nil
			case strings.Contains(lower, "calico"):
				return api.CNICapability{
					Kind:                  api.CNICalico,
					EnforcesNetworkPolicy: true,
					DropsEstablishedFlows: false,
					Detail:                "Calico pod detected in kube-system; enforces NetworkPolicy (default iptables conntrack may preserve pre-existing flows unless Calico eBPF datapath is enabled)",
				}, nil
			case strings.Contains(lower, "kindnet"):
				return api.CNICapability{
					Kind:                  api.CNIUnenforced,
					EnforcesNetworkPolicy: false,
					DropsEstablishedFlows: false,
					Detail:                "kindnet detected in kube-system: standard NetworkPolicies are silently ignored! Install Cilium or Calico.",
				}, nil
			}
		}
	}

	return api.CNICapability{
		Kind:                  api.CNIStandardNetPol,
		EnforcesNetworkPolicy: true,
		DropsEstablishedFlows: false,
		Detail:                "Unknown CNI; assuming standard NetworkPolicy (note: established TCP sockets may persist on legacy iptables CNIs)",
	}, nil
}

func (c *RESTClient) ListNetworkPolicies(ctx context.Context, namespace string) ([]api.NetworkPolicySpec, error) {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return nil, err
	}
	reqPath := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies", url.PathEscape(namespace))
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string            `json:"name"`
				Namespace string            `json:"namespace"`
				Labels    map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				PodSelector struct {
					MatchLabels map[string]string `json:"matchLabels"`
				} `json:"podSelector"`
				PolicyTypes []string `json:"policyTypes"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, reqPath, "", nil, &list); err != nil {
		return nil, err
	}
	out := make([]api.NetworkPolicySpec, 0, len(list.Items))
	for _, item := range list.Items {
		spec := api.NetworkPolicySpec{
			Name:        item.Metadata.Name,
			Namespace:   item.Metadata.Namespace,
			PodSelector: cloneMap(item.Spec.PodSelector.MatchLabels),
			Labels:      cloneMap(item.Metadata.Labels),
		}
		for _, t := range item.Spec.PolicyTypes {
			if t == "Ingress" {
				spec.DenyIngress = true
			}
			if t == "Egress" {
				spec.DenyEgress = true
			}
		}
		out = append(out, spec)
	}
	return out, nil
}

type k8sNameList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	} `json:"items"`
}

func (c *RESTClient) SnapshotInventory(ctx context.Context, namespaces []string) (api.RawClusterInventory, error) {
	inv := api.RawClusterInventory{
		Namespaces:      append([]string(nil), namespaces...),
		SecretNames:     make(map[string][]string),
		ServiceAccounts: make(map[string][]string),
	}
	for _, ns := range namespaces {
		if err := validateDNS1123Label(ns, "namespace"); err != nil {
			return inv, err
		}
		svcs, err := c.ListServices(ctx, ns)
		if err != nil {
			return inv, err
		}
		inv.Services = append(inv.Services, svcs...)

		pods, err := c.ListPods(ctx, ns)
		if err != nil {
			return inv, err
		}
		seen := make(map[string]bool)
		saSet := make(map[string]bool)
		for _, p := range pods {
			if p.ServiceAccount != "" {
				saSet[p.ServiceAccount] = true
			}
			name := p.OwnerName
			if name == "" {
				name = p.Name
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			inv.Workloads = append(inv.Workloads, api.RawWorkloadInfo{
				Namespace:      ns,
				Name:           name,
				Labels:         cloneMap(p.Labels),
				ServiceAccount: p.ServiceAccount,
			})
		}

		// List ServiceAccounts; degrade gracefully on 403/404 by keeping pod SA references.
		var saList k8sNameList
		saPath := fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts", url.PathEscape(ns))
		if err := c.doJSON(ctx, http.MethodGet, saPath, "", nil, &saList); err == nil {
			for _, item := range saList.Items {
				if item.Metadata.Name != "" {
					saSet[item.Metadata.Name] = true
				}
			}
		} else if !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrNotFound) {
			return inv, err
		}
		if len(saSet) > 0 {
			saNames := make([]string, 0, len(saSet))
			for n := range saSet {
				saNames = append(saNames, n)
			}
			sort.Strings(saNames)
			inv.ServiceAccounts[ns] = saNames
		}

		// List Secret metadata names only (never Secret values); degrade gracefully on 403/404.
		var secretList k8sNameList
		secPath := fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(ns))
		if err := c.doJSON(ctx, http.MethodGet, secPath, "", nil, &secretList); err == nil {
			secSet := make(map[string]bool, len(secretList.Items))
			for _, item := range secretList.Items {
				if item.Metadata.Name != "" {
					secSet[item.Metadata.Name] = true
				}
			}
			secNames := make([]string, 0, len(secSet))
			for n := range secSet {
				secNames = append(secNames, n)
			}
			sort.Strings(secNames)
			if len(secNames) > 0 {
				inv.SecretNames[ns] = secNames
			}
		} else if !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrNotFound) {
			return inv, err
		}
	}
	return inv, nil
}

type k8sContainmentRecord struct {
	Metadata struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Spec api.ContainmentRecord `json:"spec"`
}

type k8sContainmentRecordList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []k8sContainmentRecord `json:"items"`
}

func (c *RESTClient) cacheRecord(rec api.ContainmentRecord) {
	cp := cloneContainmentRecord(rec)
	c.recordsMu.Lock()
	defer c.recordsMu.Unlock()
	if _, exists := c.records[cp.IncidentID]; !exists {
		if len(c.recordOrder) >= maxCachedRecords {
			oldest := c.recordOrder[0]
			c.recordOrder = c.recordOrder[1:]
			delete(c.records, oldest)
		}
		c.recordOrder = append(c.recordOrder, cp.IncidentID)
	}
	c.records[cp.IncidentID] = cp
}

func (c *RESTClient) getCachedRecord(incidentID string) (api.ContainmentRecord, bool) {
	c.recordsMu.RLock()
	defer c.recordsMu.RUnlock()
	rec, ok := c.records[incidentID]
	if !ok {
		return api.ContainmentRecord{}, false
	}
	return cloneContainmentRecord(rec), true
}

func (c *RESTClient) listCachedRecords() []api.ContainmentRecord {
	c.recordsMu.RLock()
	defer c.recordsMu.RUnlock()
	out := make([]api.ContainmentRecord, 0, len(c.records))
	for _, r := range c.records {
		out = append(out, cloneContainmentRecord(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TriggeredAt.Before(out[j].TriggeredAt) })
	return out
}

func (c *RESTClient) SaveContainmentRecord(ctx context.Context, rec api.ContainmentRecord) error {
	if err := validateDNS1123Label(rec.Namespace, "namespace"); err != nil {
		return err
	}
	recName := strings.ToLower(rec.IncidentID)
	if err := validateDNS1123Subdomain(recName, "incidentID"); err != nil {
		return err
	}
	c.cacheRecord(rec)

	// Attempt CRD persistence; degrade gracefully only if CRD isn't installed yet (404).
	meta := map[string]any{
		"name":      recName,
		"namespace": rec.Namespace,
		"labels": map[string]string{
			api.LabelManagedTrap: "containment-record",
		},
	}
	payload := map[string]any{
		"apiVersion": "cloudleaf.io/v1alpha1",
		"kind":       "ContainmentRecord",
		"metadata":   meta,
		"spec":       rec,
	}
	collectionPath := fmt.Sprintf("/apis/cloudleaf.io/v1alpha1/namespaces/%s/containmentrecords", url.PathEscape(rec.Namespace))
	err := c.doJSON(ctx, http.MethodPost, collectionPath, "application/json", payload, nil)
	if isStatusCode(err, http.StatusConflict) {
		itemPath := collectionPath + "/" + url.PathEscape(recName)
		patchErr := c.doJSON(ctx, http.MethodPatch, itemPath, "application/merge-patch+json", map[string]any{"spec": rec}, nil)
		if isStatusCode(patchErr, http.StatusMethodNotAllowed) || isStatusCode(patchErr, http.StatusNotImplemented) {
			var existing k8sContainmentRecord
			if getErr := c.doJSON(ctx, http.MethodGet, itemPath, "", nil, &existing); getErr != nil {
				return getErr
			}
			if existing.Metadata.ResourceVersion != "" {
				meta["resourceVersion"] = existing.Metadata.ResourceVersion
			}
			return c.doJSON(ctx, http.MethodPut, itemPath, "application/json", payload, nil)
		}
		return patchErr
	}
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) GetContainmentRecord(ctx context.Context, incidentID string) (api.ContainmentRecord, error) {
	recName := strings.ToLower(incidentID)
	if err := validateDNS1123Subdomain(recName, "incidentID"); err != nil {
		return api.ContainmentRecord{}, err
	}

	if cached, ok := c.getCachedRecord(incidentID); ok && cached.Namespace != "" {
		itemPath := fmt.Sprintf("/apis/cloudleaf.io/v1alpha1/namespaces/%s/containmentrecords/%s",
			url.PathEscape(cached.Namespace), url.PathEscape(recName))
		var crd k8sContainmentRecord
		err := c.doJSON(ctx, http.MethodGet, itemPath, "", nil, &crd)
		if err == nil {
			c.cacheRecord(crd.Spec)
			return cloneContainmentRecord(crd.Spec), nil
		}
		if !errors.Is(err, ErrNotFound) {
			return api.ContainmentRecord{}, err
		}
	}

	// Query cluster-wide CRDs; fall back to local cache only if CRD is uninstalled.
	var list k8sContainmentRecordList
	err := c.doJSON(ctx, http.MethodGet, "/apis/cloudleaf.io/v1alpha1/containmentrecords", "", nil, &list)
	if err == nil {
		for _, item := range list.Items {
			if item.Metadata.Name == recName || strings.EqualFold(item.Spec.IncidentID, incidentID) {
				c.cacheRecord(item.Spec)
				return cloneContainmentRecord(item.Spec), nil
			}
		}
		return api.ContainmentRecord{}, ErrNotFound
	}
	if errors.Is(err, ErrNotFound) {
		if cached, ok := c.getCachedRecord(incidentID); ok {
			return cached, nil
		}
		return api.ContainmentRecord{}, ErrNotFound
	}
	return api.ContainmentRecord{}, err
}

func (c *RESTClient) ListContainmentRecords(ctx context.Context) ([]api.ContainmentRecord, error) {
	var out []api.ContainmentRecord
	cont := ""
	for page := 0; page < maxListPages; page++ {
		reqPath := "/apis/cloudleaf.io/v1alpha1/containmentrecords"
		if cont != "" {
			reqPath += "?continue=" + url.QueryEscape(cont)
		}
		var list k8sContainmentRecordList
		err := c.doJSON(ctx, http.MethodGet, reqPath, "", nil, &list)
		if err != nil {
			if errors.Is(err, ErrNotFound) && page == 0 {
				return c.listCachedRecords(), nil
			}
			return nil, err
		}
		for _, item := range list.Items {
			c.cacheRecord(item.Spec)
			out = append(out, cloneContainmentRecord(item.Spec))
		}
		if list.Metadata.Continue == "" {
			break
		}
		cont = list.Metadata.Continue
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TriggeredAt.Before(out[j].TriggeredAt) })
	return out, nil
}

func (c *RESTClient) ApplyDecoyService(ctx context.Context, trap api.TrapSpec, target api.DecoyServiceTarget) error {
	if err := validateDNS1123Label(trap.Namespace, "trap namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Label(trap.Name, "trap name"); err != nil {
		return err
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
	if err := validateDNS1123Label(opNS, "operatorNamespace"); err != nil {
		return err
	}
	if err := validateDNS1123Label(opSvc, "operatorServiceName"); err != nil {
		return err
	}

	annotations := cloneMap(trap.Annotations)
	annotations["prometheus.io/scrape"] = "false"
	annotations["cloudleaf.io/decoy-service"] = "true"
	annotations["cloudleaf.io/trap-id"] = trap.ID

	var spec map[string]any
	if opNS != trap.Namespace {
		spec = map[string]any{
			"type":         "ExternalName",
			"externalName": fmt.Sprintf("%s.%s.svc.cluster.local", opSvc, opNS),
			"ports": []map[string]any{
				{
					"name":       "decoy",
					"port":       port,
					"targetPort": targetPort,
				},
			},
		}
	} else {
		selector := cloneMap(target.OperatorSelector)
		if len(selector) == 0 {
			selector = map[string]string{"app": "cloudleaf-operator"}
		}
		spec = map[string]any{
			"type":     "ClusterIP",
			"selector": selector,
			"ports": []map[string]any{
				{
					"name":       "decoy",
					"port":       port,
					"targetPort": targetPort,
				},
			},
		}
	}

	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":        trap.Name,
			"namespace":   trap.Namespace,
			"annotations": annotations,
			"labels": map[string]string{
				api.LabelManagedTrap: string(trap.Kind),
			},
		},
		"spec": spec,
	}
	collectionPath := fmt.Sprintf("/api/v1/namespaces/%s/services", url.PathEscape(trap.Namespace))
	return c.createOrUpdateManaged(ctx, collectionPath, trap.Name, payload)
}

func (c *RESTClient) ApplyCanaryServiceAccount(ctx context.Context, trap api.TrapSpec) error {
	if err := validateDNS1123Label(trap.Namespace, "trap namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Label(trap.Name, "trap name"); err != nil {
		return err
	}
	// Zero-privilege ServiceAccount: explicitly disables automount and binds no Roles.
	payload := map[string]any{
		"apiVersion":                   "v1",
		"kind":                         "ServiceAccount",
		"automountServiceAccountToken": false,
		"metadata": map[string]any{
			"name":      trap.Name,
			"namespace": trap.Namespace,
			"labels": map[string]string{
				api.LabelManagedTrap: string(api.TrapKindCanaryRBAC),
			},
			"annotations": map[string]string{
				"cloudleaf.io/trap-id":         trap.ID,
				"cloudleaf.io/zero-privileges": "true",
			},
		},
	}
	collectionPath := fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts", url.PathEscape(trap.Namespace))
	return c.createOrUpdateManaged(ctx, collectionPath, trap.Name, payload)
}

func (c *RESTClient) ApplyHoneytokenSecret(ctx context.Context, trap api.TrapSpec, data map[string]string) error {
	if err := validateDNS1123Label(trap.Namespace, "trap namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Label(trap.Name, "trap name"); err != nil {
		return err
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"type":       "Opaque",
		"metadata": map[string]any{
			"name":      trap.Name,
			"namespace": trap.Namespace,
			"labels": map[string]string{
				api.LabelManagedTrap: string(trap.Kind),
			},
			"annotations": map[string]string{
				"cloudleaf.io/trap-id":    trap.ID,
				"cloudleaf.io/honeytoken": "true",
			},
		},
		"stringData": data,
	}
	collectionPath := fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(trap.Namespace))
	return c.createOrUpdateManaged(ctx, collectionPath, trap.Name, payload)
}

func (c *RESTClient) ApplyTetragonTracingPolicy(ctx context.Context, trap api.TrapSpec) (bool, error) {
	if err := validateDNS1123Label(trap.Namespace, "trap namespace"); err != nil {
		return false, err
	}
	if err := validateDNS1123Label(trap.Name, "trap name"); err != nil {
		return false, err
	}
	policyName := "cloudleaf-trap-" + trap.Namespace + "-" + trap.Name
	dirPrefix := path.Clean(path.Dir(trap.FilePath)) + "/"
	payload := map[string]any{
		"apiVersion": "cilium.io/v1alpha1",
		"kind":       "TracingPolicy",
		"metadata": map[string]any{
			"name": policyName,
			"labels": map[string]string{
				api.LabelManagedTrap:          string(api.TrapKindFileHoneytoken),
				"cloudleaf.io/trap-namespace": trap.Namespace,
			},
		},
		"spec": map[string]any{
			"kprobes": []map[string]any{
				{
					"call":    "security_file_permission",
					"syscall": false,
					"args": []map[string]any{
						{"index": 0, "type": "file"},
						{"index": 1, "type": "int"},
					},
					"selectors": []map[string]any{
						{
							"matchArgs": []map[string]any{
								{"index": 0, "operator": "Prefix", "values": []string{dirPrefix}},
								{"index": 1, "operator": "Equal", "values": []string{"4", "6", "2", "5", "7"}},
							},
						},
					},
				},
			},
		},
	}
	err := c.createOrUpdateManaged(ctx, "/apis/cilium.io/v1alpha1/tracingpolicies", policyName, payload)
	if errors.Is(err, ErrNotFound) {
		// Tetragon CRD is not installed in this cluster; degrade gracefully.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (c *RESTClient) SaveTrapSet(ctx context.Context, ts api.TrapSet, namespace string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	tsName := strings.ToLower(ts.Name)
	if err := validateDNS1123Subdomain(tsName, "trapset name"); err != nil {
		return err
	}
	payload := map[string]any{
		"apiVersion": "cloudleaf.io/v1alpha1",
		"kind":       "TrapSet",
		"metadata": map[string]any{
			"name":      tsName,
			"namespace": namespace,
			"labels": map[string]string{
				api.LabelManagedTrap: "trapset",
			},
		},
		"spec": ts,
	}
	collectionPath := fmt.Sprintf("/apis/cloudleaf.io/v1alpha1/namespaces/%s/trapsets", url.PathEscape(namespace))
	err := c.createOrUpdateManaged(ctx, collectionPath, tsName, payload)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) DeleteService(ctx context.Context, namespace, name string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "service name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/api/v1/namespaces/%s/services/%s", url.PathEscape(namespace), url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) DeleteServiceAccount(ctx context.Context, namespace, name string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "serviceaccount name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts/%s", url.PathEscape(namespace), url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) DeleteSecret(ctx context.Context, namespace, name string) error {
	if err := validateDNS1123Label(namespace, "namespace"); err != nil {
		return err
	}
	if err := validateDNS1123Subdomain(name, "secret name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", url.PathEscape(namespace), url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) DeleteTracingPolicy(ctx context.Context, name string) error {
	if err := validateDNS1123Subdomain(name, "tracingpolicy name"); err != nil {
		return err
	}
	reqPath := fmt.Sprintf("/apis/cilium.io/v1alpha1/tracingpolicies/%s", url.PathEscape(name))
	err := c.doJSON(ctx, http.MethodDelete, reqPath, "", nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *RESTClient) createOrUpdateManaged(ctx context.Context, collectionPath, name string, payload map[string]any) error {
	err := c.doJSON(ctx, http.MethodPost, collectionPath, "application/json", payload, nil)
	if !isStatusCode(err, http.StatusConflict) {
		return err
	}

	itemPath := collectionPath + "/" + url.PathEscape(name)
	var existing map[string]any
	if getErr := c.doJSON(ctx, http.MethodGet, itemPath, "", nil, &existing); getErr != nil {
		return getErr
	}
	existingMeta, _ := existing["metadata"].(map[string]any)
	existingLabels, _ := existingMeta["labels"].(map[string]any)
	managedLabel, _ := existingLabels[api.LabelManagedTrap].(string)
	if strings.TrimSpace(managedLabel) == "" {
		return fmt.Errorf("refusing to overwrite unmanaged existing resource %s (missing %s label)", itemPath, api.LabelManagedTrap)
	}

	putPayload := make(map[string]any, len(payload))
	for k, v := range payload {
		putPayload[k] = v
	}
	if rv, _ := existingMeta["resourceVersion"].(string); rv != "" {
		if origMeta, ok := payload["metadata"].(map[string]any); ok {
			metaCopy := make(map[string]any, len(origMeta)+1)
			for k, v := range origMeta {
				metaCopy[k] = v
			}
			metaCopy["resourceVersion"] = rv
			putPayload["metadata"] = metaCopy
		}
	}
	return c.doJSON(ctx, http.MethodPut, itemPath, "application/json", putPayload, nil)
}

func cloneMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneContainmentRecord(rec api.ContainmentRecord) api.ContainmentRecord {
	cp := rec
	if rec.RestoredAt != nil {
		t := *rec.RestoredAt
		cp.RestoredAt = &t
	}
	cp.Snapshot.OriginalLabels = cloneMap(rec.Snapshot.OriginalLabels)
	cp.Snapshot.DetachedSelectors = cloneMap(rec.Snapshot.DetachedSelectors)
	if rec.Trigger.Metadata != nil {
		cp.Trigger.Metadata = cloneMap(rec.Trigger.Metadata)
	}
	if len(rec.AdditionalEvents) > 0 {
		cp.AdditionalEvents = make([]api.TriggerEvent, len(rec.AdditionalEvents))
		for i, ev := range rec.AdditionalEvents {
			evCopy := ev
			if ev.Metadata != nil {
				evCopy.Metadata = cloneMap(ev.Metadata)
			}
			cp.AdditionalEvents[i] = evCopy
		}
	}
	return cp
}
