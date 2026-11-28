package api

import "time"

// EnforcementMode controls whether verified trap triggers execute containment
// or only record dry-run incidents.
type EnforcementMode string

const (
	ModeDryRun  EnforcementMode = "dry-run"
	ModeEnforce EnforcementMode = "enforce"
)

// TrapKind enumerates the three portable v0.1 trap primitives.
type TrapKind string

const (
	TrapKindDecoyService   TrapKind = "decoy-service"
	TrapKindCanaryRBAC     TrapKind = "canary-rbac"
	TrapKindFileHoneytoken TrapKind = "file-honeytoken"
	TrapKindMCPTool        TrapKind = "mcp-tool"
)

// ContainmentPhase tracks the lifecycle of a ContainmentRecord.
type ContainmentPhase string

const (
	PhaseQuarantined    ContainmentPhase = "Quarantined"
	PhaseDryRunRecorded ContainmentPhase = "DryRunRecorded"
	PhaseBlockedByGuard ContainmentPhase = "BlockedByGuard"
	PhaseRestored       ContainmentPhase = "Restored"
)

// CNIKind identifies the cluster's active Container Network Interface datapath.
type CNIKind string

const (
	CNICilium         CNIKind = "cilium"
	CNICalico         CNIKind = "calico"
	CNIStandardNetPol CNIKind = "standard-netpol"
	CNIUnenforced     CNIKind = "unenforced"
)

// CNICapability reports whether the cluster enforces NetworkPolicies and drops
// already-established TCP flows on policy application.
type CNICapability struct {
	Kind                  CNIKind `json:"kind"`
	EnforcesNetworkPolicy bool    `json:"enforcesNetworkPolicy"`
	DropsEstablishedFlows bool    `json:"dropsEstablishedFlows"`
	Detail                string  `json:"detail"`
}

// Label and annotation keys managed by Cloudleaf.
const (
	LabelQuarantined      = "cloudleaf.io/quarantined"
	LabelIncidentID       = "cloudleaf.io/incident-id"
	LabelManagedTrap      = "cloudleaf.io/managed-trap"
	LabelOperatorRole     = "cloudleaf.io/role"
	OperatorRoleValue     = "operator"
	AnnotationOrigLabels  = "cloudleaf.io/original-labels"
	AnnotationDetachedKey = "cloudleaf.io/detached-selectors"
)

// DeceptionPolicy defines operator guardrails, target namespaces, and enabled trap packs.
type DeceptionPolicy struct {
	Name                        string            `json:"name"`
	TargetNamespaces            []string          `json:"targetNamespaces"`
	ProtectedNamespaces         []string          `json:"protectedNamespaces"`
	AllowlistedPodLabels        map[string]string `json:"allowlistedPodLabels,omitempty"`
	Mode                        EnforcementMode   `json:"mode"`
	MaxQuarantinedPerNamespace  int               `json:"maxQuarantinedPerNamespace"`
	MaxClusterQuarantinePercent int               `json:"maxClusterQuarantinePercent"`
	EnableMCPPack               bool              `json:"enableMCPPack"`
	EnableTetragonEBPF          bool              `json:"enableTetragonEBPF"`
	AllowUnenforcedCNI          bool              `json:"allowUnenforcedCNI"`
}

// DefaultPolicy returns a safe-by-default DeceptionPolicy with strict circuit breakers.
func DefaultPolicy(targetNamespaces []string, mode EnforcementMode) DeceptionPolicy {
	return DeceptionPolicy{
		Name:             "default-policy",
		TargetNamespaces: targetNamespaces,
		ProtectedNamespaces: []string{
			"kube-system",
			"kube-public",
			"kube-node-lease",
			"cloudleaf-system",
			"monitoring",
		},
		AllowlistedPodLabels: map[string]string{
			"cloudleaf.io/exempt": "true",
		},
		Mode:                        mode,
		MaxQuarantinedPerNamespace:  2,
		MaxClusterQuarantinePercent: 10,
		EnableMCPPack:               true,
		EnableTetragonEBPF:          true,
	}
}

// RawClusterInventory represents raw Kubernetes metadata read prior to sanitization.
// Note: SecretValues is intentionally present only to prove in tests that the sanitizer
// strips every sensitive field before anything is sent to an LLM.
type RawClusterInventory struct {
	Namespaces      []string            `json:"namespaces"`
	Services        []RawServiceInfo    `json:"services"`
	Workloads       []RawWorkloadInfo   `json:"workloads"`
	SecretNames     map[string][]string `json:"secretNames"`
	SecretValues    map[string]string   `json:"secretValues,omitempty"` // NEVER sent to LLM
	ServiceAccounts map[string][]string `json:"serviceAccounts"`
}

// RawServiceInfo describes an existing Kubernetes Service.
type RawServiceInfo struct {
	Namespace    string            `json:"namespace"`
	Name         string            `json:"name"`
	Type         string            `json:"type,omitempty"`
	ExternalName string            `json:"externalName,omitempty"`
	Ports        []int             `json:"ports"`
	TargetPort   int               `json:"targetPort,omitempty"`
	Selector     map[string]string `json:"selector,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// DecoyServiceTarget configures how a decoy Service routes traffic to the operator.
type DecoyServiceTarget struct {
	OperatorNamespace   string            `json:"operatorNamespace,omitempty"`
	OperatorServiceName string            `json:"operatorServiceName,omitempty"`
	OperatorSelector    map[string]string `json:"operatorSelector,omitempty"`
	TargetPort          int               `json:"targetPort,omitempty"`
}

// RawWorkloadInfo describes a Deployment/StatefulSet/Pod workload.
type RawWorkloadInfo struct {
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	Labels         map[string]string `json:"labels,omitempty"`
	EnvVarKeys     []string          `json:"envVarKeys,omitempty"`
	EnvVarValues   map[string]string `json:"envVarValues,omitempty"` // NEVER sent to LLM
	MCPTools       []string          `json:"mcpTools,omitempty"`
	ServiceAccount string            `json:"serviceAccount,omitempty"`
}

// SanitizedClusterContext is the strictly scrubbed metadata payload safe to send to an LLM planner.
type SanitizedClusterContext struct {
	TargetNamespaces  []string                `json:"targetNamespaces"`
	Services          []SanitizedServiceInfo  `json:"services"`
	Workloads         []SanitizedWorkloadInfo `json:"workloads"`
	SecretKeyPatterns []string                `json:"secretKeyPatterns,omitempty"`
}

// SanitizedServiceInfo contains only safe naming/port conventions.
type SanitizedServiceInfo struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Ports     []int  `json:"ports"`
}

// SanitizedWorkloadInfo contains only safe workload identifiers and non-secret schema hints.
type SanitizedWorkloadInfo struct {
	Namespace  string   `json:"namespace"`
	Name       string   `json:"name"`
	EnvVarKeys []string `json:"envVarKeys,omitempty"`
	MCPTools   []string `json:"mcpTools,omitempty"`
}

// TrapSpec describes a single cluster-tailored trap proposed by the AI planner.
type TrapSpec struct {
	ID            string            `json:"id"`
	Kind          TrapKind          `json:"kind"`
	Namespace     string            `json:"namespace"`
	Name          string            `json:"name"`
	Rationale     string            `json:"rationale"`
	TargetPodHint string            `json:"targetPodHint,omitempty"`
	DecoyPort     int               `json:"decoyPort,omitempty"`
	DecoyPath     string            `json:"decoyPath,omitempty"`
	MCPToolName   string            `json:"mcpToolName,omitempty"`
	FilePath      string            `json:"filePath,omitempty"`
	CanaryToken   string            `json:"canaryToken,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// TrapSet is the validated collection of traps applied to the cluster.
type TrapSet struct {
	Name          string     `json:"name"`
	GeneratedBy   string     `json:"generatedBy"`
	GeneratedAt   time.Time  `json:"generatedAt"`
	SchemaVersion string     `json:"schemaVersion"`
	Traps         []TrapSpec `json:"traps"`
}

// TriggerEvent is a verified, high-confidence signal from a decoy listener,
// Kubernetes Audit Webhook, or Tetragon eBPF sensor.
type TriggerEvent struct {
	ID            string            `json:"id"`
	Timestamp     time.Time         `json:"timestamp"`
	TrapID        string            `json:"trapId"`
	TrapKind      TrapKind          `json:"trapKind"`
	TrapName      string            `json:"trapName"`
	SourcePod     string            `json:"sourcePod"`
	SourceNS      string            `json:"sourceNamespace"`
	SourceIP      string            `json:"sourceIp,omitempty"`
	SourceSA      string            `json:"sourceServiceAccount,omitempty"`
	ProcessBinary string            `json:"processBinary,omitempty"`
	ActionDetail  string            `json:"actionDetail"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// PodRef is a lightweight representation of a Kubernetes Pod used by the containment engine.
type PodRef struct {
	Name           string            `json:"name"`
	Namespace      string            `json:"namespace"`
	IP             string            `json:"ip"`
	HostNetwork    bool              `json:"hostNetwork,omitempty"`
	ServiceAccount string            `json:"serviceAccount"`
	OwnerKind      string            `json:"ownerKind,omitempty"`
	OwnerName      string            `json:"ownerName,omitempty"`
	Labels         map[string]string `json:"labels"`
	Annotations    map[string]string `json:"annotations"`
	Phase          string            `json:"phase"`
}

// NetworkPolicySpec models a Kubernetes NetworkPolicy created to quarantine a pod.
type NetworkPolicySpec struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	PodSelector map[string]string `json:"podSelector"`
	DenyIngress bool              `json:"denyIngress"`
	DenyEgress  bool              `json:"denyEgress"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// PodSnapshot stores the exact pre-containment state needed for 100% lossless rollback.
type PodSnapshot struct {
	OriginalLabels    map[string]string `json:"originalLabels"`
	DetachedSelectors map[string]string `json:"detachedSelectors"`
}

// ContainmentRecord is the immutable ledger entry for a containment incident (CRD).
type ContainmentRecord struct {
	IncidentID        string           `json:"incidentId"`
	Phase             ContainmentPhase `json:"phase"`
	PodName           string           `json:"podName"`
	Namespace         string           `json:"namespace"`
	TriggeredAt       time.Time        `json:"triggeredAt"`
	ContainedAt       time.Time        `json:"containedAt,omitempty"`
	ContainmentMillis int64            `json:"containmentMillis"`
	RestoredAt        *time.Time       `json:"restoredAt,omitempty"`
	RestoredBy        string           `json:"restoredBy,omitempty"`
	NetworkPolicyName string           `json:"networkPolicyName,omitempty"`
	PolicyKind        string           `json:"policyKind,omitempty"`
	CNIKind           CNIKind          `json:"cniKind,omitempty"`
	GuardReason       string           `json:"guardReason,omitempty"`
	Snapshot          PodSnapshot      `json:"snapshot"`
	Trigger           TriggerEvent     `json:"trigger"`
	AdditionalEvents  []TriggerEvent   `json:"additionalEvents,omitempty"`
	TriageSummary     string           `json:"triageSummary,omitempty"`
}
