package agentdetect

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// EventKind identifies a zero-payload runtime telemetry event observed for a pod.
type EventKind string

const (
	// EventAction is a workload execution or east-west call (execve, openat, connect, MCP tools/call).
	EventAction EventKind = "action"
	// EventLLMResponse is a metadata-only observation of an inbound response packet from a known
	// LLM inference endpoint (SNI/IP match only; zero TLS decryption).
	EventLLMResponse EventKind = "llm_response"
	// EventSchemaProbe is a discovery/help action (MCP tools/list, --help, /openapi.json).
	EventSchemaProbe EventKind = "schema_probe"
	// EventCanaryHit is a deterministic Stage 2 Cloudleaf cognitive/deception trap hit.
	EventCanaryHit EventKind = "canary_hit"
)

// Classification separates workloads into four operational classes instead of a binary human/bot split.
type Classification string

const (
	ClassInsufficientData          Classification = "insufficient-data"
	ClassHuman                     Classification = "human"
	ClassDeterministicScript       Classification = "deterministic-script"
	ClassAutonomousAgent           Classification = "autonomous-agent"
	ClassConfirmedCompromisedAgent Classification = "confirmed-compromised-agent"
)

// TelemetryEvent records a single timestamped metadata observation for a Kubernetes pod.
type TelemetryEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	Namespace   string    `json:"namespace"`
	PodName     string    `json:"podName"`
	Kind        EventKind `json:"kind"`
	Detail      string    `json:"detail,omitempty"`
	LLMEndpoint string    `json:"llmEndpoint,omitempty"`
}

// Config bounds memory and tunes Stage 1 passive detection thresholds.
type Config struct {
	MaxEventsPerPod    int
	MaxTrackedPods     int
	BurstThreshold     time.Duration // inter-action gap below which actions form a machine burst
	MinInferencePause  time.Duration // lower bound of LLM think-time gap
	MaxInferencePause  time.Duration // upper bound of LLM think-time gap
	CausalWindowMin    time.Duration // minimum causal lag after LLM response packet
	CausalWindowMax    time.Duration // maximum causal lag after LLM response packet
	AgentScoreCutoff   float64       // passive score threshold to classify as AutonomousAgent
	MinActionsRequired int           // minimum action events before classifying
	ExtraLLMEndpoints  []string      // optional operator-configured internal LLM gateway hostnames
}

// DefaultConfig returns calibrated defaults grounded in LLM OODA inference timing.
func DefaultConfig() Config {
	return Config{
		MaxEventsPerPod:    512,
		MaxTrackedPods:     4096,
		BurstThreshold:     500 * time.Millisecond,
		MinInferencePause:  1000 * time.Millisecond,
		MaxInferencePause:  15000 * time.Millisecond,
		CausalWindowMin:    20 * time.Millisecond,
		CausalWindowMax:    1500 * time.Millisecond,
		AgentScoreCutoff:   0.58,
		MinActionsRequired: 6,
	}
}

// FeatureVector exposes every interpretable numerical feature used in classification.
type FeatureVector struct {
	EventCount          int     `json:"eventCount"`
	ActionCount         int     `json:"actionCount"`
	LLMResponseCount    int     `json:"llmResponseCount"`
	BurstRatio          float64 `json:"burstRatio"`
	InferencePauseRatio float64 `json:"inferencePauseRatio"`
	AlternationScore    float64 `json:"alternationScore"`
	IntervalCV          float64 `json:"intervalCV"`
	CausalCouplingRaw   float64 `json:"causalCouplingRaw"`
	CausalCouplingLift  float64 `json:"causalCouplingLift"`
	SchemaProbeRatio    float64 `json:"schemaProbeRatio"`
	CanaryTriggered     bool    `json:"canaryTriggered"`
}

// Assessment is the complete explainable output for one workload pod.
// Safety invariant: RecommendQuarantine is ALWAYS false unless Stage 2 CanaryTriggered is true.
// Passive Stage 1 detection recommends trap deployment, never direct pod isolation.
type Assessment struct {
	Namespace               string         `json:"namespace"`
	PodName                 string         `json:"podName"`
	Classification          Classification `json:"classification"`
	AgentScore              float64        `json:"agentScore"`
	RecommendTrapDeployment bool           `json:"recommendTrapDeployment"`
	RecommendQuarantine     bool           `json:"recommendQuarantine"`
	Features                FeatureVector  `json:"features"`
	Reasons                 []string       `json:"reasons"`
}

// KnownLLMEndpoints lists standard cloud and in-cluster inference hostnames matched via TLS SNI/DNS.
var KnownLLMEndpoints = []string{
	"api.anthropic.com",
	"api.openai.com",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"bedrock-runtime.",
	".openai.azure.com",
	"ollama",
	"vllm",
}

// IsKnownLLMEndpoint reports whether an SNI or service hostname matches a known inference target.
func IsKnownLLMEndpoint(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, pat := range KnownLLMEndpoints {
		if strings.Contains(h, pat) {
			return true
		}
	}
	return false
}

// Detector maintains bounded, thread-safe telemetry windows per pod and classifies
// whether activity reflects a human, a deterministic script, or an autonomous AI agent.
type Detector struct {
	mu      sync.RWMutex
	cfg     Config
	windows map[string][]TelemetryEvent
	order   []string
}

// New creates a Detector with the supplied Config (zero values fall back to DefaultConfig).
func New(cfg Config) *Detector {
	def := DefaultConfig()
	if cfg.MaxEventsPerPod <= 0 {
		cfg.MaxEventsPerPod = def.MaxEventsPerPod
	}
	if cfg.MaxTrackedPods <= 0 {
		cfg.MaxTrackedPods = def.MaxTrackedPods
	}
	if cfg.BurstThreshold <= 0 {
		cfg.BurstThreshold = def.BurstThreshold
	}
	if cfg.MinInferencePause <= 0 {
		cfg.MinInferencePause = def.MinInferencePause
	}
	if cfg.MaxInferencePause <= 0 {
		cfg.MaxInferencePause = def.MaxInferencePause
	}
	if cfg.CausalWindowMin <= 0 {
		cfg.CausalWindowMin = def.CausalWindowMin
	}
	if cfg.CausalWindowMax <= 0 {
		cfg.CausalWindowMax = def.CausalWindowMax
	}
	if cfg.AgentScoreCutoff <= 0 {
		cfg.AgentScoreCutoff = def.AgentScoreCutoff
	}
	if cfg.MinActionsRequired <= 0 {
		cfg.MinActionsRequired = def.MinActionsRequired
	}
	return &Detector{
		cfg:     cfg,
		windows: make(map[string][]TelemetryEvent),
	}
}

func podKey(ns, pod string) string { return ns + "/" + pod }

// Record ingests a single zero-payload telemetry event for a pod with bounded memory.
func (d *Detector) Record(ev TelemetryEvent) {
	if ev.PodName == "" {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	k := podKey(ev.Namespace, ev.PodName)

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, exists := d.windows[k]; !exists {
		if len(d.order) >= d.cfg.MaxTrackedPods {
			evict := d.order[0]
			d.order = d.order[1:]
			delete(d.windows, evict)
		}
		d.order = append(d.order, k)
	}

	buf := append(d.windows[k], ev)
	if len(buf) > d.cfg.MaxEventsPerPod {
		buf = buf[len(buf)-d.cfg.MaxEventsPerPod:]
	}
	d.windows[k] = buf
}

// IsKnownLLMEndpoint reports whether host matches built-in or operator-configured LLM endpoints.
func (d *Detector) IsKnownLLMEndpoint(host string) bool {
	if IsKnownLLMEndpoint(host) {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, pat := range d.cfg.ExtraLLMEndpoints {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" && strings.Contains(h, p) {
			return true
		}
	}
	return false
}

// Assess evaluates the recorded window for ns/pod.
func (d *Detector) Assess(ns, pod string) Assessment {
	d.mu.RLock()
	raw := append([]TelemetryEvent(nil), d.windows[podKey(ns, pod)]...)
	d.mu.RUnlock()
	return AssessTrace(ns, pod, raw, d.cfg)
}

// AssessAll evaluates every currently tracked pod window in deterministic namespace/pod order.
func (d *Detector) AssessAll() []Assessment {
	d.mu.RLock()
	keys := make([]string, 0, len(d.windows))
	snapshots := make(map[string][]TelemetryEvent, len(d.windows))
	for k, v := range d.windows {
		keys = append(keys, k)
		snapshots[k] = append([]TelemetryEvent(nil), v...)
	}
	cfg := d.cfg
	d.mu.RUnlock()

	sort.Strings(keys)
	out := make([]Assessment, 0, len(keys))
	for _, k := range keys {
		ns, pod, _ := strings.Cut(k, "/")
		out = append(out, AssessTrace(ns, pod, snapshots[k], cfg))
	}
	return out
}

// DiscoveredAgents returns only tracked pods classified as AutonomousAgent or ConfirmedCompromisedAgent.
func (d *Detector) DiscoveredAgents() []Assessment {
	all := d.AssessAll()
	var out []Assessment
	for _, a := range all {
		if a.RecommendTrapDeployment {
			out = append(out, a)
		}
	}
	return out
}

// AssessTrace is a pure, stateless classifier over a trace of TelemetryEvents.
func AssessTrace(ns, pod string, events []TelemetryEvent, cfg Config) Assessment {
	if cfg.MinActionsRequired <= 0 {
		cfg = DefaultConfig()
	}
	out := Assessment{
		Namespace: ns,
		PodName:   pod,
	}
	if len(events) == 0 {
		out.Classification = ClassInsufficientData
		return out
	}

	sorted := append([]TelemetryEvent(nil), events...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})

	var (
		actionTimes []time.Time
		llmTimes    []time.Time
		schemaCount int
		canaryHit   bool
	)

	for _, ev := range sorted {
		switch ev.Kind {
		case EventAction:
			actionTimes = append(actionTimes, ev.Timestamp)
		case EventSchemaProbe:
			schemaCount++
			actionTimes = append(actionTimes, ev.Timestamp)
		case EventLLMResponse:
			llmTimes = append(llmTimes, ev.Timestamp)
		case EventCanaryHit:
			canaryHit = true
		}
	}

	fv := FeatureVector{
		EventCount:       len(sorted),
		ActionCount:      len(actionTimes),
		LLMResponseCount: len(llmTimes),
		CanaryTriggered:  canaryHit,
	}

	// Stage 2 deterministic override: touching a cognitive/deception canary immediately
	// authorizes reversible containment with zero reliance on probabilistic scores.
	if canaryHit {
		out.Features = fv
		out.Classification = ClassConfirmedCompromisedAgent
		out.AgentScore = 1.0
		out.RecommendTrapDeployment = true
		out.RecommendQuarantine = true
		out.Reasons = []string{"Stage 2 deterministic cognitive canary triggered -> reversible containment authorized"}
		return out
	}

	if len(actionTimes) < cfg.MinActionsRequired {
		out.Features = fv
		out.Classification = ClassInsufficientData
		out.Reasons = []string{fmt.Sprintf("only %d actions observed (need >= %d)", len(actionTimes), cfg.MinActionsRequired)}
		return out
	}

	// 1. Inter-action gap statistics & bimodal sawtooth alternation.
	gaps := make([]float64, 0, len(actionTimes)-1)
	gapTypes := make([]int, 0, len(actionTimes)-1) // 0=other, 1=burst(<500ms), 2=inferencePause(1s..15s)
	burstCount := 0
	pauseCount := 0

	for i := 1; i < len(actionTimes); i++ {
		dt := actionTimes[i].Sub(actionTimes[i-1])
		gaps = append(gaps, dt.Seconds())
		switch {
		case dt <= cfg.BurstThreshold:
			burstCount++
			gapTypes = append(gapTypes, 1)
		case dt >= cfg.MinInferencePause && dt <= cfg.MaxInferencePause:
			pauseCount++
			gapTypes = append(gapTypes, 2)
		default:
			gapTypes = append(gapTypes, 0)
		}
	}

	nGaps := float64(len(gaps))
	fv.BurstRatio = float64(burstCount) / nGaps
	fv.InferencePauseRatio = float64(pauseCount) / nGaps
	fv.IntervalCV = coeffOfVariation(gaps)
	fv.SchemaProbeRatio = float64(schemaCount) / float64(len(actionTimes))

	// Measure sawtooth alternation: transitions from an inference-range pause (2) directly into
	// a machine-speed burst (1), or burst (1) back to inference pause (2).
	alternations := 0
	for i := 1; i < len(gapTypes); i++ {
		if (gapTypes[i-1] == 2 && gapTypes[i] == 1) || (gapTypes[i-1] == 1 && gapTypes[i] == 2) {
			alternations++
		}
	}
	// Normalize against expected alternation density in an OODA loop (~25-40% of gap transitions).
	if len(gapTypes) > 1 {
		rawAlt := float64(alternations) / float64(len(gapTypes)-1)
		fv.AlternationScore = clamp01(rawAlt / 0.35)
	}

	// 2. Zero-decryption causal coupling: fraction of actions occurring in [CausalWindowMin, CausalWindowMax]
	// immediately after an inbound LLM response packet, minus Poisson null baseline expectation.
	if len(llmTimes) > 0 {
		coupled := 0
		li := 0
		for _, at := range actionTimes {
			for li+1 < len(llmTimes) && !llmTimes[li+1].After(at) {
				li++
			}
			// Check nearest preceding LLM response (within causal window).
			if !llmTimes[li].After(at) {
				lag := at.Sub(llmTimes[li])
				if lag >= cfg.CausalWindowMin && lag <= cfg.CausalWindowMax {
					coupled++
				}
			}
		}
		fv.CausalCouplingRaw = float64(coupled) / float64(len(actionTimes))

		// Compute Poisson null baseline: P(at least one random LLM packet in window W) = 1 - exp(-lambda * W).
		span := sorted[len(sorted)-1].Timestamp.Sub(sorted[0].Timestamp).Seconds()
		if span < 1.0 {
			span = 1.0
		}
		lambda := float64(len(llmTimes)) / span
		windowSec := (cfg.CausalWindowMax - cfg.CausalWindowMin).Seconds()
		nullProb := 1.0 - math.Exp(-lambda*windowSec)
		fv.CausalCouplingLift = clamp01(fv.CausalCouplingRaw - nullProb)
	}

	// 3. Combine interpretable signals into AgentScore in [0, 1].
	// Bimodal score rewards simultaneous presence of BOTH machine bursts and inference pauses.
	bimodalBalance := 0.0
	if fv.BurstRatio > 0 && fv.InferencePauseRatio > 0 {
		// Harmonic-style balance normalized so ~50% bursts + ~25% pauses reaches ~1.0.
		bimodalBalance = clamp01(2.0 * math.Sqrt(fv.BurstRatio*fv.InferencePauseRatio) / 0.75)
	}
	cadenceSignal := 0.55*bimodalBalance + 0.45*fv.AlternationScore
	probeSignal := clamp01(fv.SchemaProbeRatio / 0.12)

	var score float64
	if fv.LLMResponseCount > 0 {
		// Mode B (eBPF / network metadata available): causal LLM coupling carries highest weight.
		causalSignal := clamp01(fv.CausalCouplingLift / 0.30)
		score = 0.50*causalSignal + 0.35*cadenceSignal + 0.15*probeSignal
	} else {
		// Mode A (cadence + schema probe only): require strong bimodal sawtooth + non-trivial CV.
		score = 0.80*cadenceSignal + 0.20*probeSignal
	}

	// Deterministic flat-rate script penalty: uniform periodic polling (CV < 0.20) or pure sub-500ms
	// batch fire (>92% bursts, <5% pauses) is a classic script, not an LLM agent.
	isFlatScript := fv.IntervalCV < 0.20 || (fv.BurstRatio > 0.92 && fv.InferencePauseRatio < 0.05)
	if isFlatScript && fv.CausalCouplingLift < 0.15 {
		score *= 0.25
	}

	out.Features = fv
	out.AgentScore = math.Round(clamp01(score)*1000) / 1000
	// CRITICAL SAFETY INVARIANT: Stage 1 passive detection NEVER directly quarantines pods.
	out.RecommendQuarantine = false

	switch {
	case out.AgentScore >= cfg.AgentScoreCutoff:
		out.Classification = ClassAutonomousAgent
		out.RecommendTrapDeployment = true
		if fv.CausalCouplingLift >= 0.15 {
			out.Reasons = append(out.Reasons, fmt.Sprintf("causal LLM-response->action lift=%.2f (raw=%.2f across %d LLM turns)",
				fv.CausalCouplingLift, fv.CausalCouplingRaw, fv.LLMResponseCount))
		}
		if bimodalBalance >= 0.35 {
			out.Reasons = append(out.Reasons, fmt.Sprintf("bimodal OODA sawtooth cadence (bursts=%.0f%%, pauses=%.0f%%, alt=%.2f)",
				fv.BurstRatio*100, fv.InferencePauseRatio*100, fv.AlternationScore))
		}
		if fv.SchemaProbeRatio > 0 {
			out.Reasons = append(out.Reasons, fmt.Sprintf("semantic schema/tool discovery ratio=%.0f%%", fv.SchemaProbeRatio*100))
		}
		out.Reasons = append(out.Reasons, "Action: recommend planting Canary MCP & credential traps (no direct quarantine)")

	case isFlatScript:
		out.Classification = ClassDeterministicScript
		out.Reasons = []string{fmt.Sprintf("uniform/batch script cadence (CV=%.2f, bursts=%.0f%%, pauses=%.0f%%)",
			fv.IntervalCV, fv.BurstRatio*100, fv.InferencePauseRatio*100)}

	default:
		out.Classification = ClassHuman
		out.Reasons = []string{fmt.Sprintf("organic / non-agentic cadence (score=%.3f < %.2f, CV=%.2f)",
			out.AgentScore, cfg.AgentScoreCutoff, fv.IntervalCV)}
	}

	return out
}

func coeffOfVariation(vals []float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	if mean <= 1e-9 {
		return 0
	}
	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return math.Sqrt(sq/float64(len(vals))) / mean
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
