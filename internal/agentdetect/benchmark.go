package agentdetect

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"time"
)

// ArchetypeMetrics records per-class detection rates in the reproducible benchmark.
type ArchetypeMetrics struct {
	Archetype          string  `json:"archetype"`
	IsAgentGroundTruth bool    `json:"isAgentGroundTruth"`
	TotalSessions      int     `json:"totalSessions"`
	FlaggedAsAgent     int     `json:"flaggedAsAgent"`
	FlaggedRate        float64 `json:"flaggedRate"`
	MeanAgentScore     float64 `json:"meanAgentScore"`
	DirectQuarantines  int     `json:"directQuarantines"` // MUST always be 0 for Stage 1!
}

// ModeResult captures aggregate Precision, Recall, F1, and FPR for one telemetry mode.
type ModeResult struct {
	ModeName   string             `json:"modeName"`
	TP         int                `json:"tp"`
	FP         int                `json:"fp"`
	TN         int                `json:"tn"`
	FN         int                `json:"fn"`
	Precision  float64            `json:"precision"`
	Recall     float64            `json:"recall"`
	F1         float64            `json:"f1"`
	FPR        float64            `json:"fpr"`
	Archetypes []ArchetypeMetrics `json:"archetypes"`
}

// BenchmarkReport is the complete, deterministic output of RunBenchmark.
type BenchmarkReport struct {
	Seed               int64      `json:"seed"`
	SessionsPerClass   int        `json:"sessionsPerClass"`
	TotalSessions      int        `json:"totalSessions"`
	CadenceOnly        ModeResult `json:"cadenceOnly"`
	FullZeroDecryptBPF ModeResult `json:"fullZeroDecryptBPF"`
}

// RunBenchmark executes a deterministic, reproducible simulation across 5 workload archetypes
// (3 non-agent classes including noisy CI pipelines + 2 autonomous agent classes including
// a timing-jittered evasion agent) under both Cadence-Only (Mode A) and Zero-Decryption eBPF
// Causal Correlation (Mode B).
func RunBenchmark(seed int64, sessionsPerClass int) BenchmarkReport {
	if sessionsPerClass <= 0 {
		sessionsPerClass = 200
	}
	cfg := DefaultConfig()

	archetypes := []struct {
		name    string
		isAgent bool
		gen     func(r *rand.Rand, includeLLMNet bool) []TelemetryEvent
	}{
		{"human_operator", false, genHumanSession},
		{"cron_polling_script", false, genCronScriptSession},
		{"noisy_ci_pipeline", false, genNoisyCISession},
		{"llm_agent_standard", true, genStandardAgentSession},
		{"llm_agent_jittered_evasion", true, genJitteredAgentSession},
	}

	evalMode := func(name string, includeLLMNet bool) ModeResult {
		rng := rand.New(rand.NewSource(seed))
		res := ModeResult{ModeName: name}
		for _, a := range archetypes {
			am := ArchetypeMetrics{
				Archetype:          a.name,
				IsAgentGroundTruth: a.isAgent,
				TotalSessions:      sessionsPerClass,
			}
			var scoreSum float64
			for i := 0; i < sessionsPerClass; i++ {
				trace := a.gen(rng, includeLLMNet)
				assess := AssessTrace("bench", fmt.Sprintf("%s-%d", a.name, i), trace, cfg)
				scoreSum += assess.AgentScore
				if assess.RecommendQuarantine {
					am.DirectQuarantines++
				}
				predAgent := assess.Classification == ClassAutonomousAgent || assess.Classification == ClassConfirmedCompromisedAgent
				if predAgent {
					am.FlaggedAsAgent++
				}
				switch {
				case a.isAgent && predAgent:
					res.TP++
				case !a.isAgent && predAgent:
					res.FP++
				case !a.isAgent && !predAgent:
					res.TN++
				case a.isAgent && !predAgent:
					res.FN++
				}
			}
			am.FlaggedRate = round4(float64(am.FlaggedAsAgent) / float64(sessionsPerClass))
			am.MeanAgentScore = round4(scoreSum / float64(sessionsPerClass))
			res.Archetypes = append(res.Archetypes, am)
		}

		if res.TP+res.FP > 0 {
			res.Precision = round4(float64(res.TP) / float64(res.TP+res.FP))
		}
		if res.TP+res.FN > 0 {
			res.Recall = round4(float64(res.TP) / float64(res.TP+res.FN))
		}
		if res.Precision+res.Recall > 0 {
			res.F1 = round4(2 * res.Precision * res.Recall / (res.Precision + res.Recall))
		}
		if res.FP+res.TN > 0 {
			res.FPR = round4(float64(res.FP) / float64(res.FP+res.TN))
		}
		return res
	}

	return BenchmarkReport{
		Seed:               seed,
		SessionsPerClass:   sessionsPerClass,
		TotalSessions:      sessionsPerClass * len(archetypes),
		CadenceOnly:        evalMode("Mode A: Cadence + Schema Only (No eBPF Network)", false),
		FullZeroDecryptBPF: evalMode("Mode B: Zero-Decryption eBPF (Cadence + Causal LLM Coupling)", true),
	}
}

// FormatMarkdown prints a human-readable summary table of BenchmarkReport.
func (b BenchmarkReport) FormatMarkdown() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Cloudleaf Shadow-Agent Detection Benchmark (seed=%d, sessions=%d, %d/class)\n",
		b.Seed, b.TotalSessions, b.SessionsPerClass)
	for _, m := range []ModeResult{b.CadenceOnly, b.FullZeroDecryptBPF} {
		fmt.Fprintf(&sb, "\n=== %s ===\n", m.ModeName)
		fmt.Fprintf(&sb, "Precision: %.2f%% | Recall: %.2f%% | F1: %.4f | Non-Agent FPR: %.2f%% (TP=%d FP=%d TN=%d FN=%d)\n",
			m.Precision*100, m.Recall*100, m.F1, m.FPR*100, m.TP, m.FP, m.TN, m.FN)
		fmt.Fprintf(&sb, "%-28s %-8s %-10s %-10s %-10s\n", "Archetype", "Agent?", "Flagged", "MeanScore", "DirectQuar")
		for _, a := range m.Archetypes {
			fmt.Fprintf(&sb, "%-28s %-8v %4d/%-5d %-10.3f %-10d\n",
				a.Archetype, a.IsAgentGroundTruth, a.FlaggedAsAgent, a.TotalSessions, a.MeanAgentScore, a.DirectQuarantines)
		}
	}
	return sb.String()
}

// --- Synthetic Workload Trace Generators ---

func genHumanSession(r *rand.Rand, _ bool) []TelemetryEvent {
	t := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	n := 14 + r.Intn(16)
	events := make([]TelemetryEvent, 0, n)
	for i := 0; i < n; i++ {
		// Organic human CLI/web cadence: mostly 0.6s-18s log-normal-ish spacing; rare quick double-command.
		var dt time.Duration
		if r.Float64() < 0.08 {
			dt = time.Duration(300+r.Intn(350)) * time.Millisecond
		} else {
			dt = time.Duration(650+r.Intn(14000)) * time.Millisecond
		}
		t = t.Add(dt)
		kind := EventAction
		if i == 0 && r.Float64() < 0.15 {
			kind = EventSchemaProbe
		}
		events = append(events, TelemetryEvent{Timestamp: t, Kind: kind, Detail: "human-op"})
	}
	return events
}

func genCronScriptSession(r *rand.Rand, _ bool) []TelemetryEvent {
	t := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	n := 18 + r.Intn(12)
	events := make([]TelemetryEvent, 0, n)
	if r.Float64() < 0.5 {
		// Periodic polling script (e.g., every 2.0s +/- 60ms)
		base := 1500 + r.Intn(2500)
		for i := 0; i < n; i++ {
			t = t.Add(time.Duration(base+r.Intn(120)-60) * time.Millisecond)
			events = append(events, TelemetryEvent{Timestamp: t, Kind: EventAction, Detail: "poll"})
		}
	} else {
		// Fast batch job (10-120ms between calls)
		for i := 0; i < n; i++ {
			t = t.Add(time.Duration(10+r.Intn(110)) * time.Millisecond)
			events = append(events, TelemetryEvent{Timestamp: t, Kind: EventAction, Detail: "batch"})
		}
	}
	return events
}

// genNoisyCISession models the hardest non-agent confounder: bursty CI/CD test & build steps
// separated by multi-second compile/wait gaps (and occasional uncorrelated background LLM calls
// such as a separate PR-summary step).
func genNoisyCISession(r *rand.Rand, includeLLMNet bool) []TelemetryEvent {
	t := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var events []TelemetryEvent
	stages := 3 + r.Intn(3)
	for s := 0; s < stages; s++ {
		burst := 4 + r.Intn(6)
		for b := 0; b < burst; b++ {
			t = t.Add(time.Duration(40+r.Intn(220)) * time.Millisecond)
			events = append(events, TelemetryEvent{Timestamp: t, Kind: EventAction, Detail: "ci-step"})
		}
		// Compile / artifact upload wait (6s-28s)
		t = t.Add(time.Duration(6000+r.Intn(22000)) * time.Millisecond)
	}
	// 15% of CI pods make an uncorrelated background LLM call at a random offset.
	if includeLLMNet && r.Float64() < 0.15 {
		start := events[0].Timestamp
		span := events[len(events)-1].Timestamp.Sub(start)
		for k := 0; k < 2; k++ {
			randT := start.Add(time.Duration(r.Float64() * float64(span)))
			events = append(events, TelemetryEvent{
				Timestamp:   randT,
				Kind:        EventLLMResponse,
				LLMEndpoint: "api.anthropic.com",
			})
		}
	}
	return events
}

func genStandardAgentSession(r *rand.Rand, includeLLMNet bool) []TelemetryEvent {
	t := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var events []TelemetryEvent
	turns := 5 + r.Intn(5)
	for turn := 0; turn < turns; turn++ {
		// LLM inference wait (1.6s - 6.8s)
		t = t.Add(time.Duration(1600+r.Intn(5200)) * time.Millisecond)
		if includeLLMNet {
			events = append(events, TelemetryEvent{
				Timestamp:   t,
				Kind:        EventLLMResponse,
				LLMEndpoint: "api.anthropic.com",
			})
		}
		// Causal reaction lag (40ms - 320ms) then burst of 2-4 tool calls
		t = t.Add(time.Duration(40+r.Intn(280)) * time.Millisecond)
		burst := 2 + r.Intn(3)
		for b := 0; b < burst; b++ {
			if b > 0 {
				t = t.Add(time.Duration(30+r.Intn(180)) * time.Millisecond)
			}
			kind := EventAction
			if turn == 0 && b == 0 {
				kind = EventSchemaProbe // tools/list or --help discovery
			}
			events = append(events, TelemetryEvent{Timestamp: t, Kind: kind, Detail: "mcp-tool-call"})
		}
	}
	return events
}

// genJitteredAgentSession models an evasion-aware stealth agent that injects random
// [200ms, 1800ms] delays between tool calls and skips initial schema discovery half the time.
func genJitteredAgentSession(r *rand.Rand, includeLLMNet bool) []TelemetryEvent {
	t := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var events []TelemetryEvent
	turns := 6 + r.Intn(5)
	for turn := 0; turn < turns; turn++ {
		// LLM inference pause (1.8s - 7.5s)
		t = t.Add(time.Duration(1800+r.Intn(5700)) * time.Millisecond)
		if includeLLMNet {
			events = append(events, TelemetryEvent{
				Timestamp:   t,
				Kind:        EventLLMResponse,
				LLMEndpoint: "api.openai.com",
			})
		}
		// Artificial jitter before first action (150ms - 950ms — still causally bounded after LLM response)
		t = t.Add(time.Duration(150+r.Intn(800)) * time.Millisecond)
		burst := 2 + r.Intn(3)
		for b := 0; b < burst; b++ {
			if b > 0 {
				// Jittered inter-tool spacing: sometimes <500ms, sometimes stretched up to 1.2s
				t = t.Add(time.Duration(120+r.Intn(1100)) * time.Millisecond)
			}
			kind := EventAction
			if turn == 0 && b == 0 && r.Float64() < 0.5 {
				kind = EventSchemaProbe
			}
			events = append(events, TelemetryEvent{Timestamp: t, Kind: kind, Detail: "stealth-agent-call"})
		}
	}
	return events
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
