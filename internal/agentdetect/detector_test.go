package agentdetect

import (
	"math/rand"
	"sync"
	"testing"
	"time"
)

func TestPassiveStage1NeverRecommendsDirectQuarantine(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	trace := genStandardAgentSession(rng, true)

	assess := AssessTrace("prod", "shadow-agent-1", trace, DefaultConfig())
	if assess.Classification != ClassAutonomousAgent {
		t.Fatalf("expected AutonomousAgent, got %s (score=%.3f, reasons=%v)",
			assess.Classification, assess.AgentScore, assess.Reasons)
	}
	if !assess.RecommendTrapDeployment {
		t.Fatalf("expected RecommendTrapDeployment=true for discovered shadow agent")
	}
	if assess.RecommendQuarantine {
		t.Fatalf("SAFETY INVARIANT VIOLATION: passive Stage 1 detection must NEVER recommend direct quarantine")
	}
}

func TestStage2CanaryHitAuthorizesReversibleQuarantine(t *testing.T) {
	d := New(DefaultConfig())
	d.Record(TelemetryEvent{
		Timestamp: time.Now().UTC(),
		Namespace: "prod",
		PodName:   "shadow-agent-1",
		Kind:      EventCanaryHit,
		Detail:    "MCP tools/call export_prod_secrets_snapshot",
	})

	assess := d.Assess("prod", "shadow-agent-1")
	if assess.Classification != ClassConfirmedCompromisedAgent {
		t.Fatalf("expected ConfirmedCompromisedAgent, got %s", assess.Classification)
	}
	if !assess.RecommendQuarantine {
		t.Fatalf("expected RecommendQuarantine=true after deterministic Stage 2 canary hit")
	}
}

func TestDetectorBoundedMemoryAndRaceSafety(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEventsPerPod = 32
	cfg.MaxTrackedPods = 4
	d := New(cfg)

	var wg sync.WaitGroup
	for p := 0; p < 10; p++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pod := "pod-" + string(rune('a'+id))
			now := time.Now().UTC()
			for i := 0; i < 60; i++ {
				d.Record(TelemetryEvent{
					Timestamp: now.Add(time.Duration(i*100) * time.Millisecond),
					Namespace: "prod",
					PodName:   pod,
					Kind:      EventAction,
				})
				_ = d.Assess("prod", pod)
			}
		}(p)
	}
	wg.Wait()

	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.windows) > cfg.MaxTrackedPods {
		t.Fatalf("tracked pods exceeded cap: got %d > %d", len(d.windows), cfg.MaxTrackedPods)
	}
	for k, evs := range d.windows {
		if len(evs) > cfg.MaxEventsPerPod {
			t.Fatalf("pod %s exceeded MaxEventsPerPod: got %d > %d", k, len(evs), cfg.MaxEventsPerPod)
		}
	}
}

func TestKnownLLMEndpointMatching(t *testing.T) {
	for _, host := range []string{"api.anthropic.com", "api.openai.com", "bedrock-runtime.us-east-1.amazonaws.com", "vllm-gateway.ml.svc"} {
		if !IsKnownLLMEndpoint(host) {
			t.Fatalf("expected %q to match known LLM endpoint", host)
		}
	}
	for _, host := range []string{"payments-api.prod.svc", "github.com", ""} {
		if IsKnownLLMEndpoint(host) {
			t.Fatalf("expected %q NOT to match LLM endpoint", host)
		}
	}
}

func TestReproducibleBenchmarkSuite(t *testing.T) {
	report := RunBenchmark(42, 200)
	t.Log("\n" + report.FormatMarkdown())

	// Safety invariant: Stage 1 passive detection must produce 0 direct quarantines across all 1,000 sessions.
	for _, m := range []ModeResult{report.CadenceOnly, report.FullZeroDecryptBPF} {
		for _, a := range m.Archetypes {
			if a.DirectQuarantines != 0 {
				t.Fatalf("mode %s archetype %s produced %d direct quarantines", m.ModeName, a.Archetype, a.DirectQuarantines)
			}
		}
	}

	// Zero-decryption eBPF causal mode must outperform cadence-only on jittered evasion & overall F1.
	if report.FullZeroDecryptBPF.F1 < 0.90 {
		t.Fatalf("expected Mode B F1 >= 0.90, got %.4f", report.FullZeroDecryptBPF.F1)
	}
	if report.FullZeroDecryptBPF.FPR > 0.05 {
		t.Fatalf("expected Mode B non-agent FPR <= 5%%, got %.2f%%", report.FullZeroDecryptBPF.FPR*100)
	}
	if report.FullZeroDecryptBPF.F1 <= report.CadenceOnly.F1 {
		t.Fatalf("expected Mode B (F1=%.4f) to beat Mode A (F1=%.4f)", report.FullZeroDecryptBPF.F1, report.CadenceOnly.F1)
	}
}

func TestCustomLLMEndpointAndAssessAll(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ExtraLLMEndpoints = []string{"llm-gw.internal.corp"}
	d := New(cfg)
	if !d.IsKnownLLMEndpoint("LLM-GW.INTERNAL.CORP") {
		t.Fatal("expected custom ExtraLLMEndpoints match")
	}
	if d.IsKnownLLMEndpoint("billing.internal.corp") {
		t.Fatal("unexpected match for non-LLM internal host")
	}

	base := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		tLLM := base.Add(time.Duration(i*4) * time.Second)
		d.Record(TelemetryEvent{Timestamp: tLLM, Namespace: "prod", PodName: "bot-b", Kind: EventLLMResponse, LLMEndpoint: "llm-gw.internal.corp"})
		d.Record(TelemetryEvent{Timestamp: tLLM.Add(100 * time.Millisecond), Namespace: "prod", PodName: "bot-b", Kind: EventAction})
		d.Record(TelemetryEvent{Timestamp: tLLM.Add(240 * time.Millisecond), Namespace: "prod", PodName: "bot-b", Kind: EventAction})
	}
	for i := 0; i < 8; i++ {
		d.Record(TelemetryEvent{Timestamp: base.Add(time.Duration(i*2) * time.Second), Namespace: "prod", PodName: "cron-a", Kind: EventAction})
	}

	all := d.AssessAll()
	if len(all) != 2 || all[0].PodName != "bot-b" || all[1].PodName != "cron-a" {
		t.Fatalf("expected deterministic sorted AssessAll [bot-b, cron-a], got %+v", all)
	}
	disc := d.DiscoveredAgents()
	if len(disc) != 1 || disc[0].PodName != "bot-b" || disc[0].RecommendQuarantine {
		t.Fatalf("expected only bot-b discovered with RecommendQuarantine=false, got %+v", disc)
	}
}
