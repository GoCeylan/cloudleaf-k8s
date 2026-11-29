# Detecting Autonomous AI Agents Without Decrypting Traffic or Breaking Accessibility

**Zero-Decryption Bimodal Causal Telemetry and Cognitive Canaries for Kubernetes Workloads**

- **Author:** Goksu Ceylan (Cloudleaf Project)
- **Date:** November 2026
- **Repository & Reference Implementation:** `github.com/goceylan/cloudleaf-k8s` (`internal/agentdetect`, Apache 2.0)
- **Web Edition:** `https://cloudleaf.ca/research/detecting-ai-agents`
- **Reproduce All Measurements:** `go run ./cmd/cloudleaf detect-agents --benchmark --seed=42 --sessions=200`

---

## Abstract

Security teams increasingly need to answer a deceptively simple question: *is this runtime activity driven by a human, a deterministic script, or an autonomous LLM agent?* Recent empirical research demonstrates that legacy binary *"human vs. bot"* classifiers fail badly on autonomous agents—misclassifying **34.5%–39.1%** of AI agents as humans—while aggressive browser biometrics (pointer sparsity, keystroke velocity) lock out assistive-technology users (screen readers, switch devices, password managers) and do not exist at all in headless APIs, MCP servers, or Kubernetes pods. Conversely, runtime eBPF detectors that hook `SSL_read`/`SSL_write` to inspect LLM prompt payloads violate enterprise zero-secret boundaries.

We present **Zero-Decryption Two-Stage Agent Detection**, implemented in pure Go standard library inside Cloudleaf (`internal/agentdetect`). **Stage 1 (Passive Shadow-Agent Discovery)** combines three interpretable, payload-free features—**bimodal sawtooth OODA cadence**, **Poisson-null-adjusted causal coupling** between TLS SNI/socket response timestamps from LLM endpoints and subsequent workload actions, and **semantic schema-probe density**—while enforcing a hard architectural invariant: **Stage 1 never triggers direct pod quarantine (`RecommendQuarantine == false`)**. Instead, Stage 1 routes discovered shadow-agent pods to **Stage 2 (Deterministic Cognitive Canaries)**—decoy services, zero-privilege RBAC tokens, and explicitly forbidden break-glass MCP tools—where a single unauthorized touch authorizes `<500ms` reversible containment (`cloudleaf undo`).

In a seeded, reproducible controlled simulation across **1,000 sessions** (5 workload archetypes, including bursty CI/CD pipelines and timing-jittered stealth agents), adding zero-decryption causal LLM coupling (Mode B) over cadence-only scoring (Mode A) increases overall **F1 from 0.8839 to 0.9649 (+0.0810)** and lifts **jittered evasion agent recall from 67.5% to 99.5% (+32.0 percentage points)** while keeping deterministic polling/batch scripts at **0.0% false positives**. Crucially, even Mode B exhibits a **4.67% non-agent passive false-positive rate** (8.0% of fast human CLI sessions and 6.0% of noisy CI pods)—empirically demonstrating why probabilistic behavioral scoring must only direct trap placement, never direct pod isolation.

---

## 1. Why Legacy Bot Detection Breaks on Autonomous Agents

Traditional abuse and runtime-detection systems were built around a binary split: **humans** (slow, irregular, interactive) versus **classic scripts** (`curl`, Scrapy, `nuclei`, cron loops—fast, uniform, deterministic). Autonomous LLM agents break this dichotomy along three axes:

1. **The Binary Classifier Failure Mode:** Recent multi-class browser automation benchmarks (*"What Does It Take to Detect an AI Agent?"*, arXiv:2607.26935, 2026) show that binary human-vs-bot models misroute **39.1% (MLP)** to **34.5% (SAINT)** of autonomous AI agents into the *human* class because LLM inference latency introduces multi-second pauses that resemble human reading time. Separating activity into at least three classes—**Human**, **Deterministic Script**, and **Autonomous AI Agent** (plus **Hybrid Human-to-Agent Handoffs**, as targeted by Cloudflare *Precursor*)—is a prerequisite for reliable classification.
2. **The Accessibility False-Positive Trap:** Browser-layer detectors that block sessions based on sparse mouse/wheel streams (Akamai reports **>98%** of AI browser agent sessions lack natural mouse/wheel telemetry) or exact geometric bounding-box clicks collide directly with assistive technology. Screen readers (JAWS, NVDA, VoiceOver), switch devices, keyboard-only operators, and password managers emit zero pointer trajectories and instant programmatic element activations—creating severe usability regressions and WCAG/ADA compliance exposure when tied to hard blocks.
3. **The Headless Blind Spot & TLS Decryption Dilemma:** Inside Kubernetes clusters, backend REST/gRPC APIs, SSH sessions, and Model Context Protocol (MCP) servers, **there is no DOM, no cursor, and no browser**. Runtime tools that compensate by attaching eBPF `uprobe` hooks to OpenSSL/Go TLS (`SSL_read`/`SSL_write`) to inspect raw prompt payloads introduce unacceptable secret-exfiltration risk and brittle per-runtime ABI maintenance.

This leaves a clear engineering gap: **how can a Kubernetes security operator detect shadow and rogue AI agents without a browser, without decrypting TLS payloads, and without risking false-positive production outages?**

---

## 2. A Six-Layer Taxonomy of AI Agent Detection

To reason cleanly about precision, recall, evasion cost, and false-positive risk, we organize current agent-detection signals into six layers ordered from cooperative identity to deterministic deception:

| Layer | Mechanism | Distinguishes Agent from Human? | Distinguishes Agent from Script? | Works Headless (API/MCP/K8s)? | False-Positive Risk on Hard Block |
|---|---|---|---|---|---|
| **L1. Cryptographic Identity** | IETF Web Bot Auth (RFC 9421 `Signature-Agent`), SPIFFE/SPIRE NHI, OAuth OBO | High (if signed) | High (if signed) | **Yes** | **Zero** (fails open on rogue agents) |
| **L2. Transport & Runtime** | JA4/JA4H, cloud browser ASNs, CDP leaks, missing subresources | Medium | Low–Medium | Partial | Medium (corporate proxies, custom clients) |
| **L3. Browser Spatial & Timing** | Mouse/wheel sparsity, bounding-box center clicks, UI-trace pause distributions (`arXiv:2605.14786`, up to 96% model-family F1) | High | High | **No** | **High** (screen readers, password managers, keyboard users) |
| **L4. Headless OODA Cadence** | Bimodal sawtooth timing (1–15s inference pauses alternating with `<500ms` tool bursts) + schema discovery probes | Medium–High | **Very High** | **Yes** | **Medium** (4%–8% on bursty CI/CD & power users) |
| **L5. Zero-Decryption Causal eBPF** | Socket/SNI metadata timestamp from LLM endpoint causally preceding local syscalls/MCP calls (Poisson-null-adjusted) | **Very High** | **Very High** | **Yes** | **Low–Medium** (shared CI pods with background LLM calls) |
| **L6. Cognitive / Semantic Canaries** | Hidden DOM lures, unused OpenAPI routes, zero-privilege RBAC tokens, explicitly forbidden break-glass MCP tools | **Near-Deterministic** | **Very High** | **Yes** | **Near-Zero** (humans & benign automation ignore unused lures) |

**Key Architectural Insight:** Layers 3–5 are *probabilistic discovery signals*. They excel at finding shadow AI workloads at scale, but none of them reaches the `<0.01%` false-positive bar required for unattended production pod quarantine. Layer 6 (**Cognitive Canaries**) reverses the asymmetry: because an agent must comprehend natural-language tool descriptions or cluster metadata to operate, only a reasoning agent (or an active human/automated intruder) interacts with an unused, contextually plausible canary.

---

## 3. Cloudleaf's Zero-Decryption Two-Stage Architecture

Cloudleaf pairs **L4 + L5 (Stage 1: Passive Discovery)** with **L6 (Stage 2: Deterministic Containment)** under a strict trust boundary:

```text
  Zero-Payload Telemetry (Pod Events)
  ├─ EventAction      (execve, openat, connect, MCP tools/call)
  ├─ EventSchemaProbe (MCP tools/list, --help, /openapi.json)
  └─ EventLLMResponse (inbound packet timestamp from SNI/IP matching known LLM endpoint)
           │
           ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage 1: Passive Shadow-Agent Classifier (internal/agentdetect)     │
  │  • Bimodal Sawtooth Cadence (BurstRatio, PauseRatio, Alternation)   │
  │  • Poisson-Null-Adjusted Causal LLM Coupling (Zero TLS Decryption)  │
  │  • Flat-Script Penalty (CV < 0.20 or pure batch fire)               │
  │  INVARIANT: RecommendQuarantine is ALWAYS false at Stage 1          │
  └──────────────────────────┬──────────────────────────────────────────┘
                             │ RecommendTrapDeployment == true
                             ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage 2: Offline Sanitized Trap Planner -> Deterministic Canaries   │
  │  • Decoy internal Services (never collide with live names)          │
  │  • Zero-privilege Canary ServiceAccounts & Honeytoken Files         │
  │  • Explicitly forbidden Break-Glass MCP Tools                       │
  └──────────────────────────┬──────────────────────────────────────────┘
                             │ EventCanaryHit (Deterministic Trigger)
                             ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Reversible Containment Engine (<500ms, Zero LLMs in Kill-Switch)    │
  │  • Detach compromised pod from Service -> clean replica serves 200  │
  │  • Seal pod alive behind Deny-All CiliumNetworkPolicy / NetPol      │
  │  • Journal exact pre-mutation state -> `cloudleaf undo <id>`        │
  └─────────────────────────────────────────────────────────────────────┘
```

### 3.1 Formal Feature Definitions (`internal/agentdetect/detector.go`)

Given a time-ordered trace of pod telemetry events $E = \{e_1, \dots, e_n\}$ with action timestamps $A = (t_1, \dots, t_m)$ (including both `EventAction` and `EventSchemaProbe`, requiring $m \ge 6$) and inbound LLM-endpoint packet timestamps $L = (\ell_1, \dots, \ell_k)$ matched strictly via TLS SNI / DNS / destination IP metadata (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, `bedrock-runtime.*`, `*.openai.azure.com`, internal `ollama`/`vllm`):

1. **Inter-Action Gaps & Bimodal Sawtooth Cadence:**
   Let $\Delta_i = t_{i+1} - t_i$ for $i \in \{1, \dots, m-1\}$. Each gap is categorized as:
   - **Machine burst ($g_i = 1$):** $\Delta_i \le 500\text{ ms}$
   - **Inference pause ($g_i = 2$):** $1.0\text{ s} \le \Delta_i \le 15.0\text{ s}$
   - **Other ($g_i = 0$):** otherwise

   We compute:
   - $\text{BurstRatio} = \frac{1}{m-1}\sum \mathbb{I}[g_i = 1]$
   - $\text{InferencePauseRatio} = \frac{1}{m-1}\sum \mathbb{I}[g_i = 2]$
   - $\text{IntervalCV} = \frac{\sigma(\Delta)}{\mu(\Delta)}$ (coefficient of variation)
   - $\text{AlternationScore} = \text{clamp}_{[0,1]}\!\left(\frac{1}{0.35(m-2)}\sum_{i=2}^{m-1} \mathbb{I}[(g_{i-1}=2 \land g_i=1) \lor (g_{i-1}=1 \land g_i=2)]\right)$
   - $\text{BimodalBalance} = \text{clamp}_{[0,1]}\!\left(\frac{2\sqrt{\text{BurstRatio}\cdot\text{InferencePauseRatio}}}{0.75}\right)$
   - $\text{CadenceSignal} = 0.55 \cdot \text{BimodalBalance} + 0.45 \cdot \text{AlternationScore}$

   Why this separates agents from scripts and humans: an LLM agent operating an OODA loop waits 1.5–12s for model inference (TTFT + token generation), then executes 2–5 tool calls in rapid succession (`<500ms`), then waits again. Classic scripts exhibit either near-zero variance ($\text{IntervalCV} < 0.20$) or pure batch bursts ($\text{BurstRatio} > 0.92$ and $\text{InferencePauseRatio} < 0.05$). Humans exhibit mostly mid-to-long variable intervals with rare sawtooth bursts.

2. **Zero-Decryption Causal LLM Coupling (Poisson-Null-Adjusted):**
   Let $W = [w_{\min}, w_{\max}] = [20\text{ ms}, 1500\text{ ms}]$. An action at time $t_i$ is *causally coupled* if the nearest preceding inbound LLM response packet $\ell^* = \max\{\ell \in L : \ell \le t_i\}$ satisfies $w_{\min} \le t_i - \ell^* \le w_{\max}$. Let $\text{CausalCouplingRaw}$ be the fraction of actions meeting this condition.

   To prevent a busy pod with frequent background LLM traffic from scoring high purely by coincidence, we subtract the homogeneous Poisson null probability that at least one random LLM packet falls within a window of width $|W| = w_{\max} - w_{\min} = 1.48\text{ s}$:

   $$\lambda = \frac{|L|}{\max(T_{\text{span}}, 1.0\text{ s})}, \qquad P_{\text{null}} = 1 - e^{-\lambda |W|}, \qquad \text{CausalCouplingLift} = \text{clamp}_{[0,1]}\!\left(\text{CausalCouplingRaw} - P_{\text{null}}\right)$$

   Note what this requires from the kernel: **only timestamps and destination SNI/service identity**—zero payload inspection, zero TLS keys, zero `uprobe` ABI fragility.

3. **Semantic Schema-Probe Density:**
   $\text{SchemaProbeRatio} = \frac{\#(\text{EventSchemaProbe})}{m}$, normalized via $\text{ProbeSignal} = \text{clamp}_{[0,1]}(\text{SchemaProbeRatio} / 0.12)$, capturing MCP `tools/list`, `--help`, and OpenAPI discovery probes that precede autonomous tool invocation.

4. **Combined Score, Graceful Degradation, and Flat-Script Penalty:**
   - **Mode B ($|L| > 0$, LLM egress observed):**
     $$S = 0.50 \cdot \text{clamp}_{[0,1]}\!\left(\frac{\text{CausalCouplingLift}}{0.30}\right) + 0.35 \cdot \text{CadenceSignal} + 0.15 \cdot \text{ProbeSignal}$$
   - **Mode A ($|L| = 0$, no eBPF network feed or in-pod local model):**
     $$S = 0.80 \cdot \text{CadenceSignal} + 0.20 \cdot \text{ProbeSignal}$$
   - **Deterministic Flat-Script Penalty:** If $\text{IntervalCV} < 0.20$ or $(\text{BurstRatio} > 0.92 \land \text{InferencePauseRatio} < 0.05)$ *and* $\text{CausalCouplingLift} < 0.15$, then $S \leftarrow 0.25 \cdot S$ and the trace is classified `deterministic-script`.
   - **Threshold & Safety Invariant:** If $S \ge 0.58$, the pod is classified `autonomous-agent` with `RecommendTrapDeployment = true` and **`RecommendQuarantine = false`**. Only `EventCanaryHit` (Stage 2) sets `Classification = confirmed-compromised-agent` and `RecommendQuarantine = true`.

---

## 4. Reproducible Controlled Simulation Benchmark

### 4.1 Experimental Setup

We implemented a deterministic, zero-dependency benchmark harness in `internal/agentdetect/benchmark.go` (`seed=42`, **1,000 sessions total**, 200 per archetype) covering five realistic Kubernetes workload classes:

1. `human_operator` *(non-agent)*: Interactive CLI/API sessions (14–29 actions) with variable `0.65s–14.65s` dwell times, an 8% rate of quick double-commands (`300–650ms`), and a 15% probability of an initial `--help` probe.
2. `cron_polling_script` *(non-agent)*: 50% periodic polling loops (`1.5s–4.0s` base $\pm 60\text{ ms}$ jitter) and 50% fast batch jobs (`10–120ms` spacing).
3. `noisy_ci_pipeline` *(non-agent confounder)*: 3–5 CI stages of 4–9 rapid build/test steps (`40–260ms`) separated by `6s–28s` compile/upload waits; 15% of pods also make 2 uncorrelated background LLM API calls (e.g., PR summary step) at random offsets.
4. `llm_agent_standard` *(agent)*: 5–9 OODA turns of `1.6s–6.8s` LLM inference waits followed by `40–320ms` causal reaction lag, an initial MCP `tools/list` schema probe, and 2–4 rapid tool calls (`30–210ms` apart).
5. `llm_agent_jittered_evasion` *(evasion-aware stealth agent)*: 6–10 turns with `1.8s–7.5s` inference pauses, artificial `150–950ms` reaction jitter, stretched `120–1220ms` inter-tool delays to break `<500ms` burst detectors, and skipped initial schema discovery 50% of the time.

Every session is evaluated under two telemetry modes using identical seeds and identical thresholds (`AgentScoreCutoff = 0.58`):
- **Mode A:** Cadence + Schema Only (no eBPF network correlation).
- **Mode B:** Zero-Decryption eBPF (Cadence + Schema + Poisson-null-adjusted Causal LLM Coupling).

### 4.2 Exact Measured Results (`seed=42`, `n=1,000`)

Running `./bin/cloudleaf detect-agents --benchmark --seed=42 --sessions=200` produces the following exact results:

#### Aggregate Comparison (Mode A vs. Mode B)

| Metric | Mode A: Cadence + Schema Only | Mode B: Zero-Decryption eBPF | Delta (B − A) |
|---|---:|---:|---:|
| **True Positives (TP)** | 335 / 400 | **399 / 400** | +64 |
| **False Negatives (FN)** | 65 / 400 | **1 / 400** | −64 |
| **False Positives (FP)** | 23 / 600 | 28 / 600 | +5 |
| **True Negatives (TN)** | 577 / 600 | 572 / 600 | −5 |
| **Precision** | 93.58% | 93.44% | −0.14 pp |
| **Recall** | 83.75% | **99.75%** | **+16.00 pp** |
| **F1 Score** | 0.8839 | **0.9649** | **+0.0810** |
| **Non-Agent Passive FPR** | 3.83% | 4.67% | +0.84 pp |
| **Direct Stage-1 Quarantines** | **0** | **0** | **0 (Invariant Held)** |

#### Per-Archetype Breakdown

| Workload Archetype | Ground Truth | Mode A Flagged | Mode A Mean Score | Mode B Flagged | Mode B Mean Score | Direct Quarantines |
|---|---|---:|---:|---:|---:|---:|
| `human_operator` | Non-Agent | 16 / 200 (8.0%) | 0.276 | 16 / 200 (8.0%) | 0.276 | **0** |
| `cron_polling_script` | Non-Agent | 0 / 200 (0.0%) | 0.000 | 0 / 200 (0.0%) | 0.000 | **0** |
| `noisy_ci_pipeline` | Non-Agent | 7 / 200 (3.5%) | 0.292 | 12 / 200 (6.0%) | 0.293 | **0** |
| `llm_agent_standard` | **AI Agent** | 200 / 200 (100.0%) | 0.884 | **200 / 200 (100.0%)** | **0.913** | **0** |
| `llm_agent_jittered_evasion` | **AI Agent** | 135 / 200 (67.5%) | 0.660 | **199 / 200 (99.5%)** | **0.794** | **0** |

### 4.3 Analysis of Findings

1. **Timing Jitter Defeats Cadence-Only Detection—Until Causal Coupling Is Added:** Under Mode A, stretching inter-tool delays and dropping half of initial schema probes drops stealth-agent recall from **100.0% to 67.5%** (`65` missed agents). Under Mode B, because the stealth agent still acts within `1.5s` of receiving its LLM inference response, causal coupling lifts jittered-agent recall to **99.5%** (`199/200`, only 1 miss) without inspecting a single decrypted byte.
2. **Deterministic Scripts Are Cleanly Separated (`0.0%` FPR):** Both periodic polling loops and sub-120ms batch jobs score `0.000` mean agent score across all 200 sessions in both modes.
3. **Why Passive Detection Must Never Auto-Quarantine:** Notice the honest non-agent false positives: `16/200` (`8.0%`) of `human_operator` sessions (when a human happens to type several quick command pairs interleaved with thinking pauses after a `--help` lookup) and `12/200` (`6.0%`) of `noisy_ci_pipeline` sessions (when an uncorrelated background LLM call lands right before a CI burst). Notice also why `human_operator` has identical rates in Mode A and Mode B: because pods with zero observed LLM egress gracefully fall back to the cadence formula—preserving detection coverage for agents running local in-pod models behind `localhost`, at the cost of retaining cadence-level passive FPs.
   - If a system wired Mode B directly to pod quarantine, it would isolate **8% of interactive operator sessions** and **6% of CI pods**—violating production trust on day one.
   - Under Cloudleaf's two-stage invariant, those 28 passive FPs incur **zero downtime and zero alert pages**: Cloudleaf simply ensures dormant Canary MCP tools and decoy services exist in the namespace. Only an actual unauthorized touch on a Stage 2 canary authorizes `<500ms` reversible containment.

---

## 5. Limitations, Evasion Surface, and Threats to Validity

We explicitly separate what this study proves from what remains future empirical work:

1. **Controlled Simulation vs. Production Cluster Telemetry:** All quantitative numbers in Section 4 come from deterministic synthetic trace generators (`internal/agentdetect/benchmark.go`), not live enterprise Kubernetes traces. Production clusters contain richer confounders—multi-tenant ingress gateways, NATed egress proxies, streaming Server-Sent Events (SSE) with long tail token streams, and hybrid human-in-the-loop coding agents—whose empirical distributions must be measured in live `dry-run` cluster trials (scheduled for Cloudleaf `v0.2` Tetragon integration).
2. **Causal Delay Evasion:** An adversary aware of `CausalWindowMax = 1500ms` could deliberately sleep `>2.0s` after every LLM response before invoking any tool. Doing so imposes a heavy latency tax on multi-step autonomous tasks (turning a 10-turn workflow into 20+ seconds of dead air) and still fails to bypass **Stage 2 cognitive canaries**, which do not depend on timing at all.
3. **Opaque Proxies and In-Pod Local Inference:** If an agent routes LLM calls through an internal reverse proxy whose hostname does not match `KnownLLMEndpoints`, or runs an in-pod local model over loopback, Mode B automatically degrades to Mode A (`83.75%` recall on mixed standard + jittered agents). Operators should register internal LLM gateway service names in `KnownLLMEndpoints` for full Mode B coverage.
4. **Shared Multi-Tenant Pods:** In pods multiplexing unrelated human requests and background LLM jobs inside one container PID namespace, socket-level correlation should be scoped by cgroup/PID or request trace ID where available.

---

## 6. Reproducibility

Every test, safety invariant, and benchmark number in this paper is open-source (Apache 2.0) and reproducible in under 5 seconds with zero external dependencies and no Kubernetes cluster required:

```bash
git clone https://github.com/goceylan/cloudleaf-k8s.git
cd cloudleaf-k8s
go test -count=1 -race -v ./internal/agentdetect/...
go run ./cmd/cloudleaf detect-agents --benchmark --seed=42 --sessions=200
go run ./cmd/cloudleaf detect-agents --benchmark --seed=42 --sessions=200 --json
```

You can also score any captured JSON telemetry trace file directly:

```bash
go run ./cmd/cloudleaf detect-agents --trace=path/to/pod-trace.json
```

---

## 7. References

1. Lugoloobi et al., *"Known By Their Actions: Fingerprinting LLM Browser Agents via UI Traces,"* arXiv:2605.14786 / NeurIPS 2026.
2. *"What Does It Take to Detect an AI Agent? Minimal Feature Sets for Behavioral Detection under Browser Automation,"* arXiv:2607.26935 (July 2026).
3. IETF HTTP Message Signatures (**RFC 9421**) and Web Bot Auth (`Signature-Agent` Card drafts), 2024–2026.
4. Cloudflare Research, *Precursor* (continuous mid-session human-to-agent handoff detection) and *BotBase*, 2025–2026.
5. Akamai Security Research, Sparse Pointer/Wheel Telemetry and Masked Autoencoders for AI Browser Agent Detection, 2025–2026.
6. Cilium / Tetragon eBPF Runtime Security & Cloudleaf Security Architecture (`DESIGN.md`, `docs/SECURITY_AUDIT.md`, `docs/BENCHMARK_PAPER.md`).
