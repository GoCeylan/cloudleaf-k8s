# Cloudleaf — Technical Architecture & Design Specification (v0.1)

**Status:** Locked v0.1 Design  
**License:** Apache 2.0  
**Language:** Go (single static binary, zero external runtime dependencies in core)

---

## 1. Problem Statement & Thesis

Modern Kubernetes clusters already have powerful eBPF runtime detection (Falco, Tetragon, CNAPPs), yet **almost nobody turns on autonomous containment in production**. Two fears block adoption:

1. **False positives:** Behavioral rules fire on legitimate deployments, backups, scanners, and debugging—turning auto-remediation into a self-inflicted outage engine.
2. **Irreversible actions:** Deleting a compromised pod causes immediate availability impact and destroys in-memory forensic evidence, while the owning Deployment simply respawns a vulnerable replica.

**Cloudleaf's thesis:** Pair **AI-tailored cluster deception** (high-signal traps no legitimate workload ever touches) with a **100% deterministic, reversible containment state machine**.

- **Core workload:** General Kubernetes microservices (decoy internal services, canary RBAC tokens, injected honeytoken files).
- **AI-native wedge:** An **AI-Agent / MCP Trap Pack** that plants realistic canary MCP tools and fake internal credentials inside clusters running autonomous agents—catching prompt-injected agents moving laterally in milliseconds.

---

## 2. Core Architectural Principle: Strict Control / Data-Plane Split

Cloudleaf enforces a hard boundary between probabilistic AI components and deterministic security enforcement:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    OFFLINE / ASYNC AI CONTROL PLANE                     │
│                                                                         │
│  Cluster Metadata ──▶ Sanitizer ──▶ LLM Trap Planner ──▶ Deterministic  │
│  (NO secret values)   (strips PII)  (Claude/GPT/Ollama)  Validator      │
│                                                              │          │
│  Incident Evidence ────────────────▶ Async AI Triage Agent   │          │
└──────────────────────────────────────────────────────────────┼──────────┘
                                                               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               DETERMINISTIC REAL-TIME DATA PLANE (ZERO LLM)             │
│                                                                         │
│   ┌──────────────┐  ┌──────────────────┐  ┌──────────────────────────┐  │
│   │ L7 Decoy Svc │  │ K8s Audit Webhook│  │ Pluggable Tetragon eBPF  │  │
│   │ (HTTP + MCP) │  │ (Canary Tokens)  │  │ (File Honeytoken Access) │  │
│   └──────┬───────┘  └────────┬─────────┘  └────────────┬─────────────┘  │
│          └───────────────────┴─────────────────────────┘                │
│                              ▼                                          │
│              Signal Verifier & Noise Filter (0-FP Gate)                 │
│                              ▼                                          │
│             Reversible Containment Engine (<500ms)                      │
│   1. Allowlist + Circuit Breaker check (max quarantined per namespace)  │
│   2. Snapshot original Pod labels -> ContainmentRecord CRD              │
│   3. Detach Service selector labels (drains traffic; Deployment         │
│      spawns healthy replacement while compromised pod stays alive)      │
│   4. Label `cloudleaf.io/quarantined=true` + Apply Deny-All NetPol      │
│   5. `cloudleaf undo <incident-id>` restores exact prior state          │
└─────────────────────────────────────────────────────────────────────────┘
```

### Non-Negotiable Trust Boundaries
1. **Zero LLM in the hot path:** Containment decisions are strictly deterministic Go code. An attacker cannot prompt-inject their way out of isolation, and LLM latency/outages never affect runtime defense.
2. **Least-privilege metadata sanitization:** The AI Trap Planner **never** receives Kubernetes `Secret` values, pod logs, or environment variable values—only namespace names, service names, deployment labels, non-secret ConfigMap keys, and MCP tool names.
3. **Deterministic proposal guardrails:** Every AI-generated trap passes a strict validator before touching the cluster:
   - Must match RFC-1123 DNS naming rules.
   - Must never collide with any existing real Service, Secret, ServiceAccount, or MCP tool.
   - Must target only opted-in namespaces (never `kube-system`, `kube-public`, `kube-node-lease`, or `cloudleaf-system`).
   - Canary RBAC ServiceAccounts must carry **zero real cluster permissions**.
4. **Hard blast-radius circuit breakers:** Configurable caps (`maxQuarantinedPerNamespace`, `maxClusterQuarantineRatio`) prevent runaway isolation even under an adversarial trigger storm.

---

## 3. Trap Primitives & Zero-False-Positive Verification

In real clusters, legitimate infrastructure (Prometheus, Trivy, Velero, ArgoCD, Istio, kube-state-metrics) routinely lists Services/Secrets and probes TCP ports. Cloudleaf prevents false positives through three layers:

| Trap Type | How It's Planted | How It Triggers | Why Noisy Neighbors Don't Fire It |
|---|---|---|---|
| **1. L7 Decoy Service (HTTP & MCP)** | `ClusterIP` Service matching cluster naming conventions (e.g., `payments-ledger-legacy`, `internal-mcp-vault`), annotated with `prometheus.io/scrape: "false"` and mesh/GitOps opt-outs. | Intentful L7 request (non-healthcheck HTTP path, auth header, or MCP `tools/call` JSON-RPC) resolved to source Pod via K8s PodIP lookup. | Ignores passive TCP probes, `/healthz`, `/readyz`, `/metrics`, and allowlisted platform pods (`monitoring`, `kube-system`). |
| **2. Canary RBAC Token** | Zero-privilege `ServiceAccount` + projected canary token / fake kubeconfig planted in target pods. | K8s API Server Audit Webhook event showing `User == system:serviceaccount:<ns>:<canary-sa>` (or presentation of canary bearer token to decoy API). | Control-plane `LIST Secret` / `LIST ServiceAccount` by Velero/ArgoCD never authenticates *as* the canary identity. |
| **3. Injected File Honeytoken (Pluggable Tetragon eBPF)** | Realistic fake credential file (e.g., `/var/run/secrets/cloudleaf/stripe-settlement-backup.json`) mounted into workload pods. | Optional **Tetragon `TracingPolicy`** (`security_file_permission` kprobe) streaming kernel file-open events into Cloudleaf's eBPF ingestion endpoint. | Scoped to container mount namespace + exact decoy file path; legitimate app code never opens it. Works without eBPF if Tetragon isn't installed (traps 1 & 2 remain active). |

---

## 4. Reversible Containment State Machine

Every containment action transitions through an explicit, auditable state machine backed by the `ContainmentRecord` CRD (`cloudleaf.io/v1alpha1`):

```
[Active Pod]
   │  (Verified Trap Trigger)
   ▼
[Pre-Flight Gate] ──(Protected NS / Allowlisted Pod / Circuit Breaker Full)──▶ [Blocked / Alert Only]
   │  (Dry-Run Mode?) ──────────────────────────────────────────────────────▶ [DryRunRecorded]
   ▼
[Quarantined]
   • Original Pod labels persisted in `ContainmentRecord.spec.snapshot`
     AND mirrored on Pod annotation `cloudleaf.io/original-labels`
   • Service selector labels detached (e.g., `app` removed -> Pod drained
     from Endpoints; Deployment automatically spins up a healthy replica)
   • Label `cloudleaf.io/quarantined=true` + `cloudleaf.io/incident-id=<id>` applied
   • Deny-All `NetworkPolicy` (`cloudleaf-quarantine-<pod>`) created targeting that exact Pod
   │
   │  (`cloudleaf undo <incident-id>`)
   ▼
[Restored]
   • Quarantine `NetworkPolicy` deleted
   • Original Pod labels restored verbatim
   • `cloudleaf.io/*` quarantine labels & annotations removed
   • `ContainmentRecord.status.phase = Restored` with timestamp & actor
```

### Edge Cases Handled
- **Idempotency:** Duplicate triggers against an already-quarantined pod append evidence to the existing `ContainmentRecord` without overwriting the original pre-quarantine label snapshot.
- **CNI Enforcement:** Standard `NetworkPolicy` requires an enforcing CNI (Calico, Cilium, Antrea). `hack/setup-kind.sh` provisions `kind` with Calico so egress/ingress blocking is genuinely enforced in local demos.
- **Forensic Preservation:** The compromised pod stays running (isolated) so engineers can inspect `/proc`, open files, or take a CRIU checkpoint without alerting the attacker via pod termination.

---

## 5. Custom Resource Definitions (CRDs)

Group: `cloudleaf.io/v1alpha1` (manifests in `deploy/crds/cloudleaf-crds.yaml`):
1. **`DeceptionPolicy`**: Declares target namespaces, enforcement mode (`dry-run` | `enforce`), circuit breaker limits, protected/allowlisted namespaces & pod labels, and enabled trap packs (`microservices`, `ai-agent-mcp`, `ebpf-files`).
2. **`TrapSet`**: Stores the validated, AI-planned set of traps (Decoy Services, Canary Tokens, Honeytoken Files) along with planner metadata, rotation timestamp, and schema checksum.
3. **`ContainmentRecord`**: Immutable incident ledger containing trigger evidence, exact pre-quarantine Pod label snapshot, created NetworkPolicy name, AI triage summary, and restoration audit trail.

---

## 6. CLI & Subcommands (`cloudleaf`)

Single Go binary (`cmd/cloudleaf`):
- `cloudleaf plan` — Inspects cluster metadata (sanitized), invokes LLM planner (or deterministic offline fallback), runs deterministic validator, prints a human-readable diff.
- `cloudleaf apply` — Materializes a validated `TrapSet` into the cluster.
- `cloudleaf operator` — Runs the deterministic containment engine + L7 HTTP/MCP decoy server + K8s Audit Webhook + Tetragon eBPF event receiver.
- `cloudleaf incidents` — Lists active & restored `ContainmentRecord`s with latency and forensic summaries.
- `cloudleaf undo <incident-id>` — Reverses containment for an incident and verifies state restoration.
- `cloudleaf demo` — Runs a self-contained, live-network local demonstration (real HTTP/MCP decoy server + noisy-neighbor 0-FP benchmark + classic RCE attack + prompt-injected AI agent attack + sub-millisecond containment + `undo` verification).

---

## 7. Validation & Benchmark Goals

To prove Cloudleaf's claims credibly for both engineering teams and investors:
1. **False-Positive Rate:** `0` quarantines under continuous background traffic from simulated Prometheus scraping, `/healthz` probes, and Trivy/inventory API listing.
2. **Containment Latency:** `<500ms` p99 in live `kind` cluster (`<5ms` in local in-memory state machine) from trap trigger to Deny-All NetworkPolicy + Service label detach.
3. **Zero-Downtime Replacement:** `frontend` → `payments-api` stays `200 OK` while the compromised `payments-api` pod is quarantined and replaced.
4. **Reversibility:** `cloudleaf undo <id>` restores 100% of original Pod labels and removes quarantine policies with zero orphaned resources.

---

## 8. Roadmap (v0.2–v0.3)

### v0.2 — Empirical Benchmarks & Deep Forensic Freeze
- **Published Benchmark Results:** Execute the pre-registered protocols in `docs/BENCHMARK_PAPER.md` (100-Benign vs. 20-Prompt-Injection MCP Canary Eval and `kindnet` vs. `Calico iptables` vs. `Calico eBPF` vs. `Cilium eBPF` active-socket cutoff).
- **Optional Reversible Process Freeze (`cgroup.freeze`):** Pause threads and open sockets mid-flight on legacy iptables CNIs without destroying memory forensics; `cloudleaf undo` writes `0` to resume cleanly.
- **Automated Trap Rotation:** Periodic background rotation of canary tokens, file honeytokens, and decoy names synchronized with Deployment rollouts.

### v0.3 — Identity-Scoped Perimeter Canaries (Kubernetes Gateway API / Envoy)
Extend Cloudleaf from in-cluster post-breach containment to the **public API edge** without compromising zero false positives or inline latency budgets:
- **App-Specific Lures (Not Generic Fuzz Paths):** Materialize cluster-matched decoy API routes (e.g., `/api/v2/settlement-export` or canary MCP endpoints) advertised via realistic lures rather than `/wp-admin`—filtering out internet background scanner noise (Shodan/Censys).
- **Surgical Credential/Session Containment (Never Global NAT IP Bans):**
  - Unauthenticated scanner hits decoy → telemetry + optional tarpit/step-up challenge (zero collateral impact on corporate VPN/CGNAT users).
  - Authenticated JWT, API key, or AI-agent token hits decoy → deterministic, **100% reversible token/session quarantine** at Envoy/Gateway API, recorded in the same `ContainmentRecord` ledger and reversed via `cloudleaf undo`.
- **Fail-Open Edge Contract:** Edge filters run out-of-band or strict fail-open (`<1ms` overhead) so Cloudleaf never blocks legitimate revenue traffic.
