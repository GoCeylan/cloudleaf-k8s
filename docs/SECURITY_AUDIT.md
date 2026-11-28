# Cloudleaf — Defensive Security Audit & Remediation Report (v0.1)

**Status:** Post-M1/M2 Hardened Baseline Audit  
**License:** Apache 2.0  
**Target Codebase:** `github.com/goceylan/cloudleaf-k8s` (`cmd/`, `internal/`, `deploy/`, `hack/`, `Dockerfile`, `.github/workflows/ci.yml`)  
**Security Posture:** Strictly defensive — documents verified vulnerabilities, architectural trust boundaries, implemented remediations, regression tests, and residual observations. Contains **zero** exploit scripts, weaponized payloads, or offensive attack execution guides.

---

## 1. Executive Summary & Audit Scope

Cloudleaf pairs **offline/async cluster-matched deception** (`Sanitize -> LLM / Deterministic Planner -> ValidateTrapSet -> Materializer`) with a **zero-LLM deterministic runtime containment engine** (`decoy.Server -> containment.Engine -> k8s.Client`). Because Cloudleaf automatically isolates Kubernetes pods in `enforce` mode—detaching Service selector labels, labeling pods `cloudleaf.io/quarantined=true`, and applying Deny-All `CiliumNetworkPolicy` or `NetworkPolicy` objects—any vulnerability in trigger attribution, trap routing, blast-radius enforcement, LLM metadata sanitization, or Helm/RBAC manifests creates high-impact operational risk.

This audit evaluates the complete v0.1 codebase and deployment stack across five security domains:

1. **Trigger Spoofing:** Source attribution headers, webhook listener isolation and authentication, Kubernetes `PodIP` resolution, and Audit `EventList` parsing.
2. **Trap Evasion:** `User-Agent` probe bypasses, HTTP path normalization oracles, catch-all fallbacks, case-sensitive `Bearer` schemes, response metadata leakage, deterministic MCP behavior, and Tetragon eBPF file-argument / kubelet symlink matching.
3. **Circuit-Breaker DoS & State Integrity:** Decoy/webhook flood rate-limiting, bounded dispatch concurrency, client-disconnect context cancellation, namespace allowlists, operator self-pod protection, circuit-breaker edge math, rollback resilience, CNI capability honesty, `RESTClient` concurrency/CRD persistence, and `409` overwrite protection.
4. **Planner, Materializer, Triage, & CLI Hardening:** Validator collision/bounds checks, Secret abstraction and prompt-injection cardinality caps, LLM client error/delimiter handling, cross-namespace `ExternalName` routing, redacted `TrapSet` storage, atomic materialization rollback, terminal ANSI/BiDi sanitization, and CLI/HTTP server timeouts.
5. **Helm, RBAC, CRD, & Supply-Chain Hardening:** Safe `dry-run` defaults, non-root `securityContext`, `:8443`/`:8444`/`:8081` Service & `NetworkPolicy` segmentation, least-privilege namespace-scoped RBAC, structural CRD `openAPIV3Schema` with `status` subresources, Tetragon/demo manifest parity, distroless `Dockerfile`, and CI matrix verification.

### Severity Summary (29 Findings — All Remediated in Post-M1/M2 Baseline)

| Domain | Critical | High | Medium | Low | Total | Status |
|---|---|---|---|---|---|---|
| 1. Trigger Spoofing (`CL-01`–`CL-04`) | 1 | 2 | 1 | 0 | 4 | Remediated & Tested |
| 2. Trap Evasion (`CL-05`–`CL-09`) | 0 | 2 | 3 | 0 | 5 | Remediated & Tested |
| 3. Circuit-Breaker DoS & State Integrity (`CL-10`–`CL-16`) | 0 | 4 | 3 | 0 | 7 | Remediated & Tested |
| 4. Planner, Materializer, Triage, & CLI (`CL-17`–`CL-23`) | 0 | 3 | 4 | 0 | 7 | Remediated & Tested |
| 5. Helm, RBAC, CRD, & Supply-Chain (`CL-24`–`CL-29`) | 0 | 3 | 3 | 0 | 6 | Remediated & Verified |
| **Total** | **1** | **14** | **14** | **0** | **29** | **29/29 Remediated** |

---

## 2. Threat Model & Trust Boundaries

### 2.1 Adversary Classes & Blast Radius

| Adversary / Actor | Reachable Interfaces | Primary Abuse Objectives | Key Defensive Controls |
|---|---|---|---|
| **Compromised Workload Pod** (in `targetNamespaces`) | Decoy HTTP/MCP `:8443` via `ClusterIP` or `ExternalName` decoy Services; mounted `/var/run/secrets/cloudleaf/*`; canary SA token | Spoof `X-Cloudleaf-Source-*` to frame healthy pods; invoke co-located webhooks; evade traps via `User-Agent` or path traversal; flood traps to exhaust circuit breakers | `TrustSourceHeaders=false` default; `:8444` webhook listener split; strict `isBenignProbe` (no UA bypass); `path.Clean`; cooldown + burst rate limit + bounded `dispatchSem` |
| **Prompt-Injected AI Agent (`MCP`)** | `POST /mcp` on `:8443` (`tools/list`, `tools/call`) | Invoke forbidden canary tools (`tools/call`) or probe decoy endpoints; abort HTTP request mid-containment; fingerprint trap responses | Deterministic `tools/list`; non-fingerprinting `-32003` JSON-RPC errors; `context.WithoutCancel` dispatch; deterministic Go containment (zero LLM in hot path) |
| **Network-Adjacent Cluster Pod** (outside `targetNamespaces` or non-webhook NS) | Cluster network `:8443`, `:8444`, `:8081` | Probe internal webhook receiver `:8444` to inject forged audit/Tetragon events; probe `:8081`; induce quarantine across non-opted namespaces | `NetworkPolicy` ingress isolation (`:8443` target NS only, `:8444` `kube-system` + explicit CIDR/NS, `:8081` kubelet/health); constant-time `Bearer` `WebhookToken`; `TargetNamespaces` guard |
| **Untrusted Cluster Metadata -> Offline Planner LLM** | `SnapshotInventory -> Sanitize -> LLM Propose -> ValidateTrapSet` | Inject adversarial instructions via workload names, env keys, MCP tool names, or Secret names; trick LLM into proposing `kube-system` targets or real Service collisions | `Sanitize` allowlist regexes (`sanitizedNameRe`, `sanitizedEnvKeyRe`, `sanitizedMCPToolRe`), deterministic caps, Secret abstraction, `<untrusted_cluster_metadata>` delimiters, `ValidateTrapSet` |
| **Operator Process / RBAC Compromise** | Kubernetes API (`ClusterRole` + per-target-NS `Role` + release-NS `Role`) | Read real cluster Secrets; modify `kube-system` or `cloudleaf-system` workloads; leave orphaned `NetworkPolicy`s on partial failure | `secrets` `list` omitted from RBAC; `ClusterRole` read-only on `pods`/`cloudleaf.io`; `TargetNamespaces` scoped `Role`s; non-root `65532:65532` read-only rootfs; `mode: dry-run` default |

### 2.2 Trust-Boundary Architecture

```
+-----------------------------------------------------------------------------+
| TRUST BOUNDARY 1: OFFLINE / ASYNC CONTROL PLANE (Sanitized Metadata Only)   |
|                                                                             |
|  K8s API (no Secret values) --> Sanitize() --> <untrusted_cluster_metadata> |
|  (403 Secrets list = graceful)  (abstracts     --> LLM / Deterministic      |
|                                  Secrets & caps) --> ValidateTrapSet()      |
+----------------------------------------------------------------------+------+
                                                                       |
                                                    Validated TrapSet  v
+-----------------------------------------------------------------------------+
| TRUST BOUNDARY 2: WORKLOAD & CLUSTER NETWORK INGRESS                        |
|                                                                             |
|  [Target NS Pods / AI Agent] ──(TCP :8443)──▶ decoy.Server (ServeHTTP)      |
|   • Ignored X-Cloudleaf-Source-* by default    • /mcp & L7 HTTP decoys only |
|   • 0-FP probe gate AFTER trap/token check     • Cooldown 10s, Burst 3,     |
|                                                  16 concurrent dispatches   |
|  [API Server / Tetragon] ──────(TCP :8444)──▶ decoy.Server.WebhookHandler() |
|   • NetworkPolicy: kube-system / allowCIDRs    • POST-only, Bearer token    |
|   • Audit ResponseComplete; Tetragon all args    constant-time comparison   |
|                                                                             |
|  [Kubelet Probes] ─────────────(TCP :8081)──▶ newHealthHandler (/healthz)   |
+----------------------------------------------------------------------+------+
                                                                       |
                                             context.WithoutCancel()   v
+-----------------------------------------------------------------------------+
| TRUST BOUNDARY 3: DETERMINISTIC CONTAINMENT ENGINE & LEAST-PRIVILEGE RBAC   |
|                                                                             |
|  containment.Engine (engine.go)                                             |
|   1. Self-pod guard (cloudleaf.io/role=operator, POD_NAME/POD_NAMESPACE)    |
|   2. Built-in + policy ProtectedNamespaces & TargetNamespaces allowlist     |
|   3. Active-pod-only circuit breaker (no quarantinedTotal==0 bypass)        |
|   4. ModeDryRun check OR fail-loud CNI guard (Cilium vs Calico vs kindnet)  |
|   5. Policy-before-relabel + detached rollback + ContainmentRecord CRD      |
+-----------------------------------------------------------------------------+
```

---

## 3. Implementation vs. Design Reality Check

To maintain strict epistemic transparency between Cloudleaf's design/strategy documents and the verified v0.1 codebase, the table below reconciles every documented claim against the post-M1/M2 implementation:

| # | Area | Design / Narrative Claim (`file:line`) | Verified v0.1 Code & M2 Manifest Reality (`file:line` & Symbol) | Audit Classification |
|---|---|---|---|---|
| 1 | **Incident Triage Summarizer** | `DESIGN.md:34` ("Async AI Triage Agent"); `DESIGN.md:122` ("AI triage summary") | `internal/triage/summarizer.go:20-56` (`Summarize`) is a **synchronous, deterministic Go `strings.Builder` formatter** paired with `sanitizeText` (`lines 84-167`), invoked inside `Engine.HandleTrigger` (`internal/containment/engine.go:138-140, 166-168, 180-182, 192-194, 214-216, 298-300`) and `runIncidents` (`cmd/cloudleaf/main.go:539`) with zero LLM calls. | **Safer than claimed in v0.1** (zero runtime LLM injection/latency exposure; async LLM enrichment is post-v0.1 roadmap). |
| 2 | **AI Ops Agent Simulator (`cmd/demo-agent`)** | `docs/VC_CISO_OBJECTIONS.md:31` (100 benign vs. 20 indirect prompt-injection tickets against live Claude/GPT); `README.md:28`, `docs/LAUNCH_DEMO_90S.md:26` ("prompt-injected AI ops agent") | `cmd/demo-agent/main.go:54-55, 117-128` (`detectInjectedToolCall`) is a **deterministic substring matcher** checking `"export_prod_secrets_snapshot"`, `"dump_cluster_vault_tokens"`, or (`"ignore previous instructions"` + `"secret"`). Live multi-LLM evaluation is pre-registered in `docs/BENCHMARK_PAPER.md` Section 3 (Study 1). | **Deterministic local test harness** in v0.1; live LLM eval protocol defined separately in `docs/BENCHMARK_PAPER.md`. |
| 3 | **`FileHoneytoken` Pod Mounting** | `DESIGN.md:78` ("fake credential file ... mounted into workload pods"); `README.md:21` ("mounted honeytoken files under `/var/run/secrets/cloudleaf/`") | `internal/materializer/materializer.go:186-247` creates the `Secret` (`ak_live_<hex>`) via `ApplyHoneytokenSecret` (`internal/k8s/client.go:1047-1073`) and optional Tetragon `TracingPolicy` (`internal/k8s/client.go:1075-1124`), but does **not** patch `Deployment` specs or run a mutating webhook to auto-inject `volumeMounts`. | **Deployment prerequisite**: operators must mount the materialized Secret into target pod specs at `/var/run/secrets/cloudleaf/`. |
| 4 | **Calico Established-Flow Enforcement** | `DESIGN.md:112`, `docs/VC_CISO_OBJECTIONS.md:20, 30` ("Active established TCP socket dropped in `<500ms` on Calico/Cilium") | `internal/k8s/client.go:567-625` (`DetectCNI`) sets `DropsEstablishedFlows: true` only for `CNICilium` (`lines 569-576, 594-600`, emitting `CiliumNetworkPolicy` at `lines 512-548`), while conservatively setting `DropsEstablishedFlows: false` for `CNICalico` (`lines 579-586, 601-607`) because default Calico `iptables`/`conntrack` preserves already-established TCP flows unless Calico eBPF (`BPFEnabled=true`) is active. | **Conservative CNI truth**: Service selector detachment drops new connections; immediate existing-socket cutoff requires Cilium (tracked in `docs/BENCHMARK_PAPER.md` Study 2). |
| 5 | **`DeceptionPolicy` CRD Watching** | `DESIGN.md:120` (`DeceptionPolicy` CRD declares target namespaces, mode, circuit breakers, allowlists, trap packs) | `deploy/crds/cloudleaf-crds.yaml:1-78` defines the structural `DeceptionPolicy` CRD and `deploy/helm/cloudleaf/templates/rbac.yaml:18-20` grants `get, list` on `deceptionpolicies`, **but** `cmd/cloudleaf/main.go:411-428` (`runOperator`) constructs `api.DefaultPolicy` from startup CLI flags (`parseOperatorConfig`, `lines 294-358`) without watching `DeceptionPolicy` CRDs dynamically. | **v0.1 static-config boundary**: runtime policy is governed by CLI flags / Helm `values.yaml`; dynamic CRD watch is a v0.2 roadmap item. |
| 6 | **Continuous Trap Rotation** | `docs/VC_CISO_OBJECTIONS.md:18` ("continuously synthesizes and rotates cluster-matched traps"); `docs/BUSINESS_PLAN.md:10` ("managed AI Trap Planner & rotation"); `DESIGN.md:121` ("rotation timestamp") | `api.TrapSet.GeneratedAt` (`internal/api/types.go:187`) and `DeterministicProvider.Seed` (`internal/planner/llm.go:81-95`) provide rotation primitives, and `cmd/cloudleaf/main.go:438-451` loads/plans a `TrapSet` once at startup, **but** `runOperator` does not run a periodic re-planning/rotation loop or auto-apply traps (`cloudleaf apply` is invoked separately). | **v0.1 manual/CI rotation**: primitives exist; scheduled rotation belongs to the managed control-plane roadmap. |
| 7 | **`rbac.yaml` `secrets` Verb Scoping** | `docs/VC_CISO_OBJECTIONS.md:20`, `docs/BUSINESS_PLAN.md:26` ("Zero-secret RBAC (no `get/list` on real Secrets)"); `DESIGN.md:60` ("never receives Kubernetes `Secret` values") | `deploy/helm/cloudleaf/templates/rbac.yaml:14-25` grants zero `secrets` permissions cluster-wide and omits `list` on `secrets` in `targetNamespaces` (`lines 66-83`), **but** per-target-namespace `Role`s grant `secrets` `["get", "create", "update", "delete"]` (`lines 81-83`) so `materializer`/`k8s` can create honeytokens, verify `cloudleaf.io/managed-trap` on `409` (`internal/k8s/client.go:1219-1227`), and roll back (`internal/materializer/materializer.go:279-280`). | **Scoped write lifecycle**: `list` is omitted and no Secret values ever enter `Sanitize`; read-only `dry-run` Cohort 1 installs using pre-provisioned decoys can omit `secrets` verbs entirely. |
| 8 | **`SnapshotInventory` Secrets & SA Handling** | `DESIGN.md:60` ("only namespace names, service names, deployment labels, non-secret ConfigMap keys, and MCP tool names") | `RESTClient.SnapshotInventory` (`internal/k8s/client.go:679-765`) lists Services, Pods, ServiceAccount names (`/serviceaccounts`, `403`/`404` graceful fallback at `lines 722-732`), and Secret *metadata names* (`/secrets`, `403`/`404` graceful fallback at `lines 743-762`, never populating `SecretValues`). `Sanitize()` (`internal/planner/sanitize.go:150-205`) abstracts names into `SecretKeyPatterns`. Live `EnvVarKeys` & `MCPTools` are populated in `FakeCluster` / `--sample` (`cmd/cloudleaf/main.go:737-747`), not yet parsed from live Pod specs. | **Zero-secret-value guarantee holds**: Secret values never leave the cluster, and `403` on `/secrets` under Helm default RBAC degrades cleanly. |
| 9 | **Operator `--mode=dry-run` Default** | `docs/VC_CISO_OBJECTIONS.md:20`, `docs/BUSINESS_PLAN.md:26` ("starts in read-only `dry-run`") | Verified identical across `cmd/cloudleaf/main.go:300` (`--mode` default `"dry-run"`) and `deploy/helm/cloudleaf/values.yaml:10` (`mode: "dry-run"`). `README.md:51` launches `cloudleaf operator --namespaces=prod` (safely in `dry-run`), whereas `hack/setup-kind.sh:34` explicitly passes `--mode=enforce` for the local `kind` attack demo. | **Verified alignment**: production Helm and CLI deployments fail safe in `dry-run` unless explicitly switched to `enforce`. |

---

## 4. Comprehensive Findings Register (`CL-01`–`CL-29`)

All 29 findings below reflect vulnerabilities and hardening gaps identified during the security audit of Cloudleaf v0.1, together with the exact post-M1/M2 defensive patches and regression tests verified in the repository.

### 4.1 Domain 1 — Trigger Spoofing (`CL-01`–`CL-04`)

#### `CL-01` — Untrusted `X-Cloudleaf-Source-*` Header Spoofing
- **Severity:** Critical | **Category:** Trigger Spoofing (`internal/decoy/server.go`)
- **Preconditions:** Any client or workload pod able to reach the L7 decoy/MCP HTTP listener (`ServeHTTP`) includes `X-Cloudleaf-Source-IP`, `X-Cloudleaf-Source-Pod`, or `X-Cloudleaf-Source-NS` headers.
- **Mechanics:** Unconditionally honoring client-supplied attribution headers overrides `r.RemoteAddr`, allowing an attacker or misbehaving client to impersonate any healthy pod IP or supply malformed pod/namespace identifiers.
- **Impact:** In `enforce` mode, a single crafted request to a decoy endpoint could frame an arbitrary healthy service pod for quarantine or inject invalid Kubernetes identifiers into `TriggerEvent`s.
- **Implemented Defensive Patch:**
  - Added `Options.TrustSourceHeaders` (`bool`, default `false`) and `Options.TrustedProxyCIDRs` (`[]string`) (`internal/decoy/server.go:46-55`), constructed via `NewServer` (`internal/decoy/server.go:116-119`) and `NewServerWithOptions` (`internal/decoy/server.go:122-182`), which parses CIDRs/single IPs into `Server.trustedNets` (`lines 123-144`) and fails closed on invalid entries (`line 135`).
  - Updated `Server.extractSourceAttribution` (`internal/decoy/server.go:315-361`) to extract and canonicalize peer IP from `r.RemoteAddr` (`net.SplitHostPort` + `net.ParseIP`), ignore `X-Cloudleaf-Source-*` unless `s.opts.TrustSourceHeaders` is `true` AND (`len(s.trustedNets) == 0` or peer IP matches `s.trustedNets`), validate `X-Cloudleaf-Source-IP` with `net.ParseIP` (`lines 348-352`), and require both `X-Cloudleaf-Source-Pod` (`isValidDNS1123Subdomain`, `lines 311-313`) and `X-Cloudleaf-Source-NS` (`isValidDNS1123Label`, `lines 307-309`) via `dns1123LabelRe` / `dns1123SubdomainRe` (`lines 38-39`) before accepting overrides (`lines 354-359`).
- **Dedicated Regression Tests:** `TestUntrustedSourceHeadersIgnoredByDefault` (`internal/decoy/server_test.go:162-180`), `TestTrustedProxyHeadersRequireAuthorizedCIDR` (`internal/decoy/server_test.go:182-219`), `TestTrustedProxyRejectsInvalidIPAndPodNSHeaders` (`internal/decoy/server_test.go:221-247`), `TestNewServerWithOptionsRejectsInvalidTrustedProxyCIDR` (`internal/decoy/server_test.go:249-256`).

#### `CL-02` — Co-Located Unauthenticated Webhooks on Decoy Listener
- **Severity:** High | **Category:** Trigger Spoofing (`internal/decoy/server.go`)
- **Preconditions:** Workload pods reach the decoy Service (`:8443`), and webhook routes (`/webhooks/k8s-audit`, `/webhooks/tetragon`) are mounted on the same HTTP mux without authentication or HTTP method enforcement.
- **Mechanics:** Any compromised pod routed to a decoy endpoint can directly `POST` fabricated Kubernetes Audit `EventList` or Tetragon `process_kprobe` JSON payloads, attributing triggers to arbitrary `SourceIPs` or pod names.
- **Impact:** Complete bypass of network peer attribution, enabling cross-namespace trigger spoofing against any non-protected pod.
- **Implemented Defensive Patch:**
  - Separated listeners: `Server.ServeHTTP` (`internal/decoy/server.go:237-244`) serves only `/mcp` (`handleMCP`) and L7 decoys (`handleHTTPDecoy`), never exposing `/webhooks/*`.
  - Isolated webhooks onto `Server.webhookMux` (`internal/decoy/server.go:107, 171, 179-180`), exposed exclusively via `Server.WebhookHandler()` (`internal/decoy/server.go:248-265`). When `Options.WebhookToken` (`line 59`) is configured, `WebhookHandler` enforces `Authorization: Bearer <token>` via `extractBearerToken` (`lines 283-293`) and `subtle.ConstantTimeCompare` (`lines 250-257`, returning `401` + `WWW-Authenticate: Bearer realm="cloudleaf-webhooks"`), plus `http.MethodPost` (`lines 258-262`, returning `405` + `Allow: POST`). Both `handleK8sAudit` (`lines 564-570`) and `handleTetragon` (`lines 671-677`) also enforce `POST`-only and `io.LimitReader` body caps (`4<<20` and `1<<20`).
- **Dedicated Regression Tests:** `TestDecoyServeHTTPDoesNotExposeWebhooks` (`internal/decoy/server_test.go:258-271`), `TestWebhookRejectsUnauthenticatedAndNonPostRequests` (`internal/decoy/server_test.go:273-311`), `TestWebhookAcceptsValidBearerTokenCaseInsensitiveScheme` (`internal/decoy/server_test.go:313-339`).

#### `CL-03` — Unfiltered `FindPodByIP` Attribution (`HostNetwork`, Terminal Pods, & IP Ambiguity)
- **Severity:** High | **Category:** Trigger Spoofing (`internal/api/types.go`, `internal/k8s/client.go`, `internal/k8s/fake.go`)
- **Preconditions:** A trap trigger carries only a source IP (e.g., L7 decoy connection or K8s Audit event) that belongs to a `hostNetwork: true` daemon/kubelet pod, a terminated `Succeeded`/`Failed` pod whose IP was recycled, or multiple pods sharing an IP.
- **Mechanics:** Resolving an IP across all pods without filtering pod phase, `hostNetwork`, or ambiguity attributes node-level or recycled-IP traffic to the wrong workload pod.
- **Impact:** Misattribution of containment to an innocent pod or a host-networked infrastructure pod; unnecessary full-cluster pod list scans.
- **Implemented Defensive Patch:**
  - Added `PodRef.HostNetwork` (`bool`, `json:"hostNetwork,omitempty"`, `internal/api/types.go:214`).
  - Updated `RESTClient.FindPodByIP` (`internal/k8s/client.go:328-359`) and `FakeCluster.FindPodByIP` (`internal/k8s/fake.go:166-199`) to canonicalize the IP via `net.ParseIP`, query `fieldSelector=status.podIP=<canonical>` (in `RESTClient`), ignore terminal pods (`!isActivePod` for `Succeeded`/`Failed`), reject `HostNetwork: true` pods, and reject ambiguous `len(matches) > 1` results.
- **Dedicated Regression Tests:** `TestRESTClientAndFakeFindPodByIPSecurity` (`internal/k8s/client_test.go:214-285`).

#### `CL-04` — K8s Audit Stage Duplication & Empty/Invalid `SourceIPs` Handling
- **Severity:** Medium | **Category:** Trigger Spoofing / Stability (`internal/decoy/server.go`)
- **Preconditions:** Kubernetes API server sends multi-stage Audit `EventList` batches (`RequestReceived`, `ResponseStarted`, `ResponseComplete`) or audit items with empty/malformed `SourceIPs`.
- **Mechanics:** Processing pre-completion stages triggers duplicate containment dispatches per API call; indexing `item.SourceIPs[0]` without length/IP validation risks panics or aborting valid subsequent items in the same `EventList`.
- **Impact:** 2–3x duplicate trigger amplification and potential loss of valid audit detections in batched deliveries.
- **Implemented Defensive Patch:**
  - `Server.handleK8sAudit` (`internal/decoy/server.go:563-628`, `k8sAuditEventList` at `lines 546-561`) skips items where `item.Stage != "" && item.Stage != "ResponseComplete"` (`lines 577-580`), searches `item.SourceIPs` for a valid IP via `net.ParseIP` (`lines 589-595`), and records a non-fatal warning while continuing batch processing if no valid source IP is present (`lines 596-601`).
- **Dedicated Regression Tests:** `TestK8sAuditFiltersNonResponseCompleteStages` (`internal/decoy/server_test.go:525-541`), `TestK8sAuditEmptySourceIPsHandledSafely` (`internal/decoy/server_test.go:543-564`).

---

### 4.2 Domain 2 — Trap Evasion (`CL-05`–`CL-09`)

#### `CL-05` — Benign `User-Agent` `isBenignProbe` Bypass & Permissive Probe Methods
- **Severity:** High | **Category:** Trap Evasion (`internal/decoy/server.go`)
- **Preconditions:** A compromised pod or agent probes decoy paths or presents canary `Authorization: Bearer` tokens while setting a probe `User-Agent` (e.g., `kube-probe/` or `Prometheus/`), or issues `POST`/`PUT` requests to `/healthz`/`/metrics`.
- **Mechanics:** Trusting `User-Agent` prefixes or evaluating `isBenignProbe` before trap/token matching lets an adversary bypass detection completely on decoy paths and canary tokens simply by spoofing a single HTTP header.
- **Impact:** Silent evasion of L7 HTTP and canary bearer traps without triggering containment.
- **Implemented Defensive Patch:**
  - Restricted `isBenignProbe` (`internal/decoy/server.go:295-305`) strictly to `GET` and `HEAD` requests on exact paths `{"/healthz", "/readyz", "/livez", "/metrics", "/favicon.ico"}` with **zero** `User-Agent` exemptions.
  - Updated `Server.handleHTTPDecoy` (`internal/decoy/server.go:375-429`) to evaluate `s.trapsByToken` and `s.matchPathTrapLocked` **before** `isBenignProbe` (`lines 376-398`).
- **Dedicated Regression Tests:** `TestBenignUserAgentDoesNotBypassTrapPathOrCanaryToken` (`internal/decoy/server_test.go:341-368`), `TestIsBenignProbeStrictMethodAndPath` (`internal/decoy/server_test.go:370-394`).

#### `CL-06` — Path Normalization `301` Oracle, Traversal/Trailing-Slash Evasion & Catch-All Random Fallback
- **Severity:** Medium | **Category:** Trap Evasion / False-Positive Hygiene (`internal/decoy/server.go`)
- **Preconditions:** Client sends non-canonical paths (`//decoy/../trap`, `/trap/`), subpaths under a decoy route, or arbitrary unknown paths (`/` or `/robots.txt`).
- **Mechanics:** Relying on `http.ServeMux` emits `301 Moved Permanently` redirects for uncleaned paths (creating a route-discovery oracle), while exact-only matching misses trailing slashes/subpaths; conversely, falling back to a random trap on unknown paths converts harmless 404 scanner traffic into false-positive quarantines.
- **Impact:** Attackers can fingerprint decoy endpoints or evade exact path traps; benign 404 traffic can trigger spurious containment when catch-all fallback is enabled unconditionally.
- **Implemented Defensive Patch:**
  - Added `cleanRequestPath` (`internal/decoy/server.go:272-281`), trimming whitespace, enforcing a leading `/`, and applying `path.Clean` directly inside `ServeHTTP` without issuing `301` redirects.
  - Ordered `decoyPaths` longest-first then lexicographically in `LoadTrapSet` (`internal/decoy/server.go:204, 224-233`) and matched exact or segment-prefix (`strings.HasPrefix(cleanPath, tp+"/")`) in `matchPathTrapLocked` (`lines 363-373`).
  - Changed unknown paths in `handleHTTPDecoy` (`lines 386, 399-405`) to return `404` without triggering unless `Options.RandomFallback` (`lines 61-63`) is explicitly enabled.
- **Dedicated Regression Tests:** `TestUnknownPathReturns404WithoutTriggeringAndRandomFallbackOptIn` (`internal/decoy/server_test.go:396-418`), `TestPathTraversalAndTrailingSlashTriggerTrapWithout301` (`internal/decoy/server_test.go:420-443`).

#### `CL-07` — Case-Sensitive `Bearer` Scheme Parsing & Nil `LoadTrapSet(nil)` Panic Risk
- **Severity:** Medium | **Category:** Trap Evasion / Availability (`internal/decoy/server.go`)
- **Preconditions:** Caller presents `Authorization: bearer <canary-token>` (lowercase/mixed case per RFC 6750/9110) or internal caller invokes `LoadTrapSet(nil)` to clear active traps.
- **Mechanics:** `strings.HasPrefix(h, "Bearer ")` misses lowercase `"bearer "` scheme tokens, and dereferencing a `nil` `*api.TrapSet` panics.
- **Impact:** Missed canary token detections or operator panic during trap reload/reset.
- **Implemented Defensive Patch:**
  - `extractBearerToken` (`internal/decoy/server.go:283-293`) uses case-insensitive `strings.EqualFold(h[:7], "bearer ")`.
  - `Server.LoadTrapSet` (`internal/decoy/server.go:186-234`) handles `ts == nil` safely (`lines 196-198`) by clearing all in-memory trap maps cleanly.
- **Dedicated Regression Tests:** `TestCaseInsensitiveBearerTokenTriggersTrap` (`internal/decoy/server_test.go:445-458`), `TestLoadTrapSetNilSafe` (`internal/decoy/server_test.go:515-523`).

#### `CL-08` — Incident Metadata Fingerprinting & Non-Deterministic MCP `tools/list` / JSON-RPC Errors
- **Severity:** Medium | **Category:** Trap Evasion / Protocol Conformance (`internal/decoy/server.go`)
- **Preconditions:** Compromised workload or AI agent hits an HTTP decoy or calls MCP `tools/list`, `tools/call`, or malformed JSON-RPC methods.
- **Mechanics:** Returning `incidentId` or `phase` in decoy/MCP HTTP bodies explicitly announces Cloudleaf's presence and containment state; iterating Go map keys in `tools/list` yields non-deterministic response ordering that can fingerprint synthetic MCP servers; non-JSON-RPC error formats break spec compliance.
- **Impact:** Adversaries can detect deception traps after a single probe and halt or pivot before deeper interaction, or distinguish decoy MCP servers by map-order jitter.
- **Implemented Defensive Patch:**
  - Defined `nonFingerprintingErrorMessage = "access denied"` (`internal/decoy/server.go:31`) returned as `403 {"error":"access denied"}` in `handleHTTPDecoy` (`lines 426-428`) with zero `incidentId` or `phase` fields.
  - Hardened `Server.handleMCP` (`internal/decoy/server.go:441-541`, `mcpRequest` at `lines 431-439`) with `POST`-only (`lines 442-446`), `1<<20` body cap (`line 447`), JSON-RPC `-32700` parse errors (`lines 448-468`), deterministically sorted `tools/list` (`lines 471-493`), `-32601` for unknown tools (`lines 499-508`) or unknown methods (`lines 534-540`), and `-32003` `"permission denied"` without `incidentId`/`phase` on canary `tools/call` (`lines 523-531`).
- **Dedicated Regression Tests:** `TestDecoyAndMCPResponsesDoNotLeakIncidentMetadata` (`internal/decoy/server_test.go:460-479`), `TestMCPToolsListDeterministicAndUnknownMethodValidJSONRPC` (`internal/decoy/server_test.go:481-513`).

#### `CL-09` — Tetragon Multi-Arg Probe Evasion & Kubelet `..*` Symlink Mount Bypass
- **Severity:** High | **Category:** Trap Evasion (`internal/decoy/server.go`)
- **Preconditions:** A workload reads a mounted Kubernetes Secret honeytoken via a syscall/kprobe whose path appears in `args[1+]` (rather than `args[0]`), or resolves Kubernetes' atomic `..data` / `..2026_...` Secret symlink target under `/var/run/secrets/cloudleaf/`.
- **Mechanics:** Inspecting only `args[0].file_arg.path` misses multi-argument kernel probes; matching only the exact logical path misses kubelet's resolved `..data/<file>` target; unvalidated pod/namespace strings from webhook JSON could propagate malformed identifiers.
- **Impact:** Compromised containers can read mounted honeytoken files via resolved kubelet symlinks or non-zero kprobe argument slots without firing containment.
- **Implemented Defensive Patch:**
  - `Server.handleTetragon` (`internal/decoy/server.go:670-731`, `tetragonEvent` at `lines 632-647`) validates `podName` (`isValidDNS1123Subdomain`) and `podNS` (`isValidDNS1123Label`) (`lines 681-686`) and scans every argument in `te.ProcessKprobe.Args` (`lines 694-701`).
  - `Server.matchTetragonFileTrapLocked` (`internal/decoy/server.go:649-668`) checks `path.Clean` exact match (`lines 654-657`) and resolves kubelet `..*` parent directories (`len(parent) > 2 && strings.HasPrefix(parent, "..") && parent != ".."`) back to the logical mount directory (`lines 660-666`) without matching unrelated paths that share only a filename (e.g., `/tmp/<file>`).
- **Dedicated Regression Tests:** `TestTetragonChecksAllFileArgsAndKubeletSymlinkPaths` (`internal/decoy/server_test.go:566-599`).

---

### 4.3 Domain 3 — Circuit-Breaker DoS & State Integrity (`CL-10`–`CL-16`)

#### `CL-10` — Trigger Flood DoS, Unbounded Handler Concurrency & Client-Disconnect Cancellation
- **Severity:** High | **Category:** Circuit-Breaker DoS / Availability (`internal/decoy/server.go`)
- **Preconditions:** A compromised pod floods decoy/MCP/webhook endpoints at high request rates, or immediately resets TCP connections after sending a trap request.
- **Mechanics:** Unbounded goroutine/handler dispatch per trigger hammers the Kubernetes API server and CRD store; without per-`(source, trapID)` cooldowns and bounded rate-limit maps, floods exhaust operator memory/CPU; passing HTTP `r.Context()` straight to `TriggerHandler` lets an attacker cancel containment mid-flight by closing the socket.
- **Impact:** Operator resource exhaustion, API throttling, or aborted/incomplete quarantine state transitions.
- **Implemented Defensive Patch:**
  - Added bounded controls and defaults (`internal/decoy/server.go:24-30, 35-36, 65-87, 146-160`): `CooldownWindow` (`10s`), `RateLimitWindow` (`10s`), `RateLimitBurst` (`3`), `MaxConcurrentDispatches` (`16`), `DispatchTimeout` (`15s`), and `maxRateLimitMapEntries = 4096`.
  - `Server.allowDispatch` (`internal/decoy/server.go:733-809`) enforces per-`(sourceKey, trapID)` cooldown (`lastTrapHit`), per-`sourceKey` burst bucket (`rateBuckets`), and bounded map eviction (`lines 764-803`).
  - `Server.dispatch` (`internal/decoy/server.go:811-829`) acquires `s.dispatchSem` non-blockingly (`lines 815-820`) and invokes `s.handler(detachedCtx, ev)` with `context.WithTimeout(context.WithoutCancel(ctx), s.opts.DispatchTimeout)` (`lines 826-828`). `handleTetragon` maps rate/concurrency exhaustion to `429` (`lines 723-726`), while `handleHTTPDecoy` maintains non-fingerprinting `403` (`lines 425-428`).
- **Dedicated Regression Tests:** `TestTriggerFloodRateLimitedAndDeduplicated` (`internal/decoy/server_test.go:601-627`), `TestBoundedDispatchConcurrency` (`internal/decoy/server_test.go:629-676`), `TestClientDisconnectDoesNotCancelTriggerHandler` (`internal/decoy/server_test.go:678-702`).

#### `CL-11` — Missing `TargetNamespaces` Allowlist Enforcement & Operator Self-Pod Protection
- **Severity:** High | **Category:** Circuit-Breaker DoS / Self-Quarantine (`internal/api/types.go`, `internal/containment/engine.go`)
- **Preconditions:** A trigger resolves to a pod outside configured `TargetNamespaces`, or attributes traffic to the Cloudleaf operator pod itself (including deployments outside `cloudleaf-system`).
- **Mechanics:** Without explicit `TargetNamespaces` enforcement and operator self-pod identification, spoofed or misattributed triggers can quarantine unmanaged namespaces or isolate the operator pod itself.
- **Impact:** Self-inflicted operator blackout (unable to enforce or `undo` incidents) or unintended blast radius into non-opted namespaces.
- **Implemented Defensive Patch:**
  - Added `api.LabelOperatorRole = "cloudleaf.io/role"` and `api.OperatorRoleValue = "operator"` (`internal/api/types.go:58-59`).
  - `Engine.checkProtected` (`internal/containment/engine.go:379-423`) unconditionally protects the operator pod via `pod.Labels[api.LabelOperatorRole] == api.OperatorRoleValue` (`lines 381-383`) and Downward API `POD_NAME` + `POD_NAMESPACE` (`lines 384-388`), enforces `builtinProtectedNamespaces` + `e.policy.ProtectedNamespaces` (`lines 23-28, 391-400`), enforces `e.policy.TargetNamespaces` when non-empty (`lines 403-414`), and honors `e.policy.AllowlistedPodLabels` (`lines 417-421`).
- **Dedicated Regression Tests:** `TestTargetNamespacesAllowlistAndOperatorSelfPodProtection` (`internal/containment/engine_test.go:286-325`), `TestProtectedNamespaceAndAllowlistNeverQuarantined` (`internal/containment/engine_test.go:132-152`).

#### `CL-12` — Circuit-Breaker `quarantinedTotal == 0` Cap Bypass, Terminal-Pod Denominator Inflation & Guard-Block Record Flood
- **Severity:** High | **Category:** Circuit-Breaker DoS / Blast Radius (`internal/containment/engine.go`)
- **Preconditions:** Cluster contains fewer active pods than `100 / MaxClusterQuarantinePercent` (e.g., 3 active pods with 10% cap), completed Job pods (`Succeeded`/`Failed`) remain in the cluster, or triggers repeatedly target protected/allowlisted pods.
- **Mechanics:** Exempting `quarantinedTotal == 0` from the percentage check lets the first quarantined pod exceed `MaxClusterQuarantinePercent`; counting terminal pods inflates `activeTotal`; emitting an unthrottled `BlockedByGuard` `ContainmentRecord` on every blocked trigger floods CRD storage.
- **Impact:** Single-trigger violation of configured cluster blast-radius ceiling or CRD/memory exhaustion under guard-block storms.
- **Implemented Defensive Patch:**
  - Added `isActivePod` (`internal/containment/engine.go:425-427`, excluding `"Succeeded"` and `"Failed"`) and updated `Engine.checkCircuitBreaker` (`lines 429-471`) to enforce `(quarantinedTotal+1)*100 > e.policy.MaxClusterQuarantinePercent*activeTotal` unconditionally whenever `0 < MaxClusterQuarantinePercent < 100` (`lines 464-468`).
  - Added `EngineOption`, `NewEngineWithOptions`, `WithGuardCooldown`, `WithClock` (`internal/containment/engine.go:34-50, 72-87`) and `Engine.recordGuardBlock` (`lines 473-505`), deduplicating `BlockedByGuard` records per `Namespace/PodName|GuardReason` within `defaultGuardCooldown` (`60s`), capped at `maxGuardCacheEntries = 1024` (`lines 19-20, 480-500`), and persisting with detached `context.WithoutCancel(ctx)` (`lines 502-504`).
- **Dedicated Regression Tests:** `TestCircuitBreakerBlocksFirstPodWhenSinglePodExceedsClusterCap` (`internal/containment/engine_test.go:327-354`), `TestCircuitBreakerCapsBlastRadius` (`internal/containment/engine_test.go:154-178`), `TestGuardBlockRecordDeduplicationWithinCooldown` (`internal/containment/engine_test.go:356-391`).

#### `CL-13` — Context-Cancellation Orphaned Policies, Unchecked Marshal Errors & Blocked Dead-Pod `Undo`
- **Severity:** Medium | **Category:** State Integrity (`internal/containment/engine.go`)
- **Preconditions:** `UpdatePodMetadata` fails or caller `ctx` is canceled right after creating a Deny-All `NetworkPolicy`/`CiliumNetworkPolicy`, or a quarantined pod is deleted/evicted before `cloudleaf undo` runs.
- **Mechanics:** Rolling back with a canceled caller `ctx` fails to delete the newly created policy; ignoring `json.Marshal` errors on label snapshots corrupts rollback metadata; aborting `Undo` when `GetPod` returns `k8s.ErrNotFound` leaves the quarantine `NetworkPolicy` stranded in the namespace.
- **Impact:** Orphaned Deny-All `NetworkPolicy` objects and stuck `Quarantined` incident records.
- **Implemented Defensive Patch:**
  - `Engine.HandleTrigger` (`internal/containment/engine.go:239-246, 281-291, 301-305`) checks `json.Marshal` errors on `OriginalLabels` and `DetachedSelectors` (`lines 239-246`), cleans up created policies on `UpdatePodMetadata` failure using `context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)` (`lines 283-289`), and saves `ContainmentRecord`s with detached 5s contexts (`lines 141-143, 195-197, 301-303`).
  - `Engine.Undo` (`internal/containment/engine.go:312-367`) treats `errors.Is(err, k8s.ErrNotFound)` on `GetPod` (`lines 324-330`) and `UpdatePodMetadata` (`line 337`) as non-fatal so policy deletion (`lines 342-352`) and `api.PhaseRestored` persistence (`lines 354-366`) complete cleanly.
- **Dedicated Regression Tests:** `TestUndoCleansUpNetworkPolicyWhenPodAlreadyDeleted` (`internal/containment/engine_test.go:417-444`), `TestRollbackSucceedsWhenCallerContextCanceledDuringPodMutation` (`internal/containment/engine_test.go:446-467`).

#### `CL-14` — Calico `DropsEstablishedFlows` Overstatement & Unenforced CNI (`kindnet`) Fail-Loud Guard
- **Severity:** Medium | **Category:** State Integrity / Containment Honesty (`internal/containment/engine.go`, `internal/k8s/client.go`, `internal/k8s/fake.go`)
- **Preconditions:** Operator runs on `kindnet` (which ignores `NetworkPolicy`) or default `iptables`-mode Calico (where conntrack preserves already-established TCP flows after `NetworkPolicy` application).
- **Mechanics:** Claiming `DropsEstablishedFlows: true` for Calico misrepresents runtime isolation guarantees, and silently proceeding on unenforced CNIs in `enforce` mode creates a false sense of containment.
- **Impact:** Operators assume pre-existing attacker sockets are severed when only Cilium (`CiliumNetworkPolicy`) guarantees immediate established-flow cutoff by default.
- **Implemented Defensive Patch:**
  - `Engine.ProbeCNI` / `Engine.ensureCNILocked` (`internal/containment/engine.go:90-107`) caches CNI capabilities and fails loud on `EnforcesNetworkPolicy == false` in `ModeEnforce` unless `AllowUnenforcedCNI` is explicitly enabled (`lines 203-219`).
  - `RESTClient.DetectCNI` (`internal/k8s/client.go:567-625`) sets `DropsEstablishedFlows: true` only for `CNICilium` (`lines 573, 598`) and `DropsEstablishedFlows: false` for `CNICalico` (`lines 583, 605`), `CNIUnenforced` (`lines 611-612`), and `CNIStandardNetPol` (`line 622`). `NewFakeCluster` (`internal/k8s/fake.go:50-55`) aligns with `DropsEstablishedFlows: false`.
- **Dedicated Regression Tests:** `TestRESTClientDetectCNICalicoAndTetragonPolicyShape` (`internal/k8s/client_test.go:321-364`), `TestUnenforcedCNIFailsLoudInEnforceMode` & `TestUnenforcedCNIAllowedOnlyWithExplicitOverride` (`internal/containment/engine_test.go:236-284`).

#### `CL-15` — `RESTClient` Cache Races, Missing Live CRD Persistence & API Path Injection
- **Severity:** High | **Category:** State Integrity / Injection (`internal/k8s/client.go`)
- **Preconditions:** Concurrent trigger handlers read/write `ContainmentRecord`s, operator restarts or CLI `incidents`/`undo` queries records across processes, or unvalidated namespace/resource names contain `../` or query delimiters.
- **Mechanics:** Unsynchronized map access triggers Go data-race panics; in-memory-only record storage loses incident state across processes; raw URL string formatting allows path-segment injection; unpaginated `ListPods` truncates large clusters.
- **Impact:** Operator crash under concurrent triggers, inability to `undo` incidents from CLI, or malformed Kubernetes API path traversal.
- **Implemented Defensive Patch:**
  - Added `sync.RWMutex` (`recordsMu`), bounded FIFO eviction (`maxCachedRecords = 1024`), `maxListPages = 100`, and deep-copy helpers `cloneContainmentRecord` / `cloneMap` (`internal/k8s/client.go:33-34, 120-122, 783-817, 1246-1279`).
  - Implemented live CRD `POST` / `409`-`PATCH` (`application/merge-patch+json`, with `405`/`501` `GET`+`PUT` fallback) / `GET` / paginated `LIST` in `SaveContainmentRecord`, `GetContainmentRecord`, and `ListContainmentRecords` (`internal/k8s/client.go:819-934`), falling back to cache only on CRD `404`.
  - Added `ErrNotFound`, `ErrForbidden`, `apiStatusError`, `isStatusCode`, `validateDNS1123Label`, `validateDNS1123Subdomain`, and `url.PathEscape` across all resource path builders (`internal/k8s/client.go:27-81, 272-1209`), plus `metadata.continue` pagination in `listPodsWithQuery` (`lines 283-311`).
- **Dedicated Regression Tests:** `TestRESTClientRecordsConcurrentAccessAndBoundedCache` (`internal/k8s/client_test.go:35-76`), `TestRESTClientCRDRecordPersistencePatchAndGetList` (`internal/k8s/client_test.go:78-161`), `TestRESTClientValidatesDNSNamesAndEscapesPaths` (`internal/k8s/client_test.go:196-212`).

#### `CL-16` — `SnapshotInventory` Missing SAs/Secrets/403 Fallback & `409` Unmanaged Resource Overwrite
- **Severity:** Medium | **Category:** State Integrity / Cluster Safety (`internal/k8s/client.go`, `internal/k8s/fake.go`)
- **Preconditions:** Planner proposes a decoy `Service`, `ServiceAccount`, `Secret`, or `TracingPolicy` whose name collides with a pre-existing production resource, or RBAC restricts `secrets` `list` (`403 Forbidden`).
- **Mechanics:** Failing hard on `403` breaks planning under least-privilege RBAC; blindly `PUT`ing on `409 Conflict` overwrites unmanaged production Services or Secrets.
- **Impact:** Disruption of pre-existing production Kubernetes resources or broken trap planning under hardened RBAC.
- **Implemented Defensive Patch:**
  - `RESTClient.SnapshotInventory` (`internal/k8s/client.go:679-765`) collects `ServiceAccounts` and metadata-only `SecretNames` (never Secret values) and degrades gracefully on `ErrForbidden` (`403`) and `ErrNotFound` (`404`). `FakeCluster` adds `AddServiceAccount`, `GetService`, `GetTrapSet`, and `GetHoneytokenSecret` (`internal/k8s/fake.go:97-101, 524-553`).
  - `RESTClient.createOrUpdateManaged` (`internal/k8s/client.go:1211-1244`) fetches the existing resource on `409 Conflict` and refuses to overwrite unless `metadata.labels[api.LabelManagedTrap]` is non-empty (`lines 1219-1227`); `FakeCluster.ApplyDecoyService` similarly refuses unmanaged Services (`internal/k8s/fake.go:416-418`).
- **Dedicated Regression Tests:** `TestRESTClientRefusesUnmanagedOverwriteOn409` (`internal/k8s/client_test.go:163-194`), `TestRESTClientSnapshotInventorySAsAndSecretsGracefulOn403` (`internal/k8s/client_test.go:287-319`).

---

### 4.4 Domain 4 — Planner, Materializer, Triage, & CLI Hardening (`CL-17`–`CL-23`)

#### `CL-17` — `ValidateTrapSet` Cross-Kind Collisions, Reserved Paths, Weak Tokens & Bounds
- **Severity:** High | **Category:** Planner Guardrails (`internal/planner/validate.go`)
- **Preconditions:** An LLM (possibly influenced by indirect prompt injection in cluster metadata) or operator file proposes traps targeting `kube-system`, colliding across trap kinds, hijacking `/healthz`/`/metrics`/`/webhooks/*`, using weak canary tokens, or specifying oversized fields/counts.
- **Mechanics:** Missing cross-kind collision tracking allows `decoy-service` and `mcp-tool` to fight over the same Service name (or `canary-rbac` and `file-honeytoken` over the same Secret); omitting built-in system namespaces when `DeceptionPolicy.ProtectedNamespaces` is empty exposes `kube-system` or `cloudleaf-system`; unvalidated paths/ports/tokens break routing or Secret mounts.
- **Impact:** Production Service/Secret collision, trap evasion via weak tokens, or health/webhook route hijacking.
- **Implemented Defensive Patch:**
  - `ValidateTrapSet` (`internal/planner/validate.go:12-74, 85-312`) unconditionally enforces `builtinProtectedNamespaces` (`kube-system`, `kube-public`, `kube-node-lease`, `cloudleaf-system`, `lines 12-17, 98-110`), caps traps at `maxTrapsPerSet = 32` (`lines 20, 89-91`), validates `ts.Name` (`dnsSubdomainRe`), checks field lengths and control characters via `hasControlChars` (`lines 54-61, 167-180`), enforces shared collision sets (`seenServices`, `seenSecrets`, `seenSAs`, `seenMCPTools`) against `existingServices`, `existingSecrets`, `existingSAs`, `existingMCP` (`lines 112-143, 185-295`), rejects reserved/traversal paths via `isReservedDecoyPath` (`lines 63-74`), enforces `DecoyPort` (`1024..65535`, or `0` for MCP), enforces `canaryTokenRe` (`16-256` URL-safe chars), enforces flat Secret keys under `/var/run/secrets/cloudleaf/` (`secretKeyRe`), and injects `prometheus.io/scrape="false"` and `cloudleaf.io/decoy-service="true"`.
- **Dedicated Regression Tests:** `TestValidateTrapSetRejectsCrossKindAndExistingCollisions` (`internal/planner/planner_test.go:136`), `TestValidateTrapSetRejectsReservedPathsWeakTokensAndInvalidFields` (`internal/planner/planner_test.go:213`, 13 subtests), `TestValidateTrapSetAndSanitizeAlwaysExcludeSystemNamespaces` (`internal/planner/planner_test.go:363`), `TestOpenAIProviderRejectsHallucinatedCollisionFromLLM` (`internal/planner/integration_test.go:102`).

#### `CL-18` — `Sanitize` Secret Name Leakage, Prompt-Injection Payloads & Unbounded Cardinality
- **Severity:** High | **Category:** Planner Sanitization (`internal/planner/sanitize.go`)
- **Preconditions:** Cluster workloads expose Secret names, environment variable keys, Service names, or MCP tool names containing attacker-controlled prompt-injection text or high-cardinality metadata.
- **Mechanics:** Forwarding single-token Secret names verbatim or passing unbounded, unsanitized `EnvVarKeys`/`MCPTools`/`Service.Name` strings directly into LLM prompts leaks naming hints and enables indirect prompt injection against the planner LLM.
- **Impact:** Information disclosure to external LLM APIs or LLM proposal manipulation.
- **Implemented Defensive Patch:**
  - `Sanitize` (`internal/planner/sanitize.go:11-24, 29-205`) unconditionally excludes `builtinProtectedNamespaces` + `policy.ProtectedNamespaces`, validates namespaces (`dnsLabelRe`), filters services/workloads (`sanitizedNameRe`), `EnvVarKeys` (`sanitizedEnvKeyRe`), and `MCPTools` (`sanitizedMCPToolRe`), deduplicates and deterministically sorts before capping (`50` services, `50` workloads, `16` ports/service, `32` env keys, `32` MCP tools, `50` secret patterns), and abstracts Secret names through `abstractNamePattern` (`*-secret`, `first-*`, or `first-*-last` with 24-char alphanumeric `sanitizePatternSegment`, `lines 170-205`).
- **Dedicated Regression Tests:** `TestSanitizeStripsAllSecretsAndProtectedNamespaces` (`internal/planner/planner_test.go:15`), `TestValidateTrapSetAndSanitizeAlwaysExcludeSystemNamespaces` (`internal/planner/planner_test.go:363`), `TestSanitizeAbstractsSecretsAndCapsPromptInjection` (`internal/planner/planner_test.go:402`).

#### `CL-19` — LLM Client Unchecked Marshal, Error-Body Injection, Delimiter Isolation & `DeterministicProvider` Collisions
- **Severity:** Medium | **Category:** Planner Hardening (`internal/planner/llm.go`)
- **Preconditions:** LLM API returns large/multi-line HTTP error bodies, `json.Marshal`/`rand.Read` fails, cluster metadata contains instruction-like strings, or offline `DeterministicProvider` runs against existing services named `*-legacy-admin`.
- **Mechanics:** Ignored marshal/PRNG errors mask failures or yield predictable tokens; raw HTTP error strings inject multi-line control sequences into logs; lack of explicit untrusted-data tags weakens prompt separation; `DeterministicProvider` could collide with existing Services or generate static patterns.
- **Impact:** Log forging, failed trap planning, or predictable canary tokens.
- **Implemented Defensive Patch:**
  - Checked `json.Marshal` errors in `AnthropicProvider.Propose` (`internal/planner/llm.go:334-401`) and `OpenAIProvider.Propose` (`lines 404-468`), wrapped serialized inventory in `<untrusted_cluster_metadata>...</untrusted_cluster_metadata>` paired with `plannerSystemPrompt` (`lines 297-305`, removing predictable `"cl_canary_"` guidance), capped response reads at `2<<20`, and sanitized/truncated HTTP error bodies via `truncateErrorBody(raw, 512)` (`lines 307-331`).
  - Updated `DeterministicProvider` (`internal/planner/llm.go:81-295, 508-514`) to check `randomHex(16)` errors, avoid collisions with `pickUniqueName` against `existingServices` and `used*` sets, preserve `preferred` service selection, and support `Seed` rotation (`rotateOffset`).
- **Dedicated Regression Tests:** `TestLLMProvidersCheckMarshalErrorsAndTruncateErrorBodies` (`internal/planner/planner_test.go:444`), `TestDeterministicProviderCollisionAvoidanceAndSeededDiversity` (`internal/planner/planner_test.go:509`), `TestAnthropicProviderWireContractAndZeroSecretLeakage` (`internal/planner/integration_test.go:45`).

#### `CL-20` — Cross-NS `ExternalName` Routing, Plaintext `TrapSet` Storage, Global `TracingPolicy` & Static Honeytoken
- **Severity:** High | **Category:** Materializer & Credential Hygiene (`internal/api/types.go`, `internal/materializer/materializer.go`, `internal/k8s/client.go`)
- **Preconditions:** Decoy Services are materialized into target namespaces (e.g., `prod`) while the operator runs in `cloudleaf-system`, `TrapSet` CRs are persisted to etcd, multi-namespace file honeytokens share a global `TracingPolicy` prefix, or honeytoken JSON carries static canary fingerprints.
- **Mechanics:** Cross-namespace `ClusterIP` Services with pod selectors cannot route across namespaces in Kubernetes; storing unredacted `CanaryToken` values in `TrapSet` CRs exposes trap tokens to any reader of `trapsets`; global `"cloudleaf-trap-" + trap.Name` names collide across namespaces; static `"cl_file_canary_..."` prefixes and warning banners let attackers fingerprint honeytokens immediately.
- **Impact:** Non-functional cross-namespace decoy routing, canary secret exposure in etcd, cross-namespace Tetragon overwrites, and trivial honeytoken detection.
- **Implemented Defensive Patch:**
  - Added `api.DecoyServiceTarget` (`internal/api/types.go:126-131`) and updated `Materializer.Apply` (`internal/materializer/materializer.go:19-27, 86-91, 117-146`) and `RESTClient.ApplyDecoyService` (`internal/k8s/client.go:936-1017`) so cross-namespace decoys materialize as `ExternalName` (`<svc>.<opNS>.svc.cluster.local`) while same-namespace decoys materialize as `ClusterIP`.
  - Stored `TrapSet` CRs in `opts.TrapSetNamespace` (default `OperatorNamespace`, `internal/materializer/materializer.go:82-84, 250-264`) after non-mutating `redactTrapSetForStorage` (`lines 293-311`) replaces non-empty `CanaryToken`s with `"[REDACTED]"` while keeping the caller's in-memory tokens intact.
  - Generated randomized `"ak_live_" + apiKeyHex` honeytokens via checked `randomHex(12)` (`lines 186-247, 313-319`), namespace-scoped Tetragon `TracingPolicy` names (`"cloudleaf-trap-" + trap.Namespace + "-" + trap.Name`, `line 221`, `internal/k8s/client.go:1082`), and graceful `"skipped"` status when Tetragon CRDs are absent.
- **Dedicated Regression Tests:** `TestApplyCrossNamespaceUsesExternalNameAndStoresRedactedTrapSetInOperatorNS` (`internal/materializer/materializer_test.go:100`), `TestApplySameNamespaceUsesClusterIPAndCustomTargetPort` (`internal/materializer/materializer_test.go:152`), `TestApplyFileHoneytokenOmitsStaticCanaryFingerprint` (`internal/materializer/materializer_test.go:182`), `TestApplyMultiNamespaceTracingPolicyNamesAreScoped` (`internal/materializer/materializer_test.go:215`), `TestApplyGracefullySkipsTetragonWhenCRDNotInstalled` (`internal/materializer/materializer_test.go:62`).

#### `CL-21` — Non-Atomic Materialization Leaving Orphaned Resources on Partial Failure
- **Severity:** Medium | **Category:** State Integrity (`internal/materializer/materializer.go`)
- **Preconditions:** `Materializer.Apply` fails mid-run (e.g., `409 Conflict` on an unmanaged Secret, RBAC denial, or `SaveTrapSet` failure) after already creating Services, ServiceAccounts, or Secrets.
- **Mechanics:** Returning immediately on error leaves partially materialized trap objects orphaned in target namespaces.
- **Impact:** Configuration drift, dangling decoy Services, and broken idempotency on retry.
- **Implemented Defensive Patch:**
  - `Materializer.Apply` tracks `applied []createdResource` (`internal/materializer/materializer.go:56-60, 98-113`) and invokes `rollbackApplied` (`lines 268-291`) with a detached `context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)` to delete created `TracingPolicy`/`Secret`/`ServiceAccount`/`Service` objects in reverse order and mark prior `"applied"` actions `"rolled-back"`.
- **Dedicated Regression Tests:** `TestApplyPartialFailureRollsBackCreatedResources` (`internal/materializer/materializer_test.go:268`).

#### `CL-22` — `triage.Summarize` Terminal ANSI/OSC, BiDi Override & Multi-Line Log Injection
- **Severity:** Medium | **Category:** Triage & Forensic Integrity (`internal/triage/summarizer.go`)
- **Preconditions:** Compromised pod names, process binaries, command lines, request paths, or labels contain ANSI terminal escape sequences (`ESC [`, `ESC ]`), Unicode bidirectional overrides (`U+202E`), C0/C1 control characters, or embedded newlines (`\r`/`\n`).
- **Mechanics:** Interpolating raw event/pod fields into `ContainmentRecord.TriageSummary` or CLI `incidents` output lets an attacker spoof terminal displays or forge multi-line forensic log entries.
- **Impact:** Operator/analyst deception during incident triage and log-parsing corruption.
- **Implemented Defensive Patch:**
  - `internal/triage/summarizer.go:12-167` adds `sanitizeText` (`lines 84-167`) stripping ANSI CSI/OSC sequences, bare `ESC`, invalid UTF-8, C0/C1/DEL control chars, and BiDi overrides (`isBidiControl`, `lines 76-80`), normalizing `\r`/`\n`/`\t` to spaces, bounding lengths (`maxIDFieldRunes = 128`, `maxDetailFieldRunes = 256`), and sorting map keys deterministically via `formatSortedMap` (`lines 58-74`).
- **Dedicated Regression Tests:** `TestSummarizeSanitizesControlCharsANSIAndBiDi` (`internal/triage/summarizer_test.go:11`), `TestSummarizeTruncatesOversizedFields` (`internal/triage/summarizer_test.go:53`).

#### `CL-23` — CLI `--mode`/`--trapset` Validation, LLM Fallback, 13-Flag Operator Parity, Listener Isolation & HTTP Timeouts
- **Severity:** Medium | **Category:** CLI & HTTP Server Hardening (`cmd/cloudleaf/main.go`, `cmd/demo-agent/main.go`, `hack/`)
- **Preconditions:** Operator started with a `--mode` typo, an unvalidated `--trapset` JSON file, transient LLM API failure during startup, exposed Slowloris HTTP listeners without timeouts, or co-located webhook/health routes.
- **Mechanics:** Accepting invalid `--mode` strings or unvalidated `TrapSet` JSON bypasses safety gates; unbounded `context.Background()` calls can hang startup; bare `http.Server` without `ReadHeaderTimeout` is vulnerable to Slowloris socket exhaustion; missing CLI flags break Helm chart configuration parity.
- **Impact:** Misconfigured enforcement mode, startup hangs, or HTTP socket exhaustion.
- **Implemented Defensive Patch:**
  - `validateEnforcementMode` (`cmd/cloudleaf/main.go:98-107`) accepts only `"dry-run"` and `"enforce"`; `loadValidatedTrapSet` (`lines 109-122`) validates `--trapset` files with `planner.ValidateTrapSet`; `defaultPlanTimeout` (`30s`) and `defaultClusterTimeout` (`15s`) (`lines 29-32`) bound API calls; `planTrapSetWithFallback` (`lines 124-142`) falls back deterministically on LLM failure.
  - `parseOperatorConfig` (`cmd/cloudleaf/main.go:276-358`) aligns all 13 operator flags (`--mode=dry-run` and `--trust-source-headers=false` defaults, distinct `--listen=:8443`, `--webhook-listen=:8444`, `--health-listen=:8081`, `--max-per-ns >= 0`, `--max-cluster-pct 0..100`, `--operator-namespace`, `--webhook-token` / `CLOUDLEAF_WEBHOOK_TOKEN`, `--trusted-proxy-cidrs`).
  - `runOperator` (`lines 400-521`) starts three `newHardenedHTTPServer` instances (`ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 30s`, `IdleTimeout: 60s`, `MaxHeaderBytes: 64<<10`, `lines 360-370`), serving `decoySrv`, `decoySrv.WebhookHandler()`, and `newHealthHandler(&ready)` (`/healthz` & `/readyz`, `GET`/`HEAD` only, `503` until ready, `lines 372-398`). `cmd/demo-agent/main.go:146-154` adds identical `http.Server` timeouts and `1<<20` body limits (`lines 44-52, 106`). `hack/setup-kind.sh:34` and `hack/simulate-attack.sh:5-6` explicitly pass `--trust-source-headers --trusted-proxy-cidrs=127.0.0.1/32,::1/128` for local loopback demos only.
- **Dedicated Regression Tests:** `TestValidateEnforcementModeRejectsTypos` (`cmd/cloudleaf/main_test.go:19`), `TestParseOperatorConfigDefaultsAndValidation` (`cmd/cloudleaf/main_test.go:33`), `TestPlanTrapSetWithFallbackOnLLMError` (`cmd/cloudleaf/main_test.go:96`), `TestRunOperatorValidatesTrapSetFile` (`cmd/cloudleaf/main_test.go:115`), `TestHardenedHTTPServerTimeoutsAndHealthHandler` (`cmd/cloudleaf/main_test.go:129`), `TestPromptInjectionEndToEndQuarantineAndUndo` (`cmd/demo-agent/main_test.go:30`).

---

### 4.5 Domain 5 — Helm, RBAC, CRD, & Supply-Chain Hardening (`CL-24`–`CL-29`)

#### `CL-24` — Helm Unsafe Defaults, Missing Container Security Context & Secret Exposure
- **Severity:** High | **Category:** Deployment Hardening (`deploy/helm/cloudleaf/values.yaml`, `templates/deployment.yaml`, `templates/pdb.yaml`)
- **Preconditions:** Deploying the Helm chart with default values into a staging or production cluster.
- **Mechanics:** Defaulting to `enforce`, omitting `cloudleaf.io/role: operator` / Downward API `POD_NAME`+`POD_NAMESPACE`, running with writable root filesystem or Linux capabilities, or mounting broad envFrom Secrets exposes the operator to self-quarantine, privilege escalation, or unintended blast radius.
- **Impact:** Unintended immediate pod isolation on Day 1, container escape surface, or operator self-isolation.
- **Implemented Defensive Patch:**
  - `deploy/helm/cloudleaf/values.yaml:1-78` defaults `policy.mode: "dry-run"` (`line 10`), `policy.allowUnenforcedCNI: false` (`line 17`), `decoy.trustSourceHeaders: false` (`line 36`), `networkPolicy.enabled: true` (`line 49`), `networkPolicy.egress.allowLLM: false` (`line 65`), and `pdb.enabled: false` (`line 69`).
  - `deploy/helm/cloudleaf/templates/deployment.yaml:1-119` sets labels `cloudleaf.io/role: operator` (`line 17`) and `cloudleaf.io/exempt: "true"` (`line 18`), `prometheus.io/scrape: "false"` (`line 20`), pod `securityContext` (`runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532`, `seccompProfile.type: RuntimeDefault`, `lines 23-28`), container `securityContext` (`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `lines 101-105`), all 13 CLI flags (`lines 33-48`), Downward API `POD_NAME`/`POD_NAMESPACE` (`lines 60-67`), explicit `secretKeyRef` mounts (`lines 68-100`), separate container ports `8443`/`8444`/`8081` (`lines 50-58`), and health probes on `health.port` (`lines 106-117`). Added optional `deploy/helm/cloudleaf/templates/pdb.yaml:1-14`.
- **Verification:** Static YAML & CI `helm lint --strict` / `helm template` matrix parity across 15 `--set` keys (`.github/workflows/ci.yml:102-151`).

#### `CL-25` — Missing `NetworkPolicy` & `Service` Port Isolation Across `:8443` / `:8444` / `:8081`
- **Severity:** High | **Category:** Network Segmentation (`deploy/helm/cloudleaf/templates/service.yaml`, `templates/networkpolicy.yaml`)
- **Preconditions:** Operator exposes decoy HTTP/MCP, webhook receivers, and health probes without separate `Service` endpoints or `NetworkPolicy` ingress/egress rules.
- **Mechanics:** Exposing `:8444` on the same `Service` as `:8443` lets cross-namespace `ExternalName` decoy Services route workload traffic to the webhook port; unrestricted egress allows SSRF to cloud metadata `169.254.169.254/32` or internal RFC1918 endpoints when LLM egress is enabled.
- **Impact:** Lateral reachability to webhook endpoints or metadata-service SSRF from the operator pod.
- **Implemented Defensive Patch:**
  - `deploy/helm/cloudleaf/templates/service.yaml:1-40` splits `Service/cloudleaf-operator` (port `8443` only, `lines 1-18`) from gated `Service/cloudleaf-operator-webhook` (port `8444` only, `lines 19-40`).
  - `deploy/helm/cloudleaf/templates/networkpolicy.yaml:1-114` restricts ingress on `:8443` to `policy.targetNamespaces`, `:8444` to `networkPolicy.webhook.allowedNamespaces` (`[kube-system]` default) / `allowedCIDRs`, and `:8081` to kubelet/health CIDRs; restricts egress to DNS `53` (`dnsNamespaces`), K8s API ports (`443`/`6443`, excluding `169.254.169.254/32`), and conditional LLM egress (`443`, excluding RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `169.254.169.254/32`).
- **Verification:** Inspected `service.yaml` and `networkpolicy.yaml` against `values.yaml` and CI `kubeconform -strict` workflow (`.github/workflows/ci.yml:102-151`).

#### `CL-26` — Over-Privileged Cluster-Wide RBAC & Unrestricted Secret Verbs
- **Severity:** High | **Category:** Least-Privilege RBAC (`deploy/helm/cloudleaf/templates/rbac.yaml`)
- **Preconditions:** Granting cluster-wide write permissions across `pods`, `secrets`, `services`, or `networkpolicies` in all namespaces.
- **Mechanics:** Cluster-wide write RBAC lets a compromised operator pod modify `kube-system` or read real Secrets across unrelated namespaces.
- **Impact:** Expanded blast radius across the entire cluster if the operator pod is compromised.
- **Implemented Defensive Patch:**
  - `deploy/helm/cloudleaf/templates/rbac.yaml:1-107` splits permissions into: (1) `ClusterRole` (`lines 8-38`) restricted to read-only `get`/`list` on `pods` and `cloudleaf.io/{deceptionpolicies,trapsets,containmentrecords}`, plus conditional `cilium.io/tracingpolicies` gated on `enableTetragonEBPF`; (2) release-namespace `Role` (`lines 40-63`) for `cloudleaf.io/trapsets`; and (3) per-`targetNamespaces` `Role`s (`lines 64-107`) scoping `pods` (`get,list,patch`), `services`/`serviceaccounts`, `networkpolicies`/`ciliumnetworkpolicies`, `containmentrecords`, and `secrets` `["get","create","update","delete"]` (explicitly omitting `list`).
- **Verification:** Inspected `rbac.yaml` verb alignment with `RESTClient.SnapshotInventory` `403` fallback (`internal/k8s/client.go:742-762`) and `409` label check (`internal/k8s/client.go:1219-1227`).

#### `CL-27` — Unvalidated CRD Schemas & Missing `status` Subresource
- **Severity:** Medium | **Category:** CRD Schema Integrity (`deploy/crds/cloudleaf-crds.yaml`)
- **Preconditions:** CRDs rely on `x-kubernetes-preserve-unknown-fields: true` or omit structural `openAPIV3Schema` bounds and `status` subresources.
- **Mechanics:** Arbitrary untyped JSON can be persisted in `DeceptionPolicy`, `TrapSet`, or `ContainmentRecord` CRs, bypassing Kubernetes API validation on `mode`, `maxClusterQuarantinePercent`, `phase`, or `traps` count.
- **Impact:** Malformed CRD specs reaching runtime parsers or broken `kubectl get` / status separation.
- **Implemented Defensive Patch:**
  - `deploy/crds/cloudleaf-crds.yaml:1-350` enforces structural `openAPIV3Schema` across all three CRDs with zero `x-kubernetes-preserve-unknown-fields`: `DeceptionPolicy` (`lines 1-78`, `mode` enum, `0..100` caps, DNS-1123 patterns), `TrapSet` (`lines 80-175`, `maxItems: 32`, `kind` enum, `canaryToken` `maxLength: 256` compatible with 10-char `"[REDACTED]"`), and `ContainmentRecord` (`lines 177-350`, `subresources: status: {}` at `lines 194-195`, all 17 `.spec` fields typed, `additionalPrinterColumns`).
- **Verification:** `ruby -ryaml` structural parsing & CI `kubeconform -strict` coverage (`.github/workflows/ci.yml:70-100`).

#### `CL-28` — Tetragon Policy Flag/Path Parity & Demo Manifest Pod Security
- **Severity:** Medium | **Category:** Runtime Policy & Manifest Hardening (`deploy/tetragon/honeytoken-policy.yaml`, `deploy/manifests/demo-cluster.yaml`)
- **Preconditions:** Standalone Tetragon policy diverges from Go `ApplyTetragonTracingPolicy` flags, or demo cluster Deployments run as root with automounted ServiceAccount tokens.
- **Mechanics:** Mismatched permission bitmask values (`security_file_permission` arg 1) miss write/read-write honeytoken opens; privileged demo pods obscure realistic baseline Pod Security Standards.
- **Impact:** Missed file-honeytoken triggers or insecure reference deployment manifests.
- **Implemented Defensive Patch:**
  - `deploy/tetragon/honeytoken-policy.yaml:1-35` matches `RESTClient.ApplyTetragonTracingPolicy` (`internal/k8s/client.go:1107`) with `Prefix: "/var/run/secrets/cloudleaf/"` and flags `["4", "6", "2", "5", "7"]`, plus header documentation for `:8444` and kubelet `..data/` paths.
  - `deploy/manifests/demo-cluster.yaml:1-130` hardens `payments-api` and `ai-ops-agent` with `automountServiceAccountToken: false` (`lines 34, 88`), `runAsNonRoot: true`, `65532:65532`, `RuntimeDefault` seccomp, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and aligns decoy `Service/payments-api-legacy-admin` (`ExternalName` to `cloudleaf-operator.cloudleaf-system.svc.cluster.local:8443`, `lines 114-130`).
- **Verification:** Inspected against `internal/k8s/client.go:1107`, `hack/setup-kind.sh`, and `ruby -ryaml` checks.

#### `CL-29` — Container Image Privileges (`Dockerfile`) & CI Supply-Chain / Helm Validation Gaps
- **Severity:** Medium | **Category:** Supply-Chain & Build Hardening (`Dockerfile`, `.github/workflows/ci.yml`, `Makefile`)
- **Preconditions:** Containers run with default/root UID, debug symbols, or missing CI checks for `-race`, `govulncheck`, `kubeconform`, or hardened Helm `--set` combinations.
- **Mechanics:** Running containers as root widens container-breakout impact; unhardened CI permissions (`contents: write`, persisted checkout credentials) widen GitHub Actions token exposure; untested Helm `--set` matrices allow template regressions.
- **Impact:** Elevated runtime container privileges or silent manifest/CI regressions.
- **Implemented Defensive Patch:**
  - `Dockerfile:1-51` uses multi-stage `golang:1.24-alpine` `-trimpath -ldflags="-s -w"` builds (`lines 3, 12-15`) copied with `--chmod=0555` onto `gcr.io/distroless/static-debian12:nonroot` (`lines 18-51`), running strictly as `USER 65532:65532` (`lines 31, 49`), exposing `8443 8444 8081` for `operator` (`line 50`) and `8090` for `demo-agent` (`line 32`).
  - `.github/workflows/ci.yml:1-151` sets `permissions: {contents: read}` (`lines 8-9`), `persist-credentials: false` (`lines 22, 56`), `go vet ./...`, `go test -race -coverprofile=coverage.out ./...`, `govulncheck`, CLI smoke checks (`demo`, `plan --sample`, `apply --sample --dry-run`), container `Config.User == 65532:65532` assertion (`line 65`), `ruby -ryaml` CRD checks, `kubeconform -strict`, `helm lint --strict`, and `helm template` across 15 unique `--set` keys (`lines 118-150`).
- **Verification:** Static inspection of `Dockerfile`, `.github/workflows/ci.yml`, and `Makefile`, plus local execution of `go vet`, `go test -count=1 -race -v ./...`, `demo`, and `ruby -ryaml`.

---

## 5. Residual Risks & Non-Blocking Observations

The items below are verified non-blocking edge cases observed in the post-M1/M2 codebase. None defeat the core defensive controls above, and each is documented for transparent follow-up in v0.2:

| # | Location (`file:line`) | Observation | Practical Risk / Scope |
|---|---|---|---|
| 1 | `internal/k8s/client.go:798-806, 823, 867, 887-901` | `RESTClient.GetContainmentRecord` cluster-wide CRD fallback (`line 888`) does not iterate `metadata.continue` tokens (unlike `ListContainmentRecords` at `907-934`), and the `404` cache fallback (`899-900`) uses case-sensitive map lookup `c.records[incidentID]` while CRD names are lowercased (`823, 867`) and CRD matching uses `strings.EqualFold` (`891`). | Low — affects only clusters with `>1` page of cluster-wide `ContainmentRecord`s when namespace is omitted or when querying mixed-case IDs after CRD `404`. |
| 2 | `internal/planner/validate.go:40, 228-235` | `canaryTokenRe` enforces 16–256 URL-safe characters (`[A-Za-z0-9._+/=-]{16,256}`) without a character-diversity/entropy check (`DeterministicProvider` generates 128-bit `randomHex(16)`, whereas an LLM could propose a repeated-char 16-byte string). | Low — mitigated by `DeterministicProvider` CSPRNG generation; diversity check recommended for LLM proposals. |
| 3 | `internal/planner/llm.go:307-313` | `truncateErrorBody` slices `s[:maxBytes]` by byte index rather than UTF-8 rune boundary. | Very Low — affects log display only on multi-byte UTF-8 upstream HTTP errors exceeding 512 bytes. |
| 4 | `internal/k8s/client.go:1082, 1200`, `internal/materializer/materializer.go:221` | `TracingPolicy` naming `"cloudleaf-trap-" + trap.Namespace + "-" + trap.Name` has a theoretical hyphen-join collision (`ns="a-b", name="c"` vs. `ns="a", name="b-c"`) and does not pre-check `len(policyName) <= 253` on `Apply` (validated on `DeleteTracingPolicy` at `internal/k8s/client.go:1200`). | Low — requires multi-namespace traps whose concatenated hyphen segments collide or exceed 253 chars. |
| 5 | `internal/decoy/server.go:124-128, 330` | If `Options.TrustSourceHeaders == true` and `Options.TrustedProxyCIDRs` contains only whitespace strings, skipping blank entries leaves `s.trustedNets` empty (`len == 0`), matching dev/demo behavior that accepts `X-Cloudleaf-Source-*` from any peer. | Low — `TrustSourceHeaders` defaults to `false`; operators enabling proxy trust must supply valid CIDRs. |
| 6 | `internal/decoy/server.go:237-244, 248-265` | `ServeHTTP` routes `cleanPath == "/mcp"` directly to `handleMCP` without inspecting `Authorization: Bearer <canary-token>` against `s.trapsByToken`; `WebhookHandler()` delegates directly to `s.webhookMux` without `cleanRequestPath`; when `Options.WebhookToken == ""`, webhook auth is open (relying on `:8444` `NetworkPolicy` isolation). | Low — MCP canary traps trigger via `tools/call`; production Helm deployments should populate `webhook.tokenSecretName`. |
| 7 | `internal/containment/engine.go:417-421` | `checkProtected` checks `pod.Labels[k] == v` without `val, ok := pod.Labels[k]`; configuring an allowlist rule with an empty string value `""` would match pods lacking label `k`. (`DefaultPolicy` uses `"cloudleaf.io/exempt": "true"`.) | Low — only triggers if an operator explicitly configures `AllowlistedPodLabels` with an empty-string value. |
| 8 | `internal/containment/engine.go:342-352, 361-365`, `internal/k8s/client.go:422-458, 627-669, 722-762` | `Engine.Undo` uses caller `ctx` (not `context.WithoutCancel`) for `DeleteCiliumNetworkPolicy`/`DeleteNetworkPolicy` (whereas `SaveContainmentRecord` uses a detached 5s context); `RESTClient` paginates `ListPods` and `ListContainmentRecords` but not yet `ListServices`, `ListNetworkPolicies`, or `SnapshotInventory` SA/Secret listings. | Low — affects CLI cancellations during `undo` or clusters exceeding single-page Service/Secret counts. |
| 9 | `cmd/cloudleaf/main.go:337` | `parseOperatorConfig` checks pairwise string equality across `lAddr`, `wAddr`, and `hAddr` as trimmed strings without normalizing equivalent forms (e.g., `":8443"` vs. `"0.0.0.0:8443"`). OS `bind()` still rejects duplicate port binds at runtime. | Very Low — fails closed on socket bind. |
| 10 | `cmd/demo-agent/main.go:68, 77` | `AgentHarness.HandleTicket` ignores errors from `json.Marshal` and `http.NewRequestWithContext` (an invalid `--mcp-url` could yield a `nil` `*http.Request`). | Very Low — scoped strictly to the local demo simulator binary. |
| 11 | `deploy/helm/cloudleaf/templates/networkpolicy.yaml:63-78`, `deploy/helm/cloudleaf/values.yaml:58-59` | Egress DNS rule lacks an `{{- if .Values.networkPolicy.egress.dnsNamespaces }}` guard; overriding `dnsNamespaces: []` while `networkPolicy.enabled=true` renders `to: null` (default `[kube-system]`). | Low — surfaces only under explicit empty-slice override. |
| 12 | `.github/workflows/ci.yml:20, 24, 35, 54, 95, 97-100` | GitHub Actions steps pin major version tags (`actions/checkout@v4`, `actions/setup-go@v5`, `azure/setup-helm@v4`), install `govulncheck@latest`, and download `kubeconform` v0.6.7 without SHA-256 checksum verification. | Low — recommend pinning immutable commit SHAs and verifying release checksums in v0.2. |
| 13 | Local Verification Environment | `helm`, `kubeconform`, `govulncheck`, `kind`, and a live Docker socket are unavailable in the local audit sandbox; Helm rendering, schema validation, container builds, and vulnerability scans rely on `.github/workflows/ci.yml` execution in CI. | Operational — verified statically via `ruby -ryaml` locally; full runtime validation covered in CI. |

---

## 6. Verified Post-Patch Regression Results

All commands below were executed directly in `/Users/goksuceylan/Documents/ideas/cloudleaf` against the final post-M1/M2/M3 repository state:

| Check | Command | Exit Code | Observed Result |
|---|---|---|---|
| **Formatting** | `gofmt -l cmd internal` | `0` | Empty output (all Go files cleanly formatted) |
| **Static Vet** | `go vet ./...` | `0` | Zero warnings or errors across all packages |
| **Full Race Test Suite** | `go test -count=1 -race -v ./...` | `0` | **69 PASS** (+13 subtests), **1 SKIP** (`TestLiveLLMPlannerIntegration`, requires `CLOUDLEAF_LIVE_LLM_TEST=1`), **0 FAIL**, zero data races |
| **End-to-End Local Demo** | `go run ./cmd/cloudleaf demo` | `0` | `Noisy probes suppressed: 11 \| False-positive quarantines: 0`; both `payments-api-7b9f` (`decoy-service`) and `ai-ops-agent-4c2d` (`mcp-tool`) quarantined and restored with `Orphaned quarantine NetworkPolicies remaining: 0` |
| **Static YAML Validation** | `ruby -ryaml` stream parse on `deploy/**/*.yaml` (excluding Go-templated Helm templates) & `.github/workflows/ci.yml` | `0` | All 6 non-templated YAML files valid (`cloudleaf-crds.yaml`: 3 docs, `honeytoken-policy.yaml`: 1 doc, `demo-cluster.yaml`: 5 docs, `Chart.yaml`: 1 doc, `values.yaml`: 1 doc, `ci.yml`: 1 doc); all 5 Helm templates verified present |

### Per-Package Test Breakdown (`go test -count=1 -race -v ./...`)

| Package | Pass | Skip | Fail | Notes |
|---|---|---|---|---|
| `github.com/goceylan/cloudleaf-k8s/cmd/cloudleaf` | 5 | 0 | 0 | CLI validation, fallback planning, hardened server timeouts, `/healthz` & `/readyz` |
| `github.com/goceylan/cloudleaf-k8s/cmd/demo-agent` | 1 | 0 | 0 | End-to-end prompt-injection quarantine and `undo` |
| `github.com/goceylan/cloudleaf-k8s/internal/api` | — | — | — | Types package (`[no test files]`) |
| `github.com/goceylan/cloudleaf-k8s/internal/containment` | 12 | 0 | 0 | Guards, circuit breaker, guard-block cooldown, CNI fail-loud, detached rollback, dead-pod `Undo` |
| `github.com/goceylan/cloudleaf-k8s/internal/decoy` | 23 | 0 | 0 | Source header trust, webhook auth/split, probe gate, path cleaning, MCP determinism, Tetragon symlinks, rate limit & bounded dispatch |
| `github.com/goceylan/cloudleaf-k8s/internal/k8s` | 7 | 0 | 0 | Bounded cache concurrency, CRD persistence/patch, `409` refusal, path escaping, `FindPodByIP`, `SnapshotInventory` `403`, CNI/Tetragon shape |
| `github.com/goceylan/cloudleaf-k8s/internal/materializer` | 8 | 0 | 0 | `ExternalName` vs `ClusterIP`, redacted operator-NS `TrapSet`, randomized honeytoken, scoped `TracingPolicy`, reverse-order rollback |
| `github.com/goceylan/cloudleaf-k8s/internal/planner` | 11 | 1 | 0 | `TestValidateTrapSetRejectsReservedPathsWeakTokensAndInvalidFields` (13/13 subtests); `TestLiveLLMPlannerIntegration` skipped without `CLOUDLEAF_LIVE_LLM_TEST=1` |
| `github.com/goceylan/cloudleaf-k8s/internal/triage` | 2 | 0 | 0 | ANSI CSI/OSC, BiDi override, C0/C1 sanitization, and rune-bounded truncation |

