# Cloudleaf

**Traps only an attacker would touch. Isolation you can undo in one command.**

Kubernetes teams run eBPF detection (Falco, Tetragon, CNAPPs), yet leave auto-containment off in production for two reasons: false positives wake engineers at 3 a.m., and killing pods breaks traffic while destroying forensics.

Cloudleaf solves both in one static Go binary (zero external runtime dependencies, Apache 2.0):

1. **Zero-secret deception:** An offline planner inspects sanitized service names and MCP tool schemas—never real Secrets—and plants decoy services, zero-privilege canary RBAC tokens, honeytoken files, and canary MCP tools matched to your cluster.
2. **Deterministic `<500ms` containment, 100% reversible:** Zero LLMs sit in the containment path. One attacker touch detaches the pod from Services (so a clean replica serves `200 OK`), seals the compromised pod alive behind a `CiliumNetworkPolicy` or `NetworkPolicy`, and journals every change in a `ContainmentRecord` CRD. Run `cloudleaf undo <incident-id>` to restore exact pod labels and delete quarantine policies.

---

## Helm Quickstart (Zero-Risk `dry-run` First)

Do not take our word for zero false alarms. Run `dry-run` beside Prometheus, Velero, and your live agents first:

```bash
helm repo add cloudleaf https://charts.cloudleaf.ca
helm install cloudleaf cloudleaf/cloudleaf --set mode=dry-run
```

Inspect every `ContainmentRecord` while legitimate traffic sweeps the traps, then arm enforcement with `--set mode=enforce`.

---

## Local 30-Second Demo (Zero Cluster Required)

```bash
go test -race ./...
go run ./cmd/cloudleaf demo
go run ./cmd/cloudleaf detect-agents --benchmark --seed=42 --sessions=200
```

Preview AI-planned traps (auto-detects `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_HOST`; falls back to the offline deterministic synthesizer otherwise):

```bash
go run ./cmd/cloudleaf plan --sample
go run ./cmd/cloudleaf apply --sample --dry-run
```

## Live `kind` Cluster Setup (with Enforcing Calico NetworkPolicies)

```bash
./hack/setup-kind.sh

# Terminal 1: expose local K8s API
kubectl proxy --port=8001

# Terminal 2: start Cloudleaf operator (defaults to safe --mode=dry-run)
CLOUDLEAF_KUBE_API=http://127.0.0.1:8001 go run ./cmd/cloudleaf operator --namespaces=prod --mode=enforce

# Terminal 3: trigger attack & inspect quarantine
./hack/simulate-attack.sh

# Reverse containment cleanly
CLOUDLEAF_KUBE_API=http://127.0.0.1:8001 go run ./cmd/cloudleaf undo <incident-id>
```

---

## Documentation

| Document | Scope |
|---|---|
| [DESIGN.md](DESIGN.md) | Technical architecture, split-plane trust boundaries, containment state machine, and CRD contracts |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Defensive security audit (`CL-01`–`CL-29`), threat model, design-vs-code reality check, and regression verification |
| [docs/AGENT_DETECTION_PAPER.md](docs/AGENT_DETECTION_PAPER.md) | Research paper: zero-decryption bimodal causal telemetry + cognitive canaries for detecting AI agents (`0.9649` F1, reproducible `detect-agents` benchmark) |
| [docs/BENCHMARK_PAPER.md](docs/BENCHMARK_PAPER.md) | Pre-registered benchmark specification (100-Benign vs. 20-Injection MCP eval & Cilium/Calico/kindnet socket cutoff) |
| [SECURITY.md](SECURITY.md) | Vulnerability disclosure policy, signed releases, and security guarantees |
| [CONTRIBUTING.md](CONTRIBUTING.md) | PR-only contribution workflow, local hooks, and architectural invariants |

## License

Apache 2.0 — see [LICENSE](LICENSE).
