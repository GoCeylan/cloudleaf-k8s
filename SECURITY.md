# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (pre-1.0) | Yes (latest release only) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report them privately via one of:
1. **GitHub Security Advisories** (preferred): `https://github.com/goceylan/cloudleaf-k8s/security/advisories/new`
2. **Email:** `gceylan96@gmail.com` with subject `[Cloudleaf Security] <short summary>`

Please include:
- Affected component/file (e.g., `internal/decoy/server.go`, `internal/containment/engine.go`, Helm RBAC)
- Preconditions and reproduction steps (or a failing Go unit test)
- Potential impact (trigger spoofing, trap evasion, circuit-breaker bypass, RBAC escalation, secret leakage)

### Response Targets
- **Acknowledgement:** Within 48 hours
- **Triage & severity assessment:** Within 5 business days
- **Coordinated disclosure:** Once a patch and regression test are merged and released

## Security Architecture & Verification

- **No LLMs in the hot containment path:** All isolation and rollback logic in `internal/containment/` is deterministic Go.
- **Zero-secret metadata boundary:** The offline trap planner never reads Kubernetes `Secret` values or container env values (see `internal/planner/sanitize.go` and `deploy/helm/cloudleaf/templates/rbac.yaml`).
- **Default safe mode:** The Helm chart and `cloudleaf operator` default to `--mode=dry-run` and fail loud on unenforced CNIs (e.g., `kindnet`).
- **Signed releases:** Official container images (`ghcr.io/goceylan/cloudleaf-k8s`) and release binaries are signed via Sigstore Cosign / GitHub Build Provenance Attestations in `.github/workflows/release.yml`.
- **Self-Audit:** See [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) for our baseline defensive audit (`CL-01`–`CL-29`) and regression test matrix.
