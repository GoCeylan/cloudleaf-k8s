## Summary
<!-- What does this PR change and why? -->

## Security & Architecture Checklist
- [ ] No LLM calls introduced into the real-time containment or decoy hot path (`internal/containment/`, `internal/decoy/`).
- [ ] No real Kubernetes `Secret` or env var values exposed to `internal/planner/`.
- [ ] All containment mutations remain 100% reversible via `cloudleaf undo` and journaled in `ContainmentRecord`.
- [ ] Least-privilege Helm RBAC preserved (`deploy/helm/cloudleaf/templates/rbac.yaml`).
- [ ] Dedicated `-race` regression tests added for new behavior or bug fixes.

## Verification
- [ ] `gofmt -l cmd internal` is clean
- [ ] `go vet ./...` passes
- [ ] `go test -count=1 -race ./...` passes
- [ ] `go run ./cmd/cloudleaf demo` passes
