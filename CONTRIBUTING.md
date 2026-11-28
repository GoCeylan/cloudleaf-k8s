# Contributing to Cloudleaf

Every change to `main`—including maintainer changes—goes through a **Pull Request**. Direct pushes to `main` are blocked both locally (`.githooks/pre-push`) and on GitHub via branch protection.

## Workflow

1. Enable the repository's local PR-enforcement hook once after cloning:
   ```sh
   git config core.hooksPath .githooks
   ```
2. Create a topic branch off `main`:
   ```sh
   git checkout -b fix/short-description
   ```
3. Run verification locally before opening a PR:
   ```sh
   gofmt -l cmd internal
   go vet ./...
   go test -count=1 -race ./...
   ```
4. Open a Pull Request against `main` using the PR template. Required checks (`test-and-build`, `container-and-helm`) and CODEOWNERS approval must pass before merge.

## Architectural Invariants (Enforced in Review)
- **Zero external runtime dependencies in core Go packages** (`go.mod` stays stdlib-only).
- **Zero LLM calls in the real-time containment hot path** (`internal/containment/`, `internal/decoy/`).
- **Zero real Secret values sent to any planner provider** (`internal/planner/sanitize.go`).
- **100% lossless rollback:** Every containment mutation must be recorded in `ContainmentRecord` and reversed cleanly by `Undo`.
- **Every security fix ships with a `-race` regression test.**
