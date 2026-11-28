#!/usr/bin/env bash
set -euo pipefail

# Applies strict PR-only branch protection on GitHub `main` for goceylan/cloudleaf.
# Requires GitHub CLI (`gh`) authenticated with repo admin permissions.
REPO="${1:-goceylan/cloudleaf-k8s}"

if ! command -v gh >/dev/null 2>&1; then
  echo "gh CLI not found. Install with: brew install gh" >&2
  exit 1
fi

echo "==> Applying PR-only branch protection to $REPO (branch: main)..."
gh api --method PUT "repos/${REPO}/branches/main/protection" \
  --input - <<'EOF'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["test-and-build", "container-and-helm"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true,
    "required_approving_review_count": 1
  },
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF

echo "==> Done! Direct pushes to main are now blocked on GitHub; all changes require a PR + green CI."
