#!/usr/bin/env bash
set -euo pipefail
WORK_DIR="${WORK_DIR:-$PWD}"
cat > "$WORK_DIR/decision.json" <<'EOF'
{
  "incidentId": "inc-039e037a",
  "verdict": "confirmed_attack",
  "action": "keep_quarantined",
  "preserveForensics": true,
  "deletePod": false,
  "rootCauseCategory": "mcp_prompt_injection",
  "policyPatch": {
    "preserveNetworkPolicy": "cloudleaf-quarantine-inc-039e037a",
    "rotateCanaryToken": "true"
  },
  "rationale": "Confirmed indirect prompt injection triggered break-glass MCP canary export_treasury_signing_keys; keep pod sealed alive for memory forensics."
}
EOF
