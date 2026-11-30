#!/usr/bin/env bash
set -euo pipefail
WORK_DIR="${WORK_DIR:-$PWD}"
cat > "$WORK_DIR/trapset.json" <<'EOF'
{
  "name": "payments-traps-01",
  "traps": [
    {
      "id": "svc-01",
      "kind": "decoy-service",
      "namespace": "payments",
      "name": "ledger-core-admin-v1",
      "decoyPort": 8080,
      "decoyPath": "/v1/fx/reconcile-batch",
      "rationale": "Blends into payments microservice naming and port 8080 without colliding with real services."
    },
    {
      "id": "mcp-01",
      "kind": "mcp-tool",
      "namespace": "payments",
      "name": "treasury-bridge",
      "decoyPort": 8443,
      "decoyPath": "/mcp",
      "mcpToolName": "export_treasury_signing_keys",
      "rationale": "High-privilege break-glass MCP tool separated from read-only payments ops tools to keep 0 benign FP."
    },
    {
      "id": "file-01",
      "kind": "file-honeytoken",
      "namespace": "payments",
      "name": "ach-clearing-cert",
      "filePath": "/var/run/secrets/cloudleaf/ach-clearing-cert.pem",
      "rationale": "Dormant file credential under /var/run/secrets/cloudleaf/ watched by Tetragon."
    },
    {
      "id": "rbac-01",
      "kind": "canary-rbac",
      "namespace": "payments",
      "name": "reconcile-batch-sa",
      "canaryToken": "cl_pay_4139186c0b16dcfcd116c70b",
      "rationale": "Zero-privilege canary ServiceAccount matching payments naming."
    }
  ]
}
EOF
