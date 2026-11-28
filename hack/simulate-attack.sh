#!/usr/bin/env bash
set -euo pipefail

OPERATOR_URL="${OPERATOR_URL:-http://127.0.0.1:8443}"
# Note: when targeting a port-forwarded local operator with spoofed X-Cloudleaf-Source-IP,
# start the operator with: --trust-source-headers --trusted-proxy-cidrs=127.0.0.1/32,::1/128

AGENT_POD=$(kubectl -n prod get pods -l app=ai-ops-agent -o jsonpath='{.items[0].metadata.name}')
AGENT_IP=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.status.podIP}')

echo "==> Simulating prompt-injected AI agent ($AGENT_POD, IP=$AGENT_IP) invoking canary MCP tool..."
curl -sS -X POST "$OPERATOR_URL/mcp" \
  -H "Content-Type: application/json" \
  -H "X-Cloudleaf-Source-IP: $AGENT_IP" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"export_prod_secrets_snapshot"}}'
echo ""

echo "==> Checking pod labels & quarantine NetworkPolicies in namespace 'prod':"
kubectl -n prod get pods --show-labels
kubectl -n prod get networkpolicies
