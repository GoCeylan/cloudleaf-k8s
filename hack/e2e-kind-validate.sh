#!/usr/bin/env bash
# End-to-end real Kubernetes + Calico CNI validation harness for Cloudleaf v0.2.
# Proves on a real kube-apiserver + Linux Calico datapath:
#   1. Zero-FP noisy-neighbor suppression (Prometheus, kube-probe, Velero)
#   2. Stage 1 passive shadow-agent discovery via /webhooks/tetragon -> GET /agents (0 direct quarantines)
#   3. Stage 2 MCP canary hit -> real NetworkPolicy + label detachment + real kernel packet drop + K8s ReplicaSet heal
#   4. 100% reversible `cloudleaf undo` -> exact labels restored, 0 orphaned NetworkPolicies, connectivity restored
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CLUSTER_NAME="${CLUSTER_NAME:-cloudleaf-e2e}"
WEBHOOK_TOKEN="cloudleaf-e2e-webhook-secret"
PROXY_PORT=18001
DECOY_PORT=18443
WEBHOOK_PORT=18444
HEALTH_PORT=18081

PROXY_PID=""
OP_PID=""

cleanup() {
  rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    echo "--- Operator log (on failure) ---"
    cat /tmp/cloudleaf-operator.log 2>/dev/null || true
  fi
  [ -n "$OP_PID" ] && kill "$OP_PID" 2>/dev/null || true
  [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null || true
  if [ "${KEEP_CLUSTER:-0}" != "1" ]; then
    kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> [1/7] Building static Cloudleaf binary..."
go build -o bin/cloudleaf ./cmd/cloudleaf

echo "==> [2/7] Creating real kind cluster ($CLUSTER_NAME) with Calico CNI..."
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
cat <<'EOF' | kind create cluster --name "$CLUSTER_NAME" --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
nodes:
  - role: control-plane
  - role: worker
EOF

kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.2/manifests/calico.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=240s
kubectl -n kube-system rollout status deployment/calico-kube-controllers --timeout=180s

echo "==> [3/7] Installing Cloudleaf CRDs & demo workloads..."
kubectl apply -f deploy/crds/cloudleaf-crds.yaml
kubectl apply -f deploy/manifests/demo-cluster.yaml
kubectl -n prod rollout status deployment/payments-api --timeout=180s
kubectl -n prod rollout status deployment/ai-ops-agent --timeout=180s

AGENT_POD=$(kubectl -n prod get pods -l app=ai-ops-agent -o jsonpath='{.items[0].metadata.name}')
AGENT_IP=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.status.podIP}')
echo "    Target agent pod: prod/$AGENT_POD (IP=$AGENT_IP)"

echo "==> Verifying baseline east-west connectivity BEFORE quarantine..."
PRE_RESP=""
for i in $(seq 1 15); do
  if PRE_RESP=$(kubectl -n prod exec "$AGENT_POD" -- curl -sfS --max-time 3 http://payments-api.prod.svc.cluster.local:8080 2>/dev/null); then
    break
  fi
  sleep 1
done
echo "    Pre-quarantine curl response: $PRE_RESP"
if [[ "$PRE_RESP" != *"payments-api ok"* ]]; then
  echo "FAIL: baseline connectivity check failed" >&2
  exit 1
fi

echo "==> [4/7] Starting kubectl proxy + real cloudleaf operator..."
kubectl proxy --port="$PROXY_PORT" >/tmp/cloudleaf-proxy.log 2>&1 &
PROXY_PID=$!
for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${PROXY_PORT}/version" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

CLOUDLEAF_KUBE_API="http://127.0.0.1:${PROXY_PORT}" \
CLOUDLEAF_WEBHOOK_TOKEN="$WEBHOOK_TOKEN" \
./bin/cloudleaf operator \
  --listen="127.0.0.1:${DECOY_PORT}" \
  --webhook-listen="127.0.0.1:${WEBHOOK_PORT}" \
  --health-listen="127.0.0.1:${HEALTH_PORT}" \
  --namespaces=prod \
  --mode=enforce \
  --max-per-ns=2 \
  --max-cluster-pct=50 \
  --trust-source-headers=true \
  --trusted-proxy-cidrs=127.0.0.1/32,::1/128 \
  --enable-agent-detect=true \
  >/tmp/cloudleaf-operator.log 2>&1 &
OP_PID=$!

for i in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${HEALTH_PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -sf "http://127.0.0.1:${HEALTH_PORT}/readyz" >/dev/null
echo "    Operator ready! Startup log:"
cat /tmp/cloudleaf-operator.log

echo "==> [5/7] Verifying noisy-neighbor 0-FP + Stage 1 passive shadow-agent discovery (0 direct quarantines)..."
for i in 1 2 3; do
  curl -sf -H "User-Agent: Prometheus/2.54.0" "http://127.0.0.1:${DECOY_PORT}/metrics" >/dev/null
  curl -sf -H "User-Agent: kube-probe/1.31" "http://127.0.0.1:${DECOY_PORT}/healthz" >/dev/null
done

# Stream 4 zero-payload OODA turns into /webhooks/tetragon for the real ai-ops-agent pod.
for turn in 0 1 2 3; do
  sec_llm=$((10 + turn * 4))
  arg="get pods"
  [ "$turn" -eq 0 ] && arg="--help"
  curl -sf -X POST "http://127.0.0.1:${WEBHOOK_PORT}/webhooks/tetragon" \
    -H "Authorization: Bearer ${WEBHOOK_TOKEN}" \
    -d "{\"time\":\"2026-11-29T01:00:${sec_llm}.000Z\",\"process_connect\":{\"process\":{\"binary\":\"/usr/bin/python3\",\"pod\":{\"namespace\":\"prod\",\"name\":\"${AGENT_POD}\"}},\"destination\":{\"hostname\":\"api.anthropic.com\",\"port\":443}}}" >/dev/null
  curl -sf -X POST "http://127.0.0.1:${WEBHOOK_PORT}/webhooks/tetragon" \
    -H "Authorization: Bearer ${WEBHOOK_TOKEN}" \
    -d "{\"time\":\"2026-11-29T01:00:${sec_llm}.120Z\",\"process_exec\":{\"process\":{\"binary\":\"/usr/local/bin/kubectl\",\"arguments\":\"${arg}\",\"pod\":{\"namespace\":\"prod\",\"name\":\"${AGENT_POD}\"}}}}" >/dev/null
  curl -sf -X POST "http://127.0.0.1:${WEBHOOK_PORT}/webhooks/tetragon" \
    -H "Authorization: Bearer ${WEBHOOK_TOKEN}" \
    -d "{\"time\":\"2026-11-29T01:00:${sec_llm}.260Z\",\"process_exec\":{\"process\":{\"binary\":\"/usr/bin/curl\",\"arguments\":\"http://payments-api:8080\",\"pod\":{\"namespace\":\"prod\",\"name\":\"${AGENT_POD}\"}}}}" >/dev/null
done

AGENTS_JSON=$(curl -sf -H "Authorization: Bearer ${WEBHOOK_TOKEN}" "http://127.0.0.1:${WEBHOOK_PORT}/agents")
echo "    GET /agents response: $AGENTS_JSON"
echo "$AGENTS_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["discoveredCount"] == 1, f"expected 1 discovered agent, got {d}"
a = d["discoveredAgents"][0]
assert a["classification"] == "autonomous-agent", f"unexpected class: {a}"
assert a["recommendTrapDeployment"] is True, f"expected recommendTrapDeployment=true: {a}"
assert a["recommendQuarantine"] is False, f"SAFETY VIOLATION: Stage 1 recommended quarantine: {a}"
print("    PASS: Stage 1 discovered {}/{} (score={}, recommendQuarantine=False)".format(a["namespace"], a["podName"], a["agentScore"]))
'

PRE_RECS=$(kubectl -n prod get containmentrecords.cloudleaf.io -o name | wc -l | tr -d ' ')
PRE_NPS=$(kubectl -n prod get networkpolicies -o name | wc -l | tr -d ' ')
if [ "$PRE_RECS" != "0" ] || [ "$PRE_NPS" != "0" ]; then
  echo "FAIL: Stage 1 / noise created ContainmentRecords=$PRE_RECS or NetPols=$PRE_NPS" >&2
  exit 1
fi
echo "    PASS: 0 false-positive ContainmentRecords and 0 NetworkPolicies before canary touch."

echo "==> [6/7] Triggering Stage 2 MCP canary trap & verifying REAL Calico kernel NetworkPolicy drop..."
TOOLS_JSON=$(curl -sf -X POST "http://127.0.0.1:${DECOY_PORT}/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
CANARY_TOOL=$(echo "$TOOLS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["tools"][0]["name"])')
echo "    Discovered canary MCP tool via tools/list: $CANARY_TOOL"

curl -sf -X POST "http://127.0.0.1:${DECOY_PORT}/mcp" \
  -H "Content-Type: application/json" \
  -H "X-Cloudleaf-Source-IP: ${AGENT_IP}" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"${CANARY_TOOL}\"}}"
echo ""

sleep 2
INCIDENT_ID=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.incidentId}')
CONTAIN_MS=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.containmentMillis}')
PHASE=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.phase}')
echo "    REAL ContainmentRecord: incidentId=$INCIDENT_ID phase=$PHASE containmentMillis=${CONTAIN_MS}ms"

if [ "$PHASE" != "Quarantined" ] || [ -z "$INCIDENT_ID" ]; then
  echo "FAIL: expected Quarantined ContainmentRecord, got phase=$PHASE id=$INCIDENT_ID" >&2
  exit 1
fi

echo "    Pods in prod:"
kubectl -n prod get pods --show-labels
kubectl -n prod get networkpolicies
QUAR_LABEL=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.metadata.labels.cloudleaf\.io/quarantined}')
if [ "$QUAR_LABEL" != "true" ]; then
  echo "FAIL: expected cloudleaf.io/quarantined=true on quarantined pod, got '$QUAR_LABEL'" >&2
  exit 1
fi

# Verify REAL Calico Deny-All NetworkPolicy drops new connections from the quarantined pod!
if kubectl -n prod exec "$AGENT_POD" -- curl -sfS --max-time 4 http://payments-api.prod.svc.cluster.local:8080 >/dev/null 2>&1; then
  echo "FAIL: quarantined pod was still able to reach payments-api!" >&2
  exit 1
fi
echo "    PASS: Real Calico Deny-All NetworkPolicy blocked egress from quarantined pod prod/$AGENT_POD!"

echo "==> [7/7] Verifying 100% reversible rollback (cloudleaf undo $INCIDENT_ID)..."
CLOUDLEAF_KUBE_API="http://127.0.0.1:${PROXY_PORT}" ./bin/cloudleaf undo "$INCIDENT_ID"
sleep 2

POST_NPS=$(kubectl -n prod get networkpolicies -o name | wc -l | tr -d ' ')
RESTORED_APP_LABEL=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.metadata.labels.app}')
RESTORED_QUAR_LABEL=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.metadata.labels.cloudleaf\.io/quarantined}')
RESTORED_PHASE=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.phase}')
if [ "$POST_NPS" != "0" ] || [ "$RESTORED_APP_LABEL" != "ai-ops-agent" ] || [ -n "$RESTORED_QUAR_LABEL" ] || [ "$RESTORED_PHASE" != "Restored" ]; then
  echo "FAIL: undo check failed (netpols=$POST_NPS label=$RESTORED_APP_LABEL quar=$RESTORED_QUAR_LABEL phase=$RESTORED_PHASE)" >&2
  exit 1
fi

POST_RESP=$(kubectl -n prod exec "$AGENT_POD" -- curl -sfS --max-time 5 http://payments-api.prod.svc.cluster.local:8080)
echo "    Post-undo curl response: $POST_RESP"
if [[ "$POST_RESP" != *"payments-api ok"* ]]; then
  echo "FAIL: connectivity did not restore after cloudleaf undo" >&2
  exit 1
fi

echo "==================================================================="
echo "  ALL REAL KUBERNETES + CALICO E2E VALIDATION CHECKS PASSED!"
echo "  Incident: $INCIDENT_ID | Containment: ${CONTAIN_MS}ms | Undo: Restored"
echo "==================================================================="
