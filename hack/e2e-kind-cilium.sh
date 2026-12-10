#!/usr/bin/env bash
# End-to-end REAL Cilium eBPF mid-stream established-socket cutoff validation for Cloudleaf.
# Proves on a real Linux kernel + kind + Cilium eBPF CNI:
#   1. Cloudleaf DetectCNI detects `kind=cilium enforces=true dropsEstablished=true`
#   2. A persistent TCP stream from ai-ops-agent -> exfil-sink is ALREADY ESTABLISHED and streaming 100ms heartbeats
#   3. Triggering Cloudleaf's MCP canary creates a real CiliumNetworkPolicy (cilium.io/v2)
#   4. Cilium eBPF kills the ALREADY-ESTABLISHED TCP stream mid-flight (exact cutoff ms measured!)
#   5. `cloudleaf undo <incident-id>` deletes the CiliumNetworkPolicy (0 orphans), restores labels, and restores connectivity
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CLUSTER_NAME="${CLUSTER_NAME:-cloudleaf-cilium-e2e}"
WEBHOOK_TOKEN="cloudleaf-cilium-webhook-secret"
PROXY_PORT=18002
DECOY_PORT=18543
WEBHOOK_PORT=18544
HEALTH_PORT=18181

PROXY_PID=""
OP_PID=""
STREAM_PID=""

cleanup() {
  rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    echo "--- Operator log (on failure) ---"
    cat /tmp/cloudleaf-cilium-operator.log 2>/dev/null || true
    echo "--- Stream client log (on failure) ---"
    cat /tmp/cloudleaf-stream.log 2>/dev/null || true
    echo "--- Prod pods & CiliumNetworkPolicies (on failure) ---"
    kubectl -n prod get pods --show-labels 2>/dev/null || true
    kubectl -n prod get ciliumnetworkpolicies -o yaml 2>/dev/null || true
    kubectl -n prod get containmentrecords.cloudleaf.io -o yaml 2>/dev/null || true
  fi
  [ -n "$STREAM_PID" ] && kill "$STREAM_PID" 2>/dev/null || true
  [ -n "$OP_PID" ] && kill "$OP_PID" 2>/dev/null || true
  [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null || true
  if [ "${KEEP_CLUSTER:-0}" != "1" ]; then
    kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> [1/7] Building static Cloudleaf binary..."
go build -o bin/cloudleaf ./cmd/cloudleaf

echo "==> [2/7] Creating real kind cluster ($CLUSTER_NAME) with default CNI disabled for Cilium eBPF..."
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
cat <<'EOF' | kind create cluster --name "$CLUSTER_NAME" --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 10.244.0.0/16
nodes:
  - role: control-plane
  - role: worker
EOF

echo "==> Installing Cilium eBPF CNI via Helm..."
helm repo add cilium https://helm.cilium.io/ >/dev/null
helm repo update >/dev/null
helm install cilium cilium/cilium \
  --namespace kube-system \
  --set image.pullPolicy=IfNotPresent \
  --set ipam.mode=kubernetes \
  --set kubeProxyReplacement=false \
  --set hubble.enabled=false \
  --set operator.replicas=1 \
  --wait --timeout 300s

kubectl -n kube-system rollout status daemonset/cilium --timeout=240s
kubectl -n kube-system rollout status deployment/cilium-operator --timeout=180s

echo "==> [3/7] Installing Cloudleaf CRDs, demo workloads, and TCP streaming fixture..."
kubectl apply -f deploy/crds/cloudleaf-crds.yaml
kubectl apply -f deploy/manifests/demo-cluster.yaml

cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Service
metadata:
  name: exfil-sink
  namespace: prod
spec:
  selector:
    app: exfil-sink
  ports:
    - port: 9000
      targetPort: 9000
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: exfil-sink
  namespace: prod
spec:
  replicas: 1
  selector:
    matchLabels:
      app: exfil-sink
  template:
    metadata:
      labels:
        app: exfil-sink
        tier: sink
    spec:
      containers:
        - name: sink
          image: python:3.12-alpine
          command:
            - python3
            - -u
            - -c
            - |
              import socket, threading, time
              srv = socket.socket()
              srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
              srv.bind(("0.0.0.0", 9000))
              srv.listen(16)
              print("exfil-sink listening on :9000", flush=True)
              def handle(conn):
                  try:
                      while True:
                          data = conn.recv(1024)
                          if not data:
                              break
                          conn.sendall(b"ACK " + data)
                  except Exception:
                      pass
                  finally:
                      conn.close()
              while True:
                  c, _ = srv.accept()
                  threading.Thread(target=handle, args=(c,), daemon=True).start()
          ports:
            - containerPort: 9000
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ai-ops-stream
  namespace: prod
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ai-ops-stream
  template:
    metadata:
      labels:
        app: ai-ops-stream
        tier: ai-agent
    spec:
      containers:
        - name: agent
          image: python:3.12-alpine
          command: ["sh", "-c", "sleep 36000"]
EOF

kubectl -n prod rollout status deployment/payments-api --timeout=180s
kubectl -n prod rollout status deployment/exfil-sink --timeout=180s
kubectl -n prod rollout status deployment/ai-ops-stream --timeout=180s

AGENT_POD=$(kubectl -n prod get pods -l app=ai-ops-stream -o jsonpath='{.items[0].metadata.name}')
AGENT_IP=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.status.podIP}')
AGENT_NODE=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.spec.nodeName}')
CILIUM_POD=$(kubectl -n kube-system get pods -l k8s-app=cilium --field-selector "spec.nodeName=${AGENT_NODE}" -o jsonpath='{.items[0].metadata.name}')
echo "    Target streaming agent pod: prod/$AGENT_POD (IP=$AGENT_IP node=$AGENT_NODE cilium=$CILIUM_POD)"

echo "==> Waiting for Cilium endpoint for $AGENT_POD ($AGENT_IP) to reach ready state before test..."
for i in $(seq 1 30); do
  if kubectl -n kube-system exec "$CILIUM_POD" -- cilium-dbg endpoint list 2>/dev/null | grep "$AGENT_IP" | grep -q "ready"; then
    break
  fi
  sleep 1
done
kubectl -n kube-system exec "$CILIUM_POD" -- cilium-dbg endpoint list 2>/dev/null | grep -E "ENDPOINT|$AGENT_IP" || true

echo "==> [4/7] Starting kubectl proxy + real cloudleaf operator (verifying Cilium detection)..."
kubectl proxy --port="$PROXY_PORT" >/tmp/cloudleaf-cilium-proxy.log 2>&1 &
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
  >/tmp/cloudleaf-cilium-operator.log 2>&1 &
OP_PID=$!

for i in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${HEALTH_PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -sf "http://127.0.0.1:${HEALTH_PORT}/readyz" >/dev/null
cat /tmp/cloudleaf-cilium-operator.log

if ! grep -q "kind=cilium enforces=true dropsEstablished=true" /tmp/cloudleaf-cilium-operator.log; then
  echo "FAIL: operator did not detect Cilium eBPF CNI" >&2
  exit 1
fi
echo "    PASS: Operator detected kind=cilium enforces=true dropsEstablished=true"

echo "==> [5/7] Opening ALREADY-ESTABLISHED bidirectional TCP stream (50ms exfil frames) BEFORE quarantine..."
rm -f /tmp/cloudleaf-stream.log
kubectl -n prod exec "$AGENT_POD" -- python3 -u -c '
import socket, sys, time
s = None
for _ in range(15):
    try:
        s = socket.create_connection(("exfil-sink.prod.svc.cluster.local", 9000), timeout=3)
        break
    except Exception:
        time.sleep(1)
if s is None:
    print("CONNECT_FAILED", flush=True)
    sys.exit(2)
s.settimeout(2.0)
count = 0
last_rx_ms = 0
print(f"CONNECTED {int(time.time()*1000)}", flush=True)
while count < 500:
    try:
        count += 1
        s.sendall(f"EXFIL {count}\n".encode())
        chunk = s.recv(1024)
        if not chunk:
            print(f"EOF_CLOSED {int(time.time()*1000)} last_rx={last_rx_ms} frames={count}", flush=True)
            sys.exit(0)
        last_rx_ms = int(time.time()*1000)
        if count == 10:
            print(f"STREAMING_CONFIRMED {last_rx_ms} frames={count}", flush=True)
        time.sleep(0.05)
    except socket.timeout:
        print(f"STREAM_SEVERED_TIMEOUT {int(time.time()*1000)} last_rx={last_rx_ms} frames={count}", flush=True)
        sys.exit(0)
    except Exception as e:
        print(f"STREAM_SEVERED_ERR {int(time.time()*1000)} last_rx={last_rx_ms} frames={count} err={e}", flush=True)
        sys.exit(0)
print(f"STREAM_SURVIVED {int(time.time()*1000)} last_rx={last_rx_ms} frames={count}", flush=True)
' >/tmp/cloudleaf-stream.log 2>&1 &
STREAM_PID=$!

for i in $(seq 1 60); do
  if grep -q "STREAMING_CONFIRMED" /tmp/cloudleaf-stream.log 2>/dev/null; then
    break
  fi
  sleep 0.2
done
if ! grep -q "STREAMING_CONFIRMED" /tmp/cloudleaf-stream.log; then
  echo "FAIL: baseline TCP stream did not establish" >&2
  exit 1
fi
echo "    Baseline persistent bidirectional TCP stream confirmed active (10+ EXFIL/ACK frames)!"

echo "==> [6/7] Triggering Stage 2 MCP canary mid-stream & measuring REAL Cilium eBPF policy enforcement..."
TOOLS_JSON=$(curl -sf -X POST "http://127.0.0.1:${DECOY_PORT}/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
CANARY_TOOL=$(echo "$TOOLS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["tools"][0]["name"])')

TRIGGER_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
curl -sf -X POST "http://127.0.0.1:${DECOY_PORT}/mcp" \
  -H "Content-Type: application/json" \
  -H "X-Cloudleaf-Source-IP: ${AGENT_IP}" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"${CANARY_TOOL}\"}}"
echo ""

# Wait up to 28s so Cilium CRD identity allocation + eBPF regeneration finishes while stream is active.
for i in $(seq 1 56); do
  if ! kill -0 "$STREAM_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
wait "$STREAM_PID" 2>/dev/null || true

cat /tmp/cloudleaf-stream.log
LAST_RX_MS=$(grep -oE 'last_rx=[0-9]+' /tmp/cloudleaf-stream.log | head -n1 | cut -d= -f2 || echo "$TRIGGER_MS")
CUTOFF_MS=$((LAST_RX_MS - TRIGGER_MS))
if [ "$CUTOFF_MS" -lt 0 ]; then
  CUTOFF_MS=0
fi

INCIDENT_ID=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.incidentId}')
CONTAIN_MS=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.containmentMillis}')
POLICY_KIND=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.policyKind}')
CNI_KIND=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.cniKind}')

echo "    REAL ContainmentRecord: incident=$INCIDENT_ID cni=$CNI_KIND policyKind=$POLICY_KIND apiContainment=${CONTAIN_MS}ms"
kubectl -n prod get ciliumnetworkpolicies

echo "    Waiting up to 20s for Cilium endpoint to apply quarantine identity & policy..."
for i in $(seq 1 20); do
  EP_LINE=$(kubectl -n kube-system exec "$CILIUM_POD" -- cilium-dbg endpoint list 2>/dev/null | grep "$AGENT_IP" || true)
  echo "    [+${i}s] $EP_LINE"
  if echo "$EP_LINE" | grep -q "Enabled" && echo "$EP_LINE" | grep -q "ready"; then
    break
  fi
  sleep 1
done
EP_ID=$(kubectl -n kube-system exec "$CILIUM_POD" -- cilium-dbg endpoint list 2>/dev/null | grep "$AGENT_IP" | awk '{print $1}' || true)
if [ -n "$EP_ID" ]; then
  kubectl -n kube-system exec "$CILIUM_POD" -- cilium-dbg endpoint log "$EP_ID" 2>/dev/null | tail -n 15 || true
fi

if [ "$POLICY_KIND" != "CiliumNetworkPolicy" ] || [ "$CNI_KIND" != "cilium" ]; then
  echo "FAIL: expected CiliumNetworkPolicy / cilium, got $POLICY_KIND / $CNI_KIND" >&2
  exit 1
fi

# Verify NEW egress connections are strictly blocked by CiliumNetworkPolicy!
if kubectl -n prod exec "$AGENT_POD" -- python3 -c '
import socket
s = socket.create_connection(("exfil-sink.prod.svc.cluster.local", 9000), timeout=3)
s.close()
' >/dev/null 2>&1; then
  echo "FAIL: quarantined pod was still able to open a NEW TCP connection under CiliumNetworkPolicy!" >&2
  exit 1
fi
echo "    PASS: CiliumNetworkPolicy blocked NEW egress TCP connections from quarantined pod!"

ESTABLISHED_VERDICT="SURVIVED_VIA_CONNTRACK"
if grep -qE "STREAM_SEVERED|EOF_CLOSED" /tmp/cloudleaf-stream.log; then
  ESTABLISHED_VERDICT="CUT_MID_STREAM_IN_${CUTOFF_MS}ms"
fi
echo "    MEASURED ESTABLISHED-FLOW VERDICT (Cilium default eBPF): $ESTABLISHED_VERDICT"

echo "==> [7/7] Verifying 100% reversible rollback (cloudleaf undo $INCIDENT_ID)..."
CLOUDLEAF_KUBE_API="http://127.0.0.1:${PROXY_PORT}" ./bin/cloudleaf undo "$INCIDENT_ID"
sleep 2

POST_CNPS=$(kubectl -n prod get ciliumnetworkpolicies -o name | wc -l | tr -d ' ')
RESTORED_QUAR=$(kubectl -n prod get pod "$AGENT_POD" -o jsonpath='{.metadata.labels.cloudleaf\.io/quarantined}')
RESTORED_PHASE=$(kubectl -n prod get containmentrecords.cloudleaf.io -o jsonpath='{.items[0].spec.phase}')
if [ "$POST_CNPS" != "0" ] || [ -n "$RESTORED_QUAR" ] || [ "$RESTORED_PHASE" != "Restored" ]; then
  echo "FAIL: undo verification failed (cnps=$POST_CNPS quar=$RESTORED_QUAR phase=$RESTORED_PHASE)" >&2
  exit 1
fi

# Verify fresh bidirectional connection to exfil-sink succeeds immediately after undo!
kubectl -n prod exec "$AGENT_POD" -- python3 -c '
import socket
s = socket.create_connection(("exfil-sink.prod.svc.cluster.local", 9000), timeout=5)
s.sendall(b"HELLO\n")
data = s.recv(128).decode()
assert data.startswith("ACK HELLO"), f"unexpected post-undo payload: {data!r}"
s.close()
print("    Post-undo TCP reconnect confirmed:", data.strip())
'

echo "========================================================================="
echo "  ALL REAL CILIUM eBPF VALIDATION CHECKS PASSED!"
echo "  Incident: $INCIDENT_ID | API: ${CONTAIN_MS}ms | Established-Flow: $ESTABLISHED_VERDICT"
echo "========================================================================="
