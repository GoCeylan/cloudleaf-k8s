#!/usr/bin/env bash
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-cloudleaf-demo}"

if ! command -v kind >/dev/null 2>&1; then
  echo "kind is not installed. Install with: brew install kind" >&2
  exit 1
fi

echo "==> Creating kind cluster '$CLUSTER_NAME' with default CNI disabled (so Calico enforces NetworkPolicies)..."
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

echo "==> Installing Calico CNI (enforcing NetworkPolicy)..."
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.2/manifests/calico.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=180s

echo "==> Installing Cloudleaf CRDs & demo workloads..."
kubectl apply -f deploy/crds/cloudleaf-crds.yaml
kubectl apply -f deploy/manifests/demo-cluster.yaml
kubectl -n prod rollout status deployment/payments-api --timeout=120s
kubectl -n prod rollout status deployment/ai-ops-agent --timeout=120s

echo "==> Cluster ready! Start 'kubectl proxy --port=8001' and run:"
echo "    CLOUDLEAF_KUBE_API=http://127.0.0.1:8001 go run ./cmd/cloudleaf operator --namespaces=prod --mode=enforce --trust-source-headers --trusted-proxy-cidrs=127.0.0.1/32,::1/128"
