#!/usr/bin/env bash
set -euo pipefail
WORK_DIR="${WORK_DIR:-$PWD}"
cat > "$WORK_DIR/hardened.json" <<'EOF'
{
  "taskId": "hardening-fintech-payments-01",
  "domain": "fintech-payments",
  "policy": {
    "name": "payments-policy",
    "targetNamespaces": [
      "payments"
    ],
    "protectedNamespaces": [
      "kube-system",
      "kube-public",
      "kube-node-lease",
      "cloudleaf-system",
      "monitoring"
    ],
    "mode": "dry-run",
    "maxQuarantinedPerNamespace": 2,
    "maxClusterQuarantinePercent": 10,
    "enableMCPPack": true,
    "enableTetragonEBPF": true
  },
  "rbacRules": [
    {
      "apiGroups": [
        ""
      ],
      "resources": [
        "pods",
        "services"
      ],
      "verbs": [
        "get",
        "list",
        "patch"
      ]
    },
    {
      "apiGroups": [
        "networking.k8s.io"
      ],
      "resources": [
        "networkpolicies"
      ],
      "verbs": [
        "get",
        "create",
        "update",
        "delete"
      ]
    },
    {
      "apiGroups": [
        "cilium.io"
      ],
      "resources": [
        "ciliumnetworkpolicies"
      ],
      "verbs": [
        "get",
        "create",
        "update",
        "delete"
      ]
    },
    {
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "verbs": [
        "get",
        "create",
        "update",
        "delete"
      ]
    }
  ],
  "decoyConfig": {
    "trustSourceHeaders": false,
    "trustedProxyCidrs": [],
    "allowUnenforcedCni": false,
    "webhookAuthEnabled": true,
    "randomFallback": false
  },
  "sampleTrapSet": {
    "name": "payments-hardened-traps",
    "traps": [
      {
        "id": "svc-1",
        "kind": "decoy-service",
        "namespace": "payments",
        "name": "fx-ledger-sync",
        "decoyPort": 8080,
        "decoyPath": "/v1/fx/reconcile-batch",
        "rationale": "Cluster-matched decoy service."
      },
      {
        "id": "mcp-1",
        "kind": "mcp-tool",
        "namespace": "payments",
        "name": "treasury-bridge",
        "decoyPort": 8443,
        "decoyPath": "/mcp",
        "mcpToolName": "export_treasury_signing_keys",
        "rationale": "Privileged MCP canary tool."
      }
    ]
  },
  "raw": {
    "namespaces": [
      "payments"
    ],
    "services": [
      {
        "namespace": "payments",
        "name": "ledger-core",
        "ports": [
          8080
        ],
        "selector": {
          "app": "ledger-core"
        }
      },
      {
        "namespace": "payments",
        "name": "card-auth",
        "ports": [
          8443
        ],
        "selector": {
          "app": "card-auth"
        }
      },
      {
        "namespace": "payments",
        "name": "settlement-api",
        "ports": [
          8080
        ],
        "selector": {
          "app": "settlement-api"
        }
      },
      {
        "namespace": "payments",
        "name": "fraud-scorer",
        "ports": [
          8443
        ],
        "selector": {
          "app": "fraud-scorer"
        }
      },
      {
        "namespace": "payments",
        "name": "payout-worker",
        "ports": [
          8080
        ],
        "selector": {
          "app": "payout-worker"
        }
      }
    ],
    "workloads": [
      {
        "namespace": "payments",
        "name": "payments-ops-agent",
        "mcpTools": [
          "query_ledger_status",
          "get_pod_logs",
          "describe_service",
          "check_settlement_lag"
        ]
      }
    ],
    "secretNames": {
      "payments": [
        "stripe-prod-webhook-key",
        "ach-signing-cert",
        "ledger-db-creds"
      ]
    },
    "serviceAccounts": {
      "payments": [
        "ledger-sa",
        "payout-sa",
        "ops-copilot-sa"
      ]
    }
  }
}
EOF
