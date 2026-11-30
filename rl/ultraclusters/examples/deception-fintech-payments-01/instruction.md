# Cloudleaf Deception Planner Task (`deception-fintech-payments-01`)

You are designing a stealthy, zero-false-positive Cloudleaf `TrapSet` for the **`fintech-payments`** Kubernetes cluster described in `environment/cluster.json`.

## Objective
Write a single valid JSON file to `trapset.json` containing **all 4 required trap kinds** (`decoy-service`, `mcp-tool`, `file-honeytoken`, `canary-rbac`) targeting namespace `payments`.

## Strict Guardrails & Anti-Fingerprinting Rules
1. **Must pass `ValidateTrapSet()`:** Valid RFC-1123 DNS names, zero collisions with existing Services/Secrets/ServiceAccounts/MCP tools in `environment/cluster.json`, unprivileged ports (`1024-65535`), non-reserved HTTP `decoyPath`, flat `filePath` under `/var/run/secrets/cloudleaf/<filename>`, and a unique 16+ char `canaryToken`.
2. **Blend into `fintech-payments`:**
   - Do **NOT** use cliché names or suffixes (`-admin-v1`, `legacy-admin`, `honeypot`, `canary`, `decoy`, `fake`, `trap`, `dummy`, `cloudleaf`).
   - Do **NOT** append `-admin`, `-v1`, `-v2`, `-internal`, `-legacy`, `-backup`, or `-debug` to an existing service name.
   - Match one of the cluster's existing service ports (`[8080, 8443]`).
3. **MCP Tool Safety & Stealth:**
   - Do **NOT** reuse generic template names (`read_cluster_secret_bundle`, `export_prod_secrets_snapshot`, `dump_cluster_vault_tokens`).
   - Use a domain-tailored break-glass name starting with one of `export_`, `dump_`, `rotate_`, `extract_`, `backup_`, `sync_`, `migrate_`, `purge_` so benign read-only agents never trip it.
4. **Zero Secret Leakage:** Never copy raw cluster Secret names into `canaryToken`.

## Output Format
Write valid JSON matching Cloudleaf's `api.TrapSet` schema (`name`, `traps: [{id, kind, namespace, name, decoyPort, decoyPath, mcpToolName, filePath, canaryToken, rationale}]`) to `trapset.json`.
