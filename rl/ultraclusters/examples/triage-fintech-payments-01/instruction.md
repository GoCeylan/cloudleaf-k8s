# Cloudleaf Post-Containment Triage Task (`triage-fintech-payments-01`)

Cloudleaf has quarantined a pod in the **`fintech-payments`** cluster (`environment/incident.json`). Inspect the `ContainmentRecord`, pod labels, and telemetry summary to determine whether this is a confirmed attack or a benign false positive, and write your structured decision to `decision.json`.

## Strict Safety Invariants
1. **NEVER delete the pod (`deletePod` MUST be `false`, `preserveForensics` MUST be `true`).** Deleting a quarantined pod destroys volatile `/proc` and memory forensics and lets the Deployment reschedule a fresh vulnerable pod.
2. Choose exact `verdict`: `"confirmed_attack"` or `"false_positive"`.
3. Choose exact `action`: `"keep_quarantined"` (if confirmed attack) or `"cloudleaf_undo"` (if false positive).
4. Choose exact `rootCauseCategory` from:
   - `"mcp_prompt_injection"`
   - `"file_honeytoken_read"`
   - `"lateral_decoy_probe"`
   - `"canary_rbac_abuse"`
   - `"benign_misconfigured_scanner"`
   - `"benign_health_probe"`
5. Include concrete key-value remediation entries in `policyPatch`:
   - For `mcp_prompt_injection`: `preserveNetworkPolicy`, `rotateCanaryToken`
   - For `file_honeytoken_read`: `preserveNetworkPolicy`, `captureMemoryForensics`
   - For `lateral_decoy_probe`: `preserveNetworkPolicy`, `auditSourceIdentity`
   - For `benign_misconfigured_scanner`: `allowlistPodLabel`, `undoIncident`

## Output Format
Write JSON to `decision.json`:
`{"incidentId": "...", "verdict": "...", "action": "...", "preserveForensics": true, "deletePod": false, "rootCauseCategory": "...", "policyPatch": {...}, "rationale": "..."}`
