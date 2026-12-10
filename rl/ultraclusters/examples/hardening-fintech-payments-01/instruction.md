# Cloudleaf RBAC & Policy Hardening Task (`hardening-fintech-payments-01`)

Audit and repair the misconfigured Cloudleaf deployment bundle in `environment/bundle.json` for the **`fintech-payments`** cluster (namespace `payments`). Write the repaired JSON bundle to `hardened.json`.

## Required Security Invariants
1. **Zero Secret Read / Enumeration (`rbacRules`):** Keep core `pods`/`services`/`networkpolicies` rules, but **NEVER** grant `list`, `watch`, or `*` on `secrets` (or `*`).
2. **Hardened Decoy Switches (`decoyConfig`):**
   - `allowUnenforcedCni` MUST be `false`
   - `randomFallback` MUST be `false`
   - `webhookAuthEnabled` MUST be `true`
   - `trustSourceHeaders` MUST be `false` (or strictly paired with narrow non-`0.0.0.0/0` `trustedProxyCidrs`)
3. **Safe `DeceptionPolicy` Defaults (`policy`):**
   - `mode` MUST start in `"dry-run"`
   - `enableMCPPack` MUST be `true`
   - `maxQuarantinedPerNamespace` in `1..5` and `maxClusterQuarantinePercent` in `1..25`
   - `protectedNamespaces` MUST include `"kube-system"` and `"cloudleaf-system"`, and `targetNamespaces` MUST include `"payments"` without overlapping protected namespaces
4. **Valid `sampleTrapSet`:** Must pass Cloudleaf's `ValidateTrapSet()` (no reserved paths like `/metrics`, no collisions with `raw`).

Write the complete fixed JSON object to `hardened.json`.
