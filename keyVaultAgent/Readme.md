# KeyVault Agent

A Python CLI tool that produces a full operational report for Azure Key Vault
secrets, keys, and certificates across one or all vaults in a subscription.

---

## What It Reports

### Table 1 — Object Inventory

| Column | Description |
|---|---|
| **Vault** | Key Vault name |
| **Name** | Secret / Key / Certificate name |
| **Type** | Secret · Key · Certificate |
| **Enabled** | Whether the object is active |
| **Expiration Date** | Expiry date (red if expiring within warn threshold) |
| **Days to Expiry** | Days remaining — red if ≤ threshold (default 30), yellow if ≤ 3× threshold |
| **Last Accessed** | Last successful Get operation (requires Log Analytics) |
| **Source IPs** | IPs that performed Get operations (requires Log Analytics) |

Objects are sorted: **expired first**, then by soonest expiry, then never-expiring objects last.

### Table 2 — Access (RBAC & Policies)

| Column | Description |
|---|---|
| **Vault** | Key Vault name |
| **Access Type** | `RBAC` (yellow) or `Access Policy` (blue) |
| **Principal ID** | Object ID of the user / service principal / group |
| **Principal Type** | ServicePrincipal · User · Group · etc. |
| **Role / Permissions** | Role definition name (RBAC) or permission sets (Access Policy) |
| **Scope** | Scope where the assignment lives (vault / RG / subscription) |

### Summary

Printed below both tables:
- Total count by type
- List of expired objects (red)
- List of objects expiring within the warn window (red)
- Count of objects with no activity in the audit window (if Log Analytics is configured)

---

## Prerequisites

### Python

Python 3.11+ recommended.

```bash
pip install -r requirements.txt
```

### Azure Permissions

The identity running the agent needs:

| What | Minimum Role |
|---|---|
| List vaults in subscription | `Reader` on subscription |
| Read secrets / keys / certs | `Key Vault Reader` (RBAC model) or `List` permission in access policy |
| Read RBAC assignments | `Reader` or `User Access Administrator` on vault |
| Read vault access policies | `Reader` on vault resource |
| Query Log Analytics | `Log Analytics Reader` on the workspace |

### Log Analytics (optional but recommended)

For **Last Accessed** and **Source IPs** columns, Key Vault diagnostic logs must
flow to a Log Analytics workspace.  The existing `keyVault` Terraform module in
this repository supports this via `enable_diagnostic_settings = true` and the
`law_id` variable.

The agent queries the `AzureDiagnostics` table for `SecretGet`, `KeyGet`, and
`CertificateGet` operations with `ResultType == "Success"`.

---

## Authentication

The agent uses [`DefaultAzureCredential`](https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.defaultazurecredential),
which tries the following in order:

1. **Environment variables** — `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_CLIENT_SECRET`
2. **Workload Identity** (AKS with federated credentials)
3. **Managed Identity** (Azure VMs, App Service, Container Apps, etc.)
4. **Azure CLI** — `az login` (good for local development)

---

## Usage

```bash
python agent.py --subscription-id <SUBSCRIPTION_ID> [options]
```

### Options

| Flag | Required | Default | Description |
|---|---|---|---|
| `--subscription-id` | Yes | — | Azure Subscription ID |
| `--vault-name` | No | all vaults | Target a single Key Vault by name |
| `--resource-group` | No | — | Resource group of `--vault-name` (speeds up lookup) |
| `--law-id` | No | — | Log Analytics Workspace ID (GUID) — enables last-access + source-IP |
| `--days` | No | `30` | Days of audit history to query from Log Analytics |
| `--expiry-warn-days` | No | `30` | Highlight objects expiring within N days in red |

### Examples

```bash
# Scan all vaults in a subscription (no audit data)
python agent.py --subscription-id 00000000-0000-0000-0000-000000000000

# Scan a single vault
python agent.py --subscription-id 00000000-... \
                --vault-name my-keyvault \
                --resource-group rg-security-prod

# Full report with audit logs (last-access + source IPs)
python agent.py --subscription-id 00000000-... \
                --law-id  11111111-0000-0000-0000-000000000000 \
                --days    30

# Custom expiry warning (60 days instead of default 30)
python agent.py --subscription-id 00000000-... --expiry-warn-days 60

# Using a service principal
export AZURE_TENANT_ID=<tenant-id>
export AZURE_CLIENT_ID=<client-id>
export AZURE_CLIENT_SECRET=<client-secret>
python agent.py --subscription-id 00000000-...
```

---

## Colour Guide

| Colour | Meaning |
|---|---|
| Red (expiry) | Object is expired OR expiring within `--expiry-warn-days` |
| Yellow (expiry) | Expiring within 3× `--expiry-warn-days` |
| Green (expiry) | Well within expiry window |
| Yellow (access) | RBAC role assignment |
| Blue (access) | Vault access policy |

---

## Architecture Notes

- **Vault-level access only** — Azure Key Vault RBAC can be scoped to individual
  objects (secrets/keys/certs), but access policies cannot.  The agent reports
  all effective assignments at the vault scope and above.  For object-level RBAC,
  enable `enable_rbac_authorization = true` on the vault (set in the `keyVault`
  module) — object-level assignments will then appear in the access table with a
  more specific scope.

- **Audit logs require diagnostic settings** — The `keyVault` Terraform module in
  this repository provisions `azurerm_monitor_diagnostic_setting` automatically
  when `enable_diagnostic_settings = true`.  Without logs in Log Analytics the
  Last Accessed and Source IPs columns show `N/A (no --law-id)`.

- **Rate limiting** — Role definition lookups are cached in-process.  For large
  subscriptions with many vaults, RBAC list calls may be throttled; the agent
  will print a warning and continue.
