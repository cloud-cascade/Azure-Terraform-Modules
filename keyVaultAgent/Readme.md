# KeyVault Agent

An AI-powered Azure Key Vault security audit tool. Claude (`claude-opus-4-6` with
adaptive thinking) acts as the analyst — it calls Azure APIs as tools, reasons over
the results, and produces a structured Markdown security report.

---

## How It Works

Claude orchestrates four tools in sequence, then synthesises a full report:

```
list_key_vaults     ──▶  discover target vaults
get_vault_objects   ──▶  inventory secrets / keys / certs + expiry dates
get_vault_access    ──▶  RBAC assignments + vault access policies
query_audit_logs    ──▶  last-access timestamps + source IPs  (needs --law-id)
```

Each tool call is shown in the terminal as it executes. Claude's final report is
rendered as Markdown with:

- **Executive Summary** — counts, top risks
- **Expiration Status** — 🔴 EXPIRED · ⚠️ EXPIRING SOON · ✅ Healthy
- **Access Control** — who can access each vault and how
- **Audit Findings** — last-access times, source IPs, never-accessed objects
- **Risk Highlights** — specific actionable findings sorted by severity

---

## Prerequisites

### Python

Python 3.11+ recommended.

```bash
pip install -r requirements.txt
```

### API Keys

| Variable | Required | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | **Yes** | Anthropic API key — get one at console.anthropic.com |
| `AZURE_*` env vars | For SP auth | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` |

### Azure Permissions

The identity running the agent needs:

| What | Minimum Role |
|---|---|
| List vaults in subscription | `Reader` on subscription |
| Read secrets / keys / certs | `Key Vault Reader` (RBAC) or `List` in access policy |
| Read RBAC assignments | `Reader` on vault |
| Read vault access policies | `Reader` on vault resource |
| Query Log Analytics | `Log Analytics Reader` on the workspace |

### Log Analytics (optional, recommended)

For **Last Accessed** and **Source IPs**, Key Vault diagnostic logs must flow to
a Log Analytics workspace. The `keyVault` Terraform module in this repository
enables this with `enable_diagnostic_settings = true` + `law_id`.

---

## Authentication

Uses [`DefaultAzureCredential`](https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.defaultazurecredential)
in this priority order:

1. **Environment variables** — `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_CLIENT_SECRET`
2. **Workload Identity** (AKS with federated credentials)
3. **Managed Identity** (Azure VMs, App Service, Container Apps, etc.)
4. **Azure CLI** — `az login` (good for local development)

---

## Usage

```bash
export ANTHROPIC_API_KEY=sk-ant-...

python agent.py --subscription-id <SUBSCRIPTION_ID> [options]
```

### Options

| Flag | Required | Default | Description |
|---|---|---|---|
| `--subscription-id` | Yes | — | Azure Subscription ID |
| `--vault-name` | No | all vaults | Target a single Key Vault by name |
| `--law-id` | No | — | Log Analytics Workspace ID (GUID) |
| `--days` | No | `30` | Days of audit history to query |
| `--expiry-warn-days` | No | `30` | Flag objects expiring within N days |

### Examples

```bash
# Scan all vaults in a subscription
python agent.py --subscription-id 00000000-0000-0000-0000-000000000000

# Scan a single vault
python agent.py --subscription-id 00000000-... --vault-name my-keyvault

# Full audit with Log Analytics (last-access + source IPs)
python agent.py --subscription-id 00000000-... \
                --law-id  11111111-0000-0000-0000-000000000000 \
                --days    30

# Warn 60 days before expiry
python agent.py --subscription-id 00000000-... --expiry-warn-days 60

# Service principal auth
export AZURE_TENANT_ID=...
export AZURE_CLIENT_ID=...
export AZURE_CLIENT_SECRET=...
python agent.py --subscription-id 00000000-...
```

---

## Sample Output

```
  Subscription    : 00000000-0000-0000-0000-000000000000
  Vault filter    : (all vaults)
  Audit history   : 30 days  (LAW: 11111111-...)
  Expiry warning  : ≤ 30 days

──────────── Key Vault Agent — Claude-powered ────────────

  → list_key_vaults {}
  → get_vault_objects {"vault_name":"prod-vault","vault_url":"https://..."}
  → get_vault_access  {"vault_id":"/subscriptions/...","vault_name":"prod-vault","resource_group":"rg-prod"}
  → query_audit_logs  {"vault_names":["prod-vault"]}

## Executive Summary
Scanned **1 vault** containing **12 objects** (6 secrets, 3 keys, 3 certificates).

**Key risks:**
- 🔴 1 certificate (`tls-wildcard`) expired 12 days ago
- ⚠️ 2 secrets expire within 30 days
- 3 principals have Owner-level access on the vault
- `db-readonly-secret` has not been accessed in 30 days

## Expiration Status
### prod-vault

| Name              | Type        | Expires    | Days Left | Status         |
|-------------------|-------------|------------|-----------|----------------|
| tls-wildcard      | Certificate | 2024-03-01 | -12       | 🔴 EXPIRED     |
| api-key-primary   | Secret      | 2024-04-10 | 18        | ⚠️ EXPIRING SOON |
| ...
```

---

## Architecture

### Tools Claude Calls

| Tool | Azure API Used | Data Returned |
|---|---|---|
| `list_key_vaults` | `KeyVaultManagementClient.vaults.list()` | Vault names, IDs, URIs, resource groups |
| `get_vault_objects` | `SecretClient`, `KeyClient`, `CertificateClient` | Name, type, enabled, expiry date, days to expiry |
| `get_vault_access` | `AuthorizationManagementClient` + `KeyVaultManagementClient` | RBAC assignments + access policies |
| `query_audit_logs` | `LogsQueryClient` → `AzureDiagnostics` KQL | Last access time, access count, source IPs |

### Why Claude Instead of a Script?

A plain Python script produces fixed tables. Claude adds:
- **Correlation** — "the certificate expiring in 5 days is accessed from 3 external IPs"
- **Context** — distinguishes broad `Owner` RBAC from scoped `Key Vault Secrets User`
- **Prioritisation** — ranks findings by actual risk, not just column order
- **Natural language** — report readable by engineers and managers alike
- **Adaptive thinking** — Claude decides how much reasoning to apply per vault

### Audit Log Prerequisite

`query_audit_logs` requires Key Vault diagnostic settings routing `AuditEvent`
logs to Log Analytics. The `keyVault` Terraform module in this repository
provisions `azurerm_monitor_diagnostic_setting` automatically when
`enable_diagnostic_settings = true`.

### Safety Cap

The agent loop is capped at 20 turns (`max_iterations = 20`) to prevent runaway
execution in edge cases.
