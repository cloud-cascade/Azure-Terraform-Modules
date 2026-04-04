#!/usr/bin/env python3
"""
Azure Key Vault Agent — powered by Claude
==========================================
Claude (claude-opus-4-6 with adaptive thinking) orchestrates data collection
across Azure Key Vault APIs and Log Analytics, then synthesises a security
audit report.

Claude calls four tools in sequence:
  list_key_vaults   — discover all vaults in the subscription
  get_vault_objects — inventory secrets / keys / certificates + expiry dates
  get_vault_access  — RBAC role assignments + vault access policies
  query_audit_logs  — last-access timestamps + source IPs (needs --law-id)

Authentication
--------------
Uses DefaultAzureCredential — works with:
  * az login  (interactive / CI)
  * Env vars: AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
  * Managed Identity (Azure VMs, App Service, Container Apps, etc.)

Claude API key is read from the ANTHROPIC_API_KEY environment variable.

Usage examples
--------------
  # All vaults in subscription
  python agent.py --subscription-id <SUB_ID>

  # Single vault with audit logs
  python agent.py --subscription-id <SUB_ID> \\
                  --vault-name my-keyvault \\
                  --law-id <LOG_ANALYTICS_WORKSPACE_ID> \\
                  --days 30

  # Custom expiry warning window
  python agent.py --subscription-id <SUB_ID> --expiry-warn-days 60
"""

import argparse
import json
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional

import anthropic
from azure.identity import DefaultAzureCredential
from azure.keyvault.certificates import CertificateClient
from azure.keyvault.keys import KeyClient
from azure.keyvault.secrets import SecretClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.monitor.query import LogsQueryClient, LogsQueryStatus
from rich.console import Console
from rich.markdown import Markdown
from rich.rule import Rule

console = Console()
err_console = Console(stderr=True)

# ---------------------------------------------------------------------------
# Tool schemas — passed to Claude so it knows what it can call
# ---------------------------------------------------------------------------

TOOLS: list[dict] = [
    {
        "name": "list_key_vaults",
        "description": (
            "Discover Azure Key Vaults in the target subscription. "
            "Always call this first to get the list of vaults (and their URIs) "
            "before calling any other tool."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "vault_name_filter": {
                    "type": "string",
                    "description": "Optional: only return the vault with this exact name.",
                }
            },
            "required": [],
        },
    },
    {
        "name": "get_vault_objects",
        "description": (
            "List every secret, key, and certificate stored in a Key Vault, "
            "including whether each is enabled, its expiration date, and how "
            "many days remain until expiry (negative = already expired)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "vault_name": {"type": "string", "description": "Name of the Key Vault."},
                "vault_url": {
                    "type": "string",
                    "description": "URI of the vault, e.g. https://my-vault.vault.azure.net/",
                },
            },
            "required": ["vault_name", "vault_url"],
        },
    },
    {
        "name": "get_vault_access",
        "description": (
            "Return all access entries for a Key Vault: "
            "RBAC role assignments (at vault scope and inherited from parent scopes) "
            "and legacy vault access policies."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "vault_id": {
                    "type": "string",
                    "description": "Full Azure resource ID of the vault.",
                },
                "vault_name": {"type": "string", "description": "Name of the Key Vault."},
                "resource_group": {
                    "type": "string",
                    "description": "Resource group that contains the vault.",
                },
            },
            "required": ["vault_id", "vault_name", "resource_group"],
        },
    },
    {
        "name": "query_audit_logs",
        "description": (
            "Query Log Analytics for Key Vault Get operations to find the last "
            "time each secret/key/certificate was accessed and which source IPs "
            "accessed it. Only available when --law-id was supplied."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "vault_names": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Names of the vaults to query audit logs for.",
                }
            },
            "required": ["vault_names"],
        },
    },
]


# ---------------------------------------------------------------------------
# Azure data layer — one class that owns all SDK clients + tool execution
# ---------------------------------------------------------------------------

class AzureContext:
    """Holds Azure SDK clients and implements all tool-call handlers."""

    def __init__(
        self,
        subscription_id: str,
        credential,
        vault_name_filter: Optional[str] = None,
        law_id: Optional[str] = None,
        audit_days: int = 30,
        expiry_warn_days: int = 30,
    ):
        self.subscription_id = subscription_id
        self.credential = credential
        self.vault_name_filter = vault_name_filter
        self.law_id = law_id
        self.audit_days = audit_days
        self.expiry_warn_days = expiry_warn_days

        self.kv_mgmt = KeyVaultManagementClient(credential, subscription_id)
        self.auth_mgmt = AuthorizationManagementClient(credential, subscription_id)
        self.logs_client = LogsQueryClient(credential) if law_id else None

        self._role_cache: dict[str, str] = {}

    # -----------------------------------------------------------------------
    # Tool dispatcher
    # -----------------------------------------------------------------------

    def execute_tool(self, name: str, tool_input: dict) -> str:
        """Route a tool call to the correct handler; always returns a JSON string."""
        handlers = {
            "list_key_vaults": self._list_key_vaults,
            "get_vault_objects": self._get_vault_objects,
            "get_vault_access": self._get_vault_access,
            "query_audit_logs": self._query_audit_logs,
        }
        handler = handlers.get(name)
        if handler is None:
            return json.dumps({"error": f"Unknown tool: {name}"})
        try:
            return handler(**tool_input)
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    # -----------------------------------------------------------------------
    # list_key_vaults
    # -----------------------------------------------------------------------

    def _list_key_vaults(self, vault_name_filter: Optional[str] = None) -> str:
        filter_name = vault_name_filter or self.vault_name_filter
        vaults = []
        for v in self.kv_mgmt.vaults.list():
            if filter_name and v.name != filter_name:
                continue
            vaults.append(
                {
                    "name": v.name,
                    "id": v.id,
                    "url": v.properties.vault_uri,
                    "resource_group": v.id.split("/")[4],
                    "sku": v.properties.sku.name if v.properties.sku else None,
                    "rbac_enabled": v.properties.enable_rbac_authorization,
                }
            )
        return json.dumps({"vaults": vaults, "count": len(vaults)})

    # -----------------------------------------------------------------------
    # get_vault_objects
    # -----------------------------------------------------------------------

    def _get_vault_objects(self, vault_name: str, vault_url: str) -> str:
        now = datetime.now(timezone.utc)
        objects = []

        def _exp(dt):
            if dt is None:
                return None, None
            aware = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            return aware.strftime("%Y-%m-%d"), (aware - now).days

        # Secrets
        try:
            sc = SecretClient(vault_url=vault_url, credential=self.credential)
            for s in sc.list_properties_of_secrets():
                exp_date, days = _exp(s.expires_on)
                objects.append(
                    {
                        "name": s.name,
                        "type": "Secret",
                        "enabled": s.enabled,
                        "expires": exp_date,
                        "days_to_expiry": days,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Secrets [{vault_name}]: {exc}[/yellow]")

        # Keys
        try:
            kc = KeyClient(vault_url=vault_url, credential=self.credential)
            for k in kc.list_properties_of_keys():
                exp_date, days = _exp(k.expires_on)
                objects.append(
                    {
                        "name": k.name,
                        "type": "Key",
                        "enabled": k.enabled,
                        "expires": exp_date,
                        "days_to_expiry": days,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Keys    [{vault_name}]: {exc}[/yellow]")

        # Certificates
        try:
            cc = CertificateClient(vault_url=vault_url, credential=self.credential)
            for c in cc.list_properties_of_certificates():
                exp_date, days = _exp(c.expires_on)
                objects.append(
                    {
                        "name": c.name,
                        "type": "Certificate",
                        "enabled": c.enabled,
                        "expires": exp_date,
                        "days_to_expiry": days,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Certs   [{vault_name}]: {exc}[/yellow]")

        # Sort: expired first, then soonest expiry, no-expiry last
        objects.sort(
            key=lambda o: o["days_to_expiry"] if o["days_to_expiry"] is not None else 999_999
        )

        return json.dumps(
            {
                "vault": vault_name,
                "objects": objects,
                "count": len(objects),
                "expiry_warn_days": self.expiry_warn_days,
                "today": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            }
        )

    # -----------------------------------------------------------------------
    # get_vault_access
    # -----------------------------------------------------------------------

    def _get_vault_access(
        self, vault_id: str, vault_name: str, resource_group: str
    ) -> str:
        access: list[dict] = []

        # RBAC — atScope() includes inherited assignments from RG / subscription
        try:
            for asgn in self.auth_mgmt.role_assignments.list_for_scope(
                vault_id, filter="atScope()"
            ):
                role = self._resolve_role(asgn.role_definition_id)
                access.append(
                    {
                        "type": "RBAC",
                        "principal_id": asgn.principal_id,
                        "principal_type": str(asgn.principal_type or "Unknown"),
                        "role": role,
                        "scope": asgn.scope or vault_id,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  RBAC    [{vault_name}]: {exc}[/yellow]")

        # Vault access policies (legacy model)
        try:
            detail = self.kv_mgmt.vaults.get(resource_group, vault_name)
            for policy in detail.properties.access_policies or []:
                parts: list[str] = []
                if policy.permissions.secrets:
                    parts.append("Secrets:[" + ",".join(policy.permissions.secrets) + "]")
                if policy.permissions.keys:
                    parts.append("Keys:[" + ",".join(policy.permissions.keys) + "]")
                if policy.permissions.certificates:
                    parts.append("Certs:[" + ",".join(policy.permissions.certificates) + "]")
                access.append(
                    {
                        "type": "AccessPolicy",
                        "principal_id": policy.object_id,
                        "principal_type": "—",
                        "permissions": " | ".join(parts) or "(none)",
                        "scope": vault_id,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Policies[{vault_name}]: {exc}[/yellow]")

        return json.dumps({"vault": vault_name, "access": access, "count": len(access)})

    def _resolve_role(self, role_def_id: str) -> str:
        if role_def_id in self._role_cache:
            return self._role_cache[role_def_id]
        try:
            defn = self.auth_mgmt.role_definitions.get_by_id(role_def_id)
            name = defn.role_name or role_def_id
        except Exception:
            name = role_def_id.rsplit("/", 1)[-1]
        self._role_cache[role_def_id] = name
        return name

    # -----------------------------------------------------------------------
    # query_audit_logs
    # -----------------------------------------------------------------------

    def _query_audit_logs(self, vault_names: list[str]) -> str:
        if not self.logs_client or not self.law_id:
            return json.dumps(
                {
                    "error": "No Log Analytics workspace configured. Pass --law-id to enable audit log queries.",
                    "audit": [],
                }
            )

        vault_filter = " or ".join(f'VaultName =~ "{n}"' for n in vault_names)
        kql = f"""
AzureDiagnostics
| where TimeGenerated >= ago({self.audit_days}d)
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet", "KeyGet", "CertificateGet")
| where ResultType == "Success"
| extend VaultName   = tostring(split(ResourceId, "/")[8])
| where {vault_filter}
| extend ObjectName  = tostring(split(tostring(split(id_s, "?")[0]), "/")[4])
| extend ObjType     = case(
    OperationName == "SecretGet",      "Secret",
    OperationName == "KeyGet",         "Key",
    OperationName == "CertificateGet", "Certificate",
    "Unknown"
  )
| where isnotempty(ObjectName)
| summarize
    LastAccess = max(TimeGenerated),
    AccessCount = count(),
    SourceIPs  = make_set(CallerIPAddress, 50)
  by VaultName, ObjectName, ObjType
| order by LastAccess asc
"""
        try:
            result = self.logs_client.query_workspace(
                workspace_id=self.law_id,
                query=kql,
                timespan=timedelta(days=self.audit_days),
            )
            audit: list[dict] = []
            if result.status == LogsQueryStatus.SUCCESS and result.tables:
                for row in result.tables[0].rows:
                    vault_name, obj_name, obj_type, last_access, access_count, source_ips = row
                    audit.append(
                        {
                            "vault": str(vault_name),
                            "name": str(obj_name),
                            "type": str(obj_type),
                            "last_accessed": (
                                last_access.strftime("%Y-%m-%d %H:%M UTC")
                                if last_access
                                else None
                            ),
                            "access_count": access_count,
                            "source_ips": [ip for ip in (source_ips or []) if ip],
                        }
                    )
            return json.dumps(
                {
                    "audit": audit,
                    "count": len(audit),
                    "days_queried": self.audit_days,
                    "note": f"Objects not listed here had no successful Get activity in the last {self.audit_days} days.",
                }
            )
        except Exception as exc:
            return json.dumps({"error": str(exc), "audit": []})


# ---------------------------------------------------------------------------
# Claude agent loop
# ---------------------------------------------------------------------------

def run_agent(azure_ctx: AzureContext) -> None:
    """Run the Claude-powered agentic loop and stream the final report."""

    client = anthropic.Anthropic()

    vault_scope = (
        f"vault '{azure_ctx.vault_name_filter}'"
        if azure_ctx.vault_name_filter
        else "all Key Vaults in the subscription"
    )
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    system_prompt = f"""You are an Azure Key Vault security analyst. Today is {today}.

Your task: perform a complete security audit of {vault_scope}.

Workflow:
1. Call list_key_vaults to discover target vaults.
2. For each vault, call get_vault_objects to inventory secrets, keys, and certificates.
3. For each vault, call get_vault_access to enumerate who has access (RBAC + policies).
4. Call query_audit_logs with all vault names to get last-access times and source IPs.

Report format (Markdown):
- ## Executive Summary — total vaults, total objects by type, key risks in 3–5 bullets
- ## Expiration Status — one section per vault, table with Name | Type | Expires | Days Left | Status
  - Use 🔴 EXPIRED for past-expiry objects
  - Use ⚠️ EXPIRING SOON for objects expiring within {azure_ctx.expiry_warn_days} days
  - Use ✅ for healthy objects
- ## Access Control — one section per vault, who has access and how (RBAC vs policy)
- ## Audit Findings — last-access times and source IPs per object; flag objects never accessed in {azure_ctx.audit_days} days
- ## Risk Highlights — 5–10 specific, actionable findings sorted by severity

Be specific: name the exact vault, object, principal, and date in every finding.
Omit sections that have no data (e.g. skip Audit Findings if no LAW is configured)."""

    user_prompt = (
        f"Please audit {vault_scope}. "
        f"Flag anything expiring within {azure_ctx.expiry_warn_days} days as a priority. "
        + (
            f"Audit log history: last {azure_ctx.audit_days} days."
            if azure_ctx.law_id
            else "Note: audit logs are not configured (no --law-id supplied)."
        )
    )

    messages: list[dict] = [{"role": "user", "content": user_prompt}]

    console.print()
    console.rule("[bold cyan]Key Vault Agent — Claude-powered[/bold cyan]")
    console.print()

    iteration = 0
    max_iterations = 20  # safety cap

    while iteration < max_iterations:
        iteration += 1

        with console.status(f"[dim]Thinking... (turn {iteration})[/dim]"):
            response = client.messages.create(
                model="claude-opus-4-6",
                max_tokens=8096,
                thinking={"type": "adaptive"},
                system=system_prompt,
                tools=TOOLS,
                messages=messages,
            )

        if response.stop_reason == "end_turn":
            # Print Claude's final report
            for block in response.content:
                if block.type == "text" and block.text.strip():
                    console.print(Markdown(block.text))
            break

        if response.stop_reason != "tool_use":
            err_console.print(f"[yellow]Unexpected stop reason: {response.stop_reason}[/yellow]")
            break

        # Append assistant turn and execute tool calls
        messages.append({"role": "assistant", "content": response.content})

        tool_results: list[dict] = []
        for block in response.content:
            if block.type == "tool_use":
                console.print(
                    f"  [dim cyan]→ {block.name}[/dim cyan] "
                    f"[dim]{json.dumps(block.input, separators=(',', ':'))[:120]}[/dim]"
                )
                result = azure_ctx.execute_tool(block.name, block.input)
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": result,
                    }
                )

        messages.append({"role": "user", "content": tool_results})

    else:
        err_console.print("[yellow]Agent reached maximum iterations without finishing.[/yellow]")

    console.print()
    console.rule()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="keyvault-agent",
        description="Azure Key Vault Agent — AI-powered security audit via Claude",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Azure authentication:
  Uses DefaultAzureCredential. Options (in priority order):
    1. Env vars  AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET
    2. Managed Identity (when running on Azure)
    3. Azure CLI  (az login)

Claude authentication:
  Set ANTHROPIC_API_KEY in your environment.

Examples:
  # All vaults in a subscription
  python agent.py --subscription-id 00000000-0000-0000-0000-000000000000

  # One vault with audit logs
  python agent.py --subscription-id 00000000-... \\
                  --vault-name my-keyvault \\
                  --law-id  11111111-0000-0000-0000-000000000000 \\
                  --days    30

  # Warn when objects expire within 60 days
  python agent.py --subscription-id 00000000-... --expiry-warn-days 60
""",
    )
    parser.add_argument(
        "--subscription-id", required=True, metavar="ID",
        help="Azure Subscription ID",
    )
    parser.add_argument(
        "--vault-name", metavar="NAME",
        help="Target a single vault (default: all vaults in subscription)",
    )
    parser.add_argument(
        "--law-id", metavar="WORKSPACE_ID",
        help="Log Analytics Workspace ID — enables last-access and source-IP columns",
    )
    parser.add_argument(
        "--days", type=int, default=30, metavar="N",
        help="Days of audit history to query from Log Analytics (default: 30)",
    )
    parser.add_argument(
        "--expiry-warn-days", type=int, default=30, metavar="N",
        help="Flag objects expiring within N days (default: 30)",
    )

    args = parser.parse_args()

    if not __import__("os").environ.get("ANTHROPIC_API_KEY"):
        err_console.print("[red]Error: ANTHROPIC_API_KEY environment variable is not set.[/red]")
        sys.exit(1)

    console.print(f"  Subscription    : {args.subscription_id}")
    console.print(f"  Vault filter    : {args.vault_name or '(all vaults)'}")
    console.print(
        f"  Audit history   : {args.days} days"
        + ("" if args.law_id else "  [dim](disabled — pass --law-id to enable)[/dim]")
    )
    console.print(f"  Expiry warning  : ≤ {args.expiry_warn_days} days")

    credential = DefaultAzureCredential()
    azure_ctx = AzureContext(
        subscription_id=args.subscription_id,
        credential=credential,
        vault_name_filter=args.vault_name,
        law_id=args.law_id,
        audit_days=args.days,
        expiry_warn_days=args.expiry_warn_days,
    )

    run_agent(azure_ctx)


if __name__ == "__main__":
    main()
