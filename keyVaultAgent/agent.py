#!/usr/bin/env python3
"""
Azure Key Vault Agent
=====================
Reports on secrets, keys, and certificates across one or all Key Vaults in a
subscription.

For each object the agent shows:
  - Expiration date + days to expiry  (red if <= --expiry-warn-days, default 30)
  - Last accessed timestamp           (requires Log Analytics via --law-id)
  - Source IPs that accessed it       (requires Log Analytics via --law-id)

A separate table shows all access entries per vault:
  - RBAC role assignments (at vault scope, including inherited from RG/sub)
  - Vault access policies (legacy model)

Authentication
--------------
Uses DefaultAzureCredential — works with:
  * az login  (interactive / CI)
  * Environment variables: AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
  * Managed Identity (when running on Azure)

Usage examples
--------------
  # All vaults in subscription (no audit logs)
  python agent.py --subscription-id <SUB_ID>

  # Specific vault
  python agent.py --subscription-id <SUB_ID> --vault-name my-keyvault

  # With audit logs from Log Analytics (enables last-access + source-IP)
  python agent.py --subscription-id <SUB_ID> \\
                  --law-id <LOG_ANALYTICS_WORKSPACE_ID> \\
                  --days 30

  # Warn on objects expiring within 60 days
  python agent.py --subscription-id <SUB_ID> --expiry-warn-days 60
"""

import argparse
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional

from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.keyvault.keys import KeyClient
from azure.keyvault.certificates import CertificateClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.monitor.query import LogsQueryClient, LogsQueryStatus
from rich.console import Console
from rich.table import Table
from rich import box
from rich.text import Text

console = Console()
err_console = Console(stderr=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_aware(dt: Optional[datetime]) -> Optional[datetime]:
    """Ensure datetime is timezone-aware (UTC)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _days_to_expiry_text(days: Optional[int], warn_days: int) -> Text:
    """Colour-coded days-to-expiry cell."""
    if days is None:
        return Text("N/A", style="dim")
    if days <= 0:
        return Text(f"{days}  [EXPIRED]", style="bold red")
    if days <= warn_days:
        return Text(str(days), style="bold red")
    if days <= warn_days * 3:
        return Text(str(days), style="yellow")
    return Text(str(days), style="green")


def _expiry_date_text(dt: Optional[datetime], days: Optional[int], warn_days: int) -> Text:
    """Colour-coded expiration date cell."""
    if dt is None:
        return Text("Never", style="dim")
    label = dt.strftime("%Y-%m-%d")
    if days is not None and days <= warn_days:
        return Text(label, style="bold red")
    return Text(label, style="white")


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

class KeyVaultAgent:
    def __init__(
        self,
        subscription_id: str,
        credential,
        audit_days: int = 30,
        expiry_warn_days: int = 30,
        law_id: Optional[str] = None,
    ):
        self.subscription_id = subscription_id
        self.credential = credential
        self.audit_days = audit_days
        self.expiry_warn_days = expiry_warn_days
        self.law_id = law_id

        self.kv_mgmt = KeyVaultManagementClient(credential, subscription_id)
        self.auth_mgmt = AuthorizationManagementClient(credential, subscription_id)
        self.logs_client = LogsQueryClient(credential) if law_id else None

        # Cache role definition lookups to avoid repeated API calls
        self._role_name_cache: dict[str, str] = {}

    # -----------------------------------------------------------------------
    # Vault discovery
    # -----------------------------------------------------------------------

    def get_vaults(
        self,
        vault_name: Optional[str] = None,
        resource_group: Optional[str] = None,
    ) -> list:
        """Return a list of vault objects to inspect."""
        if vault_name and resource_group:
            vault = self.kv_mgmt.vaults.get(resource_group, vault_name)
            return [vault]
        if vault_name:
            return [v for v in self.kv_mgmt.vaults.list() if v.name == vault_name]
        return list(self.kv_mgmt.vaults.list())

    # -----------------------------------------------------------------------
    # Object inventory
    # -----------------------------------------------------------------------

    def get_objects(self, vault) -> list[dict]:
        """List all secrets, keys, and certificates in a vault."""
        vault_url = vault.properties.vault_uri
        objects: list[dict] = []

        # Secrets
        try:
            sc = SecretClient(vault_url=vault_url, credential=self.credential)
            for s in sc.list_properties_of_secrets():
                objects.append(self._build_object(s, "Secret", vault))
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Secrets  [{vault.name}]: {exc}[/yellow]")

        # Keys
        try:
            kc = KeyClient(vault_url=vault_url, credential=self.credential)
            for k in kc.list_properties_of_keys():
                objects.append(self._build_object(k, "Key", vault))
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Keys     [{vault.name}]: {exc}[/yellow]")

        # Certificates
        try:
            cc = CertificateClient(vault_url=vault_url, credential=self.credential)
            for c in cc.list_properties_of_certificates():
                objects.append(self._build_object(c, "Certificate", vault))
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Certs    [{vault.name}]: {exc}[/yellow]")

        return objects

    def _build_object(self, props, obj_type: str, vault) -> dict:
        exp = _make_aware(props.expires_on)
        now = datetime.now(timezone.utc)
        days_to_expiry: Optional[int] = None
        if exp is not None:
            days_to_expiry = (exp - now).days

        return {
            "name": props.name,
            "type": obj_type,
            "vault": vault.name,
            "vault_id": vault.id,
            "resource_group": vault.id.split("/")[4],
            "enabled": getattr(props, "enabled", True),
            "expiration_date": exp,
            "days_to_expiry": days_to_expiry,
            "last_accessed": None,   # filled in by audit log query
            "source_ips": [],        # filled in by audit log query
        }

    # -----------------------------------------------------------------------
    # Access: RBAC + Vault Access Policies
    # -----------------------------------------------------------------------

    def get_vault_access(self, vault) -> list[dict]:
        """
        Return all access entries for a vault:
          - RBAC role assignments at vault scope (incl. inherited from RG/sub)
          - Legacy vault access policies
        """
        entries: list[dict] = []

        # RBAC — atScope() includes assignments from parent scopes
        try:
            for asgn in self.auth_mgmt.role_assignments.list_for_scope(
                vault.id, filter="atScope()"
            ):
                role = self._resolve_role(asgn.role_definition_id)
                entries.append(
                    {
                        "access_type": "RBAC",
                        "principal_id": asgn.principal_id or "—",
                        "principal_type": str(asgn.principal_type or "Unknown"),
                        "role_or_permissions": role,
                        "scope": asgn.scope or vault.id,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  RBAC    [{vault.name}]: {exc}[/yellow]")

        # Vault access policies (legacy model)
        try:
            rg = vault.id.split("/")[4]
            detail = self.kv_mgmt.vaults.get(rg, vault.name)
            for policy in detail.properties.access_policies or []:
                parts: list[str] = []
                if policy.permissions.secrets:
                    parts.append("Secrets:[" + ", ".join(policy.permissions.secrets) + "]")
                if policy.permissions.keys:
                    parts.append("Keys:[" + ", ".join(policy.permissions.keys) + "]")
                if policy.permissions.certificates:
                    parts.append("Certs:[" + ", ".join(policy.permissions.certificates) + "]")
                entries.append(
                    {
                        "access_type": "Access Policy",
                        "principal_id": policy.object_id,
                        "principal_type": "—",
                        "role_or_permissions": " | ".join(parts) or "(none)",
                        "scope": vault.id,
                    }
                )
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Policies[{vault.name}]: {exc}[/yellow]")

        return entries

    def _resolve_role(self, role_def_id: str) -> str:
        if role_def_id in self._role_name_cache:
            return self._role_name_cache[role_def_id]
        try:
            defn = self.auth_mgmt.role_definitions.get_by_id(role_def_id)
            name = defn.role_name or role_def_id
        except Exception:
            name = role_def_id.rsplit("/", 1)[-1]
        self._role_name_cache[role_def_id] = name
        return name

    # -----------------------------------------------------------------------
    # Audit logs (Log Analytics)
    # -----------------------------------------------------------------------

    def get_audit_data(self, vault_names: list[str]) -> dict:
        """
        Query Log Analytics for Get operations in the last N days.
        Returns:
            { (vault_name_lower, obj_name_lower, obj_type): {last_accessed, source_ips} }

        Requires:
          - Key Vault diagnostic settings sending AuditEvent logs to the workspace
          - The caller must have Log Analytics Reader (or equivalent) on the workspace
        """
        if not self.logs_client or not self.law_id:
            return {}

        # Build a vault-name filter for the KQL query
        vault_filter = " or ".join(f'VaultName =~ "{n}"' for n in vault_names)

        kql = f"""
AzureDiagnostics
| where TimeGenerated >= ago({self.audit_days}d)
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet", "KeyGet", "CertificateGet")
| where ResultType == "Success"
| extend VaultName = tostring(split(ResourceId, "/")[8])
| where {vault_filter}
| extend ObjectName = tostring(
    split(
        tostring(split(id_s, "?")[0]),
        "/"
    )[4]
  )
| extend ObjType = case(
    OperationName == "SecretGet",      "Secret",
    OperationName == "KeyGet",         "Key",
    OperationName == "CertificateGet", "Certificate",
    "Unknown"
  )
| where isnotempty(ObjectName)
| summarize
    LastAccess = max(TimeGenerated),
    SourceIPs  = make_set(CallerIPAddress, 50)
  by VaultName, ObjectName, ObjType
"""

        try:
            result = self.logs_client.query_workspace(
                workspace_id=self.law_id,
                query=kql,
                timespan=timedelta(days=self.audit_days),
            )
            audit_map: dict = {}
            if result.status == LogsQueryStatus.SUCCESS and result.tables:
                for row in result.tables[0].rows:
                    vault_name, obj_name, obj_type, last_access, source_ips = row
                    key = (str(vault_name).lower(), str(obj_name).lower(), str(obj_type))
                    audit_map[key] = {
                        "last_accessed": last_access,
                        "source_ips": [ip for ip in (source_ips or []) if ip],
                    }
            return audit_map
        except Exception as exc:
            err_console.print(f"[yellow]⚠  Log Analytics query failed: {exc}[/yellow]")
            return {}

    # -----------------------------------------------------------------------
    # Rendering
    # -----------------------------------------------------------------------

    def render(self, objects: list[dict], vault_access_map: dict[str, list[dict]]) -> None:
        self._render_objects_table(objects)
        console.print()
        self._render_access_table(vault_access_map)
        console.print()
        self._render_summary(objects)

    def _render_objects_table(self, objects: list[dict]) -> None:
        t = Table(
            title="[bold cyan]Key Vault — Object Inventory[/bold cyan]",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            show_lines=True,
        )
        t.add_column("Vault", style="cyan", no_wrap=True)
        t.add_column("Name", no_wrap=True)
        t.add_column("Type", style="magenta", justify="center")
        t.add_column("Enabled", justify="center")
        t.add_column("Expiration Date", justify="center")
        t.add_column(f"Days to Expiry\n(warn ≤{self.expiry_warn_days}d)", justify="right")
        t.add_column(
            f"Last Accessed\n(last {self.audit_days}d)"
            if self.law_id
            else "Last Accessed",
            justify="center",
        )
        t.add_column(
            f"Source IPs\n(last {self.audit_days}d)"
            if self.law_id
            else "Source IPs",
        )

        for obj in objects:
            enabled_text = Text("✓", style="green") if obj["enabled"] else Text("✗", style="red")

            if obj["last_accessed"] is not None:
                la = obj["last_accessed"].strftime("%Y-%m-%d %H:%M")
            elif self.law_id:
                la = Text("No activity", style="dim")
            else:
                la = Text("N/A (no --law-id)", style="dim")

            ips_val = obj["source_ips"]
            if ips_val:
                ips = "\n".join(ips_val)
            else:
                ips = Text("—", style="dim")

            t.add_row(
                obj["vault"],
                obj["name"],
                obj["type"],
                enabled_text,
                _expiry_date_text(
                    obj["expiration_date"], obj["days_to_expiry"], self.expiry_warn_days
                ),
                _days_to_expiry_text(obj["days_to_expiry"], self.expiry_warn_days),
                la,
                ips,
            )

        console.print(t)

    def _render_access_table(self, vault_access_map: dict[str, list[dict]]) -> None:
        t = Table(
            title="[bold cyan]Key Vault — Access (RBAC & Policies)[/bold cyan]",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            show_lines=True,
        )
        t.add_column("Vault", style="cyan", no_wrap=True)
        t.add_column("Access Type", justify="center")
        t.add_column("Principal ID")
        t.add_column("Principal Type", justify="center")
        t.add_column("Role / Permissions")
        t.add_column("Scope", overflow="fold")

        for vault_name, entries in vault_access_map.items():
            if not entries:
                t.add_row(
                    vault_name,
                    Text("—", style="dim"),
                    Text("No entries found", style="dim"),
                    "",
                    "",
                    "",
                )
                continue
            for entry in entries:
                if entry["access_type"] == "RBAC":
                    type_text = Text("RBAC", style="bold yellow")
                else:
                    type_text = Text("Access Policy", style="bold blue")

                t.add_row(
                    vault_name,
                    type_text,
                    entry["principal_id"],
                    entry["principal_type"],
                    entry["role_or_permissions"],
                    entry["scope"],
                )

        console.print(t)

    def _render_summary(self, objects: list[dict]) -> None:
        total = len(objects)
        vault_count = len(set(o["vault"] for o in objects))
        secrets = sum(1 for o in objects if o["type"] == "Secret")
        keys = sum(1 for o in objects if o["type"] == "Key")
        certs = sum(1 for o in objects if o["type"] == "Certificate")
        expired = [o for o in objects if o["days_to_expiry"] is not None and o["days_to_expiry"] <= 0]
        expiring = [
            o
            for o in objects
            if o["days_to_expiry"] is not None
            and 0 < o["days_to_expiry"] <= self.expiry_warn_days
        ]
        never_accessed = [o for o in objects if self.law_id and o["last_accessed"] is None]

        console.rule("[bold]Summary[/bold]")
        console.print(
            f"  Total   : [bold]{total}[/bold] object(s) across [bold]{vault_count}[/bold] vault(s)"
            f"  ([cyan]{secrets}[/cyan] secrets, [cyan]{keys}[/cyan] keys, [cyan]{certs}[/cyan] certs)"
        )
        if expired:
            items = ", ".join(f"{o['name']} ({o['vault']})" for o in expired[:5])
            suffix = f"  … +{len(expired)-5} more" if len(expired) > 5 else ""
            console.print(f"  [bold red]EXPIRED        : {len(expired)} — {items}{suffix}[/bold red]")
        if expiring:
            items = ", ".join(f"{o['name']} ({o['days_to_expiry']}d)" for o in expiring[:5])
            suffix = f"  … +{len(expiring)-5} more" if len(expiring) > 5 else ""
            console.print(
                f"  [bold red]Expiring ≤{self.expiry_warn_days}d  : {len(expiring)} — {items}{suffix}[/bold red]"
            )
        if self.law_id and never_accessed:
            console.print(
                f"  [yellow]Never accessed : {len(never_accessed)} object(s) in the last {self.audit_days} days[/yellow]"
            )
        console.rule()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="keyvault-agent",
        description="Azure Key Vault Agent — inventory, access, expiry, and audit report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Authentication:
  Uses DefaultAzureCredential.  Options (in priority order):
    1. Environment variables  AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET
    2. Managed Identity (when running on Azure)
    3. Azure CLI  (az login)

Examples:
  # All vaults in a subscription
  python agent.py --subscription-id 00000000-0000-0000-0000-000000000000

  # One specific vault
  python agent.py --subscription-id 00000000-... --vault-name my-keyvault

  # With audit data from Log Analytics (last-access + source IPs)
  python agent.py --subscription-id 00000000-... \\
                  --law-id  11111111-0000-0000-0000-000000000000 \\
                  --days    30

  # Warn when objects expire within 60 days (instead of default 30)
  python agent.py --subscription-id 00000000-... --expiry-warn-days 60
""",
    )
    parser.add_argument(
        "--subscription-id", required=True, metavar="ID",
        help="Azure Subscription ID",
    )
    parser.add_argument(
        "--vault-name", metavar="NAME",
        help="Target a single Key Vault (default: all vaults in subscription)",
    )
    parser.add_argument(
        "--resource-group", metavar="RG",
        help="Resource group containing --vault-name (speeds up lookup)",
    )
    parser.add_argument(
        "--law-id", metavar="WORKSPACE_ID",
        help=(
            "Log Analytics Workspace ID (GUID) — enables last-access time and "
            "source-IP columns.  Key Vault diagnostic logs must be forwarded to "
            "this workspace."
        ),
    )
    parser.add_argument(
        "--days", type=int, default=30, metavar="N",
        help="Days of audit history to query from Log Analytics (default: 30)",
    )
    parser.add_argument(
        "--expiry-warn-days", type=int, default=30, metavar="N",
        help="Highlight objects expiring within N days in red (default: 30)",
    )

    args = parser.parse_args()

    console.rule("[bold cyan]Azure Key Vault Agent[/bold cyan]")
    console.print(f"  Subscription    : {args.subscription_id}")
    console.print(f"  Vault filter    : {args.vault_name or '(all vaults in subscription)'}")
    if args.law_id:
        console.print(f"  Audit history   : last {args.days} days  (LAW: {args.law_id})")
    else:
        console.print("  Audit history   : [dim]disabled — pass --law-id to enable[/dim]")
    console.print(f"  Expiry warning  : ≤ {args.expiry_warn_days} days  (highlighted in red)")
    console.rule()

    credential = DefaultAzureCredential()
    agent = KeyVaultAgent(
        subscription_id=args.subscription_id,
        credential=credential,
        audit_days=args.days,
        expiry_warn_days=args.expiry_warn_days,
        law_id=args.law_id,
    )

    # --- Discover vaults ---
    with console.status("Discovering Key Vaults..."):
        vaults = agent.get_vaults(args.vault_name, args.resource_group)

    if not vaults:
        console.print("[red]No Key Vaults found.[/red]")
        sys.exit(1)

    vault_names = [v.name for v in vaults]
    console.print(f"Found [bold]{len(vaults)}[/bold] vault(s): {', '.join(vault_names)}\n")

    # --- Inventory objects + access ---
    all_objects: list[dict] = []
    vault_access_map: dict[str, list[dict]] = {}

    for vault in vaults:
        with console.status(f"Reading objects from [cyan]{vault.name}[/cyan]..."):
            objs = agent.get_objects(vault)
            all_objects.extend(objs)

        with console.status(f"Reading access for  [cyan]{vault.name}[/cyan]..."):
            vault_access_map[vault.name] = agent.get_vault_access(vault)

    # --- Audit logs ---
    if args.law_id:
        with console.status(f"Querying Log Analytics (last {args.days} days)..."):
            audit_map = agent.get_audit_data(vault_names)

        # Merge audit data into object records
        for obj in all_objects:
            key = (obj["vault"].lower(), obj["name"].lower(), obj["type"])
            if key in audit_map:
                obj["last_accessed"] = audit_map[key]["last_accessed"]
                obj["source_ips"] = audit_map[key]["source_ips"]

    # --- Sort: expired first, then soonest expiry, no-expiry objects last ---
    all_objects.sort(
        key=lambda o: o["days_to_expiry"] if o["days_to_expiry"] is not None else 999_999
    )

    console.print()
    agent.render(all_objects, vault_access_map)


if __name__ == "__main__":
    main()
