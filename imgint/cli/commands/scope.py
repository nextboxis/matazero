from __future__ import annotations
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional

import click
from rich.console import Console
from rich.markup import escape as markup_escape

from imgint.cli.commands._utils import ExitCode
from imgint.core.governance.scope import AuthorizationScope, ScopeValidationError

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)

@click.group()
def scope() -> None:
    """Create, validate, or display an authorization scope."""
    pass


@scope.command("create")
@click.option("-c", "--case", "case_id", required=True, help="Case identifier (e.g. CASE-2026-001)")
@click.option("-p", "--purpose", required=True, help="Investigation purpose")
@click.option("-l", "--legal-basis", required=True, help="Lawful basis (e.g. Subpoena, Consent, Legitimate Interest)")
@click.option("-a", "--authorising-party", required=True, help="Authorising authority / lead investigator")
@click.option("-d", "--days", default=30, type=int, help="Validity period in days (default: 30)")
@click.option("-o", "--out", "out_path", required=True, type=click.Path(), help="Output path for scope JSON file")
@click.option("-k", "--secret", default=None, help="Optional HMAC secret key for cryptographic signing")
def scope_create(case_id: str, purpose: str, legal_basis: str, authorising_party: str, days: int, out_path: str, secret: Optional[str]) -> None:
    """Create a new signed authorization scope file."""
    exp_date = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    auth_scope = AuthorizationScope(
        case_id=case_id,
        purpose=purpose,
        legal_basis=legal_basis,
        authorising_party=authorising_party,
        data_subject_categories=["Image Source Files"],
        permitted_operations=["tier1", "tier2", "tier3", "tier4", "tier5", "tier6", "tier7"],
        retention_period_days=days,
        expiry_date=exp_date,
    )
    auth_scope.save_to_file(out_path, secret_key=secret)
    console.print(f"[green][OK][/green] Authorization scope created at [bold]{markup_escape(str(out_path))}[/bold]")
    console.print(f"  Case ID:     {markup_escape(str(case_id))}")
    console.print(f"  Expiry:      {exp_date}")
    console.print(f"  Scope Hash:  {auth_scope.scope_hash}")
    if secret:
        console.print(f"  Signature:   {auth_scope.signature}")


@scope.command("validate")
@click.argument("scope_file", type=click.Path(exists=True))
@click.option("-k", "--secret", default=None, help="Optional HMAC secret key for signature verification")
def scope_validate(scope_file: str, secret: Optional[str]) -> None:
    """Validate the integrity and expiration status of a scope file."""
    try:
        s = AuthorizationScope.load_from_file(scope_file, secret_key=secret)
        console.print("[green][OK] Scope is VALID[/green]")
        console.print(f"  Case ID:     {markup_escape(str(s.case_id))}")
        console.print(f"  Purpose:     {markup_escape(str(s.purpose))}")
        console.print(f"  Legal Basis: {markup_escape(str(s.legal_basis))}")
        console.print(f"  Expires:     {markup_escape(str(s.expiry_date))}")
        console.print(f"  Scope Hash:  {s.scope_hash}")
    except ScopeValidationError as e:
        err_console.print(f"[red][X] Scope INVALID: {markup_escape(str(e))}[/red]")
        sys.exit(ExitCode.SCOPE_ERROR)
