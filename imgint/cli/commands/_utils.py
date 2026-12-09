"""Shared CLI utilities: scope resolution, target expansion, exit codes, and error formatting."""

from __future__ import annotations
import enum
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from rich.console import Console
from rich.panel import Panel

from imgint.core.governance.scope import AuthorizationScope, ScopeValidationError


class ExitCode(enum.IntEnum):
    """Standardized process exit codes for matazero CLI."""
    SUCCESS = 0
    GENERIC_ERROR = 1
    USAGE_ERROR = 2
    FORMAT_ERROR = 3
    PARTIAL_FAILURE = 4
    SCOPE_ERROR = 6
    CUSTODY_ERROR = 7
    ERROR_INTERNAL = 1



def resolve_scope(
    scope_path: Optional[str],
    self_audit: bool,
    require_scope: bool = False,
    err_console: Optional[Console] = None,
) -> AuthorizationScope:
    """Resolve authorization scope from path or self-audit flag.
    
    Args:
        scope_path: Path to scope JSON file, or None.
        self_audit: If True and no scope_path, create self-audit scope.
        require_scope: If True, exit with SCOPE_ERROR when no scope is available.
        err_console: Console for error output.
    
    Returns:
        Resolved AuthorizationScope.
    
    Raises:
        SystemExit: If scope validation fails or scope is required but missing.
    """
    console = err_console or Console(stderr=True)
    
    if scope_path:
        try:
            return AuthorizationScope.load_from_file(scope_path)
        except ScopeValidationError as e:
            console.print(f"[bold red]Authorization failure (Exit {ExitCode.SCOPE_ERROR}): {e}[/bold red]")
            sys.exit(ExitCode.SCOPE_ERROR)
    
    if self_audit:
        return AuthorizationScope.create_self_audit_scope()
    
    if require_scope:
        console.print("[bold red]No authorization scope provided. Use --scope or --self-audit.[/bold red]")
        sys.exit(ExitCode.SCOPE_ERROR)
    
    return AuthorizationScope.create_self_audit_scope()


IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".tiff", ".tif",
    ".cr2", ".nef", ".arw", ".dng", ".jxl", ".avif", ".bmp", ".gif",
    ".pptx", ".ppsx", ".docx", ".xlsx", ".zip", ".odp", ".psd", ".svg",
}


def expand_targets(
    targets: Sequence[str],
    recursive: bool = False,
    glob_pattern: Optional[str] = None,
) -> List[Path]:
    """Expand file and directory targets into a flat list of evidence file paths.
    
    Args:
        targets: File paths or directory paths to expand.
        recursive: If True, recurse into subdirectories.
        glob_pattern: Optional glob filter (e.g. '*.jpg').
    
    Returns:
        Sorted, deduplicated list of resolved Path objects.
    """
    results: List[Path] = []
    seen: set = set()
    
    import glob

    for t in targets:
        # Check if target contains glob wildcards (e.g. quoted patterns on Windows or Linux)
        if any(c in t for c in ("*", "?", "[")):
            matched = glob.glob(t, recursive=recursive)
            for m in sorted(matched):
                mp = Path(m)
                if mp.is_symlink():
                    continue
                if mp.is_file() and mp.suffix.lower() in IMAGE_EXTENSIONS:
                    rmp = mp.resolve()
                    if rmp not in seen:
                        seen.add(rmp)
                        results.append(rmp)
            continue

        p = Path(t)
        if p.is_symlink():
            continue
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                results.append(rp)
        elif p.is_dir():
            base_dir = p.resolve()
            pattern = glob_pattern or "*"
            iterator = p.rglob(pattern) if recursive else p.glob(pattern)
            for f in sorted(iterator):
                if f.is_symlink():
                    continue
                if f.is_file() and f.suffix.lower() in IMAGE_EXTENSIONS:
                    rf = f.resolve()
                    if not rf.is_relative_to(base_dir):
                        continue
                    if rf not in seen:
                        seen.add(rf)
                        results.append(rf)

    return results


def format_error_panel(
    title: str,
    cause: str,
    suggestions: List[str],
    console: Console,
) -> None:
    """Display an actionable error panel with cause and suggested next steps."""
    lines = [f"[yellow]Cause: {cause}[/yellow]"]
    if suggestions:
        lines.append("[dim]Suggested Actions:[/dim]")
        for s in suggestions:
            lines.append(f"  [cyan]• {s}[/cyan]")
    console.print(Panel("\n".join(lines), title=f"[bold red][!] {title}[/bold red]", border_style="red"))


_expand_file_targets = expand_targets


def _apply_record_filter(rec, filter_expr: Optional[str]) -> bool:
    """Applies high-level forensic query filters to analysis records."""
    if not filter_expr:
        return True
    expr = filter_expr.strip().lower()
    if expr in ("has_gps", "gps"):
        return any(f.name == "gps_coordinates_claimed" for f in rec.findings)
    if expr in ("has_payload", "payload", "carve"):
        return any(f.name == "trailing_data_detected" for f in rec.findings)
    if expr in ("authentic=false", "modified", "tampered"):
        return any(f.name == "authenticity_verdict" and isinstance(f.value, dict) and f.value.get("is_authentic") is False for f in rec.findings)
    if expr in ("authentic=true", "authentic"):
        return any(f.name == "authenticity_verdict" and isinstance(f.value, dict) and f.value.get("is_authentic") is True for f in rec.findings)
    if expr.startswith("tier="):
        try:
            t_num = int(expr.split("=")[1])
            return any(f.tier == t_num for f in rec.findings)
        except Exception:
            pass
    return True


def _apply_field_selection(rec, select_fields: Optional[str]) -> None:
    """Filters metadata fields to only requested field names."""
    if not select_fields:
        return
    names = {n.strip().lower() for n in select_fields.split(",") if n.strip()}
    rec.fields = [
        f for f in rec.fields
        if f.name.lower() in names or (f.tag_id and f.tag_id.lower() in names)
    ]
