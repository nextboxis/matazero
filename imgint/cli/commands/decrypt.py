"""CLI command: matazero decrypt — Forensic Image Decryption & Password Recovery."""

from __future__ import annotations
import os
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.markup import escape as markup_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from PIL import Image
import numpy as np

from imgint.cli.commands._utils import resolve_scope, ExitCode
from imgint.core.crypto import (
    Mulberry32Cipher,
    AesImageCipher,
    ArnoldCatMapCipher,
    EncryptionDetector,
    DictionaryCracker,
    MATA_CONTAINER_MAGIC,
)

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)


@click.command("decrypt")
@click.argument("target", type=click.Path(exists=True))
@click.option("-p", "--password", "password", default=None, help="Decryption password/passkey")
@click.option("--seed", "seed_val", default=None, type=str, help="Direct 32-bit PRNG seed (decimal or hex e.g. 1260129352 or 0x4b1c0c48)")
@click.option(
    "-m",
    "--method",
    "method",
    type=click.Choice(["auto", "mulberry32", "aes-256-gcm", "aes-256-cbc", "chaos"], case_sensitive=False),
    default="auto",
    help="Decryption method or cipher algorithm",
)
@click.option("-o", "--out", "out_file", default=None, type=click.Path(), help="Output path for decrypted image")
@click.option("-w", "--wordlist", "wordlist", default=None, type=click.Path(exists=True), help="Wordlist for dictionary recovery")
@click.option("--brute-force", "brute_force", is_flag=True, help="Run automated dictionary/entropy recovery if password is unknown")
@click.option("--show-key", "show_key", is_flag=True, default=False, help="Display plaintext passkey in the decryption report")
@click.option("-s", "--scope", "scope_path", default=lambda: os.environ.get("IMGINT_SCOPE"), help="Path to authorization scope JSON")
@click.option("-a", "--self-audit", is_flag=True, help="Operate in self-audit mode without an external scope")
def decrypt(
    target: str,
    password: Optional[str],
    seed_val: Optional[str],
    method: str,
    out_file: Optional[str],
    wordlist: Optional[str],
    brute_force: bool,
    show_key: bool,
    scope_path: Optional[str],
    self_audit: bool,
) -> None:
    """Forensic Image Decryption, De-Scrambling, and Passkey Recovery."""
    auth_scope = resolve_scope(scope_path, self_audit, require_scope=False, err_console=err_console)

    target_path = Path(target)
    if not out_file:
        stem = target_path.stem.replace("encrypted-", "").replace("scrambled-", "")
        out_file = str(target_path.parent / f"decrypted-{stem}.png")

    # Check for matazero cryptographic container header without reading whole file into RAM
    with open(target_path, "rb") as f:
        magic = f.read(9)
    is_container = magic == MATA_CONTAINER_MAGIC or (
        method.lower() in ("aes-256-gcm", "aes-256-cbc")
        and target_path.suffix.lower() in (".enc", ".mataenc")
    )
    if is_container:
        if not password:
            err_console.print("[bold red]Error:[/bold red] Encrypted forensic container requires --password (-p).")
            sys.exit(ExitCode.USAGE_ERROR)
        try:
            out_p = Path(out_file)
            if out_p.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink output path: {out_p}")
            AesImageCipher.decrypt_file(target_path, out_file, password)
            console.print(Panel(f"[bold green]Successfully decrypted container evidence to:[/bold green] {markup_escape(str(out_file))}", title="matazero Decrypt"))
            return
        except Exception as e:
            err_console.print(f"[bold red]Decryption failed:[/bold red] {markup_escape(str(e))}")
            sys.exit(ExitCode.GENERIC_ERROR)

    import json
    Image.MAX_IMAGE_PIXELS = 64_000_000
    with Image.open(target_path) as raw_img:
        img_info_text = dict(getattr(raw_img, "text", {}) or {})
        img_size = raw_img.size
        img = raw_img.copy()
    effective_method = method.lower()

    crypto_meta = None
    if "matazero_crypto" in img_info_text:
        try:
            crypto_meta = json.loads(img_info_text["matazero_crypto"])
            meta_mode = str(crypto_meta.get("mode", "gcm")).lower()
            if effective_method == "auto":
                if meta_mode == "chaos":
                    effective_method = "chaos"
                else:
                    effective_method = f"aes-256-{meta_mode}"
        except Exception:
            pass

    if effective_method == "auto":
        effective_method = "mulberry32"

    used_password = password
    recovered_password = False
    parsed_seed = None
    if seed_val:
        try:
            parsed_seed = int(seed_val, 16) if seed_val.lower().startswith("0x") else int(seed_val)
        except ValueError:
            err_console.print(f"[bold red]Error:[/bold red] Invalid --seed value: '{markup_escape(str(seed_val))}'. Must be decimal or hex.")
            img.close()
            sys.exit(ExitCode.USAGE_ERROR)

    # Automated password recovery if password/seed missing or brute_force requested
    if ((not password and parsed_seed is None) or brute_force) and effective_method == "mulberry32":
        console.print("[cyan][*] Searching for valid decryption key using entropy-guided dictionary heuristics...[/cyan]")
        recovered = DictionaryCracker.crack(target_path, wordlist_path=wordlist)
        if recovered:
            cand_recovered, score = recovered
            recovered_password = True
            if cand_recovered.startswith("seed:"):
                s_str = cand_recovered[5:]
                parsed_seed = int(s_str, 16) if s_str.lower().startswith("0x") else int(s_str)
                used_password = None
                console.print(f"[bold green][OK] PRNG Seed successfully recovered:[/bold green] [bold yellow]{parsed_seed} (0x{parsed_seed:08x})[/bold yellow] (Continuity score: {score:.2f})")
            else:
                used_password = cand_recovered
                shown_rec = markup_escape(used_password) if show_key else "********"
                hint = "" if show_key else " [dim](pass --show-key to display)[/dim]"
                console.print(f"[bold green][OK] Passkey successfully recovered:[/bold green] [bold yellow]'{shown_rec}'[/bold yellow]{hint} (Continuity score: {score:.2f})")
        else:
            if not password and parsed_seed is None:
                err_console.print("[bold red]Error:[/bold red] Password/seed not provided and dictionary recovery found no candidate. Provide password with -p, seed with --seed, or specify custom wordlist with -w.")
                img.close()
                sys.exit(ExitCode.USAGE_ERROR)
            else:
                console.print("[yellow][!] Dictionary recovery found no alternate candidates; proceeding with provided parameters.[/yellow]")

    try:
        if effective_method in ("aes-256-gcm", "aes-256-cbc") or (method.lower() == "auto" and crypto_meta is not None and effective_method != "chaos"):
            if not used_password:
                err_console.print("[bold red]Error:[/bold red] AES pixel decryption requires --password (-p).")
                sys.exit(ExitCode.USAGE_ERROR)
            if crypto_meta is None:
                err_console.print("[bold red]Error:[/bold red] Missing cryptographic metadata (salt/IV/tag) for AES pixel decryption.")
                sys.exit(ExitCode.USAGE_ERROR)
            dec_img = AesImageCipher.decrypt_pixels(img, used_password, crypto_meta)
        elif effective_method == "mulberry32":
            dec_img = Mulberry32Cipher.decrypt(img, key=used_password, seed=parsed_seed)
        elif effective_method == "chaos":
            orig_sz = None
            if crypto_meta and "original_width" in crypto_meta and "original_height" in crypto_meta:
                try:
                    orig_w = int(crypto_meta["original_width"])
                    orig_h = int(crypto_meta["original_height"])
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"Invalid chaos original_size metadata: {exc}") from exc
                if not (1 <= orig_w <= img.width and 1 <= orig_h <= img.height):
                    raise ValueError(
                        f"Untrusted chaos original_size ({orig_w}x{orig_h}) outside image bounds ({img.width}x{img.height})"
                    )
                orig_sz = (orig_w, orig_h)
            dec_img = ArnoldCatMapCipher.decrypt(img, original_size=orig_sz, password=used_password)
        else:
            dec_img = Mulberry32Cipher.decrypt(img, key=used_password, seed=parsed_seed)

        out_p = Path(out_file)
        if out_p.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink output path: {out_p}")
        dec_img.save(out_p, format="PNG")
    except SystemExit:
        raise
    except Exception as e:
        err_console.print(f"[bold red]Decryption failed:[/bold red] {markup_escape(str(e))}")
        sys.exit(ExitCode.GENERIC_ERROR)
    finally:
        img.close()

    # Calculate post-decryption quality / continuity metrics
    dec_arr = np.array(dec_img.convert("RGB"))
    dec_i32 = dec_arr.astype(np.int32)
    h, w = dec_arr.shape[:2]
    h_mean = float(np.abs(dec_i32[:, 1:, :] - dec_i32[:, :-1, :]).mean()) if w > 1 else 0.0
    v_mean = float(np.abs(dec_i32[1:, :, :] - dec_i32[:-1, :, :]).mean()) if h > 1 else 0.0
    recovered_gradient = (h_mean + v_mean) / 2.0 if (w > 1 and h > 1) else max(h_mean, v_mean)

    is_clean = recovered_gradient < 35.0
    status_color = "bold green" if is_clean else "bold yellow"
    status_text = "NATURAL VISUAL EVIDENCE RECOVERED" if is_clean else "POSSIBLY NOISY / PARTIAL RECOVERY"

    panel_text = Text()
    panel_text.append("Target Evidence:     ", style="dim")
    panel_text.append(f"{target_path.name} ({target_path.stat().st_size:,} bytes | {img_size[0]}x{img_size[1]})\n", style="bold cyan")
    panel_text.append("Decryption Method:   ", style="dim")
    panel_text.append(f"{effective_method.upper()}\n", style="white")
    if used_password:
        panel_text.append("Passkey Used:        ", style="dim")
        masked_pw = used_password if show_key else "********"
        panel_text.append(f"'{masked_pw}'\n", style="bold yellow")
    elif parsed_seed is not None:
        panel_text.append(f"PRNG Seed Used:      ", style="dim")
        panel_text.append(f"{parsed_seed} (0x{parsed_seed:08x})\n", style="bold yellow")
    panel_text.append(f"Spatial Gradient:    ", style="dim")
    panel_text.append(f"{recovered_gradient:.2f} / 85.33 ", style="cyan")
    panel_text.append(f"[{status_text}]\n\n", style=status_color)
    panel_text.append(f"Decrypted Image:     ", style="dim")
    panel_text.append(f"{out_file}\n", style="bold green")

    console.print(Panel(panel_text, title="[bold]matazero Forensic Decryption Report[/bold]", border_style="green" if is_clean else "yellow"))
