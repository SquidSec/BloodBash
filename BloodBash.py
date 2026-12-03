#!/usr/bin/env python3

import ast
import json
import os
import sys
import argparse
import logging
import re
import networkx as nx
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.errors import MarkupError
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress
from tqdm import tqdm
import time
import csv
import sqlite3
from html import escape
import yaml
import xml.etree.ElementTree as ET
from pathlib import Path
import traceback
import importlib.util
import subprocess
import zipfile
import hashlib
import tempfile
import shutil
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.6.0"
logger = logging.getLogger("bloodbash")
__org__ = "SquidSec"
__org_tagline__ = "Open source security tooling by SquidSec"
__org_url__ = "https://squidoffense.com/"
__project_url__ = "https://github.com/SquidSec/BloodBash"

# Windows consoles still default to a legacy code page (cp1252) inside CI and
# on many customer hosts. Printing a check mark there raised UnicodeEncodeError
# and aborted the run before any analysis happened, so output is normalized to
# ASCII when the active encoding cannot represent it.
GLYPH_REPLACEMENTS = {
    "\u2713": "[+]",   # check mark
    "\u2717": "[-]",   # ballot X
    "\u2500": "-",     # box drawing horizontal
    "\u2502": "|",     # box drawing vertical
    "\u2026": "...",   # horizontal ellipsis
    "\u2014": "-",     # em dash
    "\u2013": "-",     # en dash
    "\u00b7": "-",     # middle dot
    "\u2192": "->",    # right arrow
}

# Characters the loader and summary lines print.
OUTPUT_GLYPHS = "".join(GLYPH_REPLACEMENTS)


def encoding_supports_glyphs(encoding: Optional[str]) -> bool:
    """True when ``encoding`` can represent every glyph BloodBash prints."""
    if not encoding:
        return False
    try:
        OUTPUT_GLYPHS.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def ascii_safe_text(text: str) -> str:
    """Replace known glyphs, then drop anything else outside ASCII."""
    if isinstance(text, str):
        for glyph, replacement in GLYPH_REPLACEMENTS.items():
            if glyph in text:
                text = text.replace(glyph, replacement)
        try:
            text.encode("ascii")
            return text
        except UnicodeEncodeError:
            return text.encode("ascii", "ignore").decode("ascii")
    return text


def reconfigure_stream_encoding(stream) -> bool:
    """Switch a stream to UTF-8 when its code page cannot print our glyphs."""
    encoding = getattr(stream, "encoding", None)
    if encoding_supports_glyphs(encoding):
        return False
    reconfigure = getattr(stream, "reconfigure", None)
    if not callable(reconfigure):
        return False
    try:
        reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return False
    return True


class GlyphSafeStream:
    """Stream proxy that transliterates glyphs the real stream cannot encode.

    A legacy Windows console raises ``UnicodeEncodeError`` for the check mark
    the loader prints. Swapping the console's file for this proxy keeps Rich's
    layout intact and never lets character-set trouble abort a run.
    """

    def __init__(self, stream):
        self._stream = stream

    @property
    def encoding(self):
        return "utf-8"

    def write(self, text):
        try:
            return self._stream.write(text)
        except UnicodeEncodeError:
            return self._stream.write(ascii_safe_text(text))

    def flush(self):
        flush = getattr(self._stream, "flush", None)
        if callable(flush):
            return flush()

    def isatty(self):
        isatty = getattr(self._stream, "isatty", None)
        return bool(isatty()) if callable(isatty) else False

    def __getattr__(self, name):
        return getattr(self._stream, name)


def ensure_console_encoding(target_console=None) -> None:
    """Best-effort UTF-8 setup for stdout/stderr on legacy consoles."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            reconfigure_stream_encoding(stream)
    target = target_console
    if target is None:
        return
    stream = getattr(target, "file", None)
    if stream is None or isinstance(stream, GlyphSafeStream):
        return
    if encoding_supports_glyphs(getattr(stream, "encoding", None)):
        return
    target.file = GlyphSafeStream(stream)


console = Console()


def _install_markup_guard(target_console: Console) -> None:
    """
    Never let collector data abort a run.

    Object names and descriptions are attacker-controlled; a stray ``[/]`` used
    to raise MarkupError and kill the whole analysis. Malformed markup now falls
    back to literal text.
    """
    original_print = target_console.print

    def _safe_print(*args, **kwargs):
        try:
            return original_print(*args, **kwargs)
        except MarkupError:
            escaped = [
                rich_escape(a) if isinstance(a, str) else a
                for a in args
            ]
            try:
                return original_print(*escaped, **kwargs)
            except MarkupError:
                return original_print(*escaped, markup=False, **kwargs)
        except UnicodeEncodeError:
            # A legacy console cannot render a glyph. Re-emit as plain ASCII
            # with markup off rather than letting the run die. If the stream
            # buffer is still poisoned, write straight to it and move on.
            plain = [
                ascii_safe_text(a) if isinstance(a, str) else a
                for a in args
            ]
            try:
                return original_print(*plain, markup=False, **kwargs)
            except UnicodeEncodeError:
                stream = getattr(target_console, "file", None)
                if stream is not None:
                    try:
                        stream.write(ascii_safe_text(" ".join(str(a) for a in plain)) + "\n")
                    except (OSError, ValueError):
                        pass
                return None

    target_console.print = _safe_print  # type: ignore[method-assign]


ensure_console_encoding(console)
_install_markup_guard(console)

# ────────────────────────────────────────────────
# Severity Scoring
# ────────────────────────────────────────────────
SEVERITY_SCORES = {
    "ESC1-ESC8": 10, "DCSync": 10, "RBCD": 9, "Dangerous Permissions": 9,
    "SID History Abuse": 8, "GPO Abuse": 7, "Kerberoastable": 5,
    "AS-REP Roastable": 5, "Shortest Paths": 6, "Password Never Expires": 4,
    "Password Not Required": 8, "Shadow Credentials": 8, "GPO Content": 7,
    "Constrained Delegation": 7, "Unconstrained Delegation": 8, "LAPS": 6,
    "LAPS Readers": 8, "Can Configure RBCD": 9,
    "Broad Principal ACL": 9,
    "Owned Paths": 9, "Password in Description": 6,
    "Arbitrary Paths": 6, "Trust Abuse": 7, "Deep Group Nesting": 6,
    "Busiest Paths": 7, "Path Break": 8, "Stepping Stones": 8, "Deep Paths": 7,
    "Password Age": 5, "Stale Accounts": 4,
    "Privilege Inventory": 6, "Owned Inventory": 7, "Compromise Dossier": 8,
    "Privileged Kerberoastable": 9, "Privileged AS-REP Roastable": 9,
    "Collection Health": 3,
    "HasSession": 6,
    # Azure-specific
    "Azure Privileged Roles": 10, "Azure App Secrets": 9, "Azure MFA Bypass": 8,
    "Azure Guest Access": 7, "Azure Service Principal Abuse": 8,
}

# Enterprise-scale defaults (nodes/edges) for --all auto-fast and display caps
LARGE_GRAPH_NODES = 25_000
LARGE_GRAPH_EDGES = 500_000
# Hygiene categories: keep at most N individual findings + one summary row
FINDING_COLLAPSE_CAPS = {
    "Password Not Required": 25,
    "Password Never Expires": 25,
    "LAPS Readers": 25,
    "Shadow Credentials": 40,
    "Dangerous Permissions": 40,
    "Kerberoastable": 30,
    "AS-REP Roastable": 30,
}
# Domain well-known RIDs that hold expected DCSync (incl. foreign forest root EA)
EXPECTED_DCSYNC_RIDS = frozenset({
    "512",  # Domain Admins
    "516",  # Domain Controllers
    "518",  # Schema Admins
    "519",  # Enterprise Admins
    "526",  # Key Admins
    "527",  # Enterprise Key Admins
})

# Password-age and inactivity inventory ladders (days)
PASSWORD_AGE_BUCKETS = [
    ("< 1 day", 0, 1),
    ("< 7 days", 1, 7),
    ("< 30 days", 7, 30),
    ("> 6 months", 180, 365),
    ("> 1 year", 365, 365 * 5),
    ("> 5 years", 365 * 5, 365 * 10),
    ("> 10 years", 365 * 10, 365 * 15),
    ("> 15 years", 365 * 15, 365 * 20),
    ("> 20 years", 365 * 20, None),
]
STALE_ACCOUNT_BUCKETS = [
    ("Inactive > 6 months", 180, 365),
    ("Inactive > 12 months", 365, 365 * 5),
    ("Inactive > 60 months", 365 * 5, 365 * 10),
    ("Inactive > 120 months", 365 * 10, None),
]
PRIVILEGE_GROUP_KEYWORDS = (
    "domain admins", "enterprise admins", "schema admins", "administrators@",
    "account operators", "backup operators", "server operators", "print operators",
    "dnsadmins", "group policy creator owners", "protected users",
    "enterprise key admins", "key admins@", "cert publishers",
)
# ────────────────────────────────────────────────
# ATT&CK mapping
# ────────────────────────────────────────────────
# Finding category -> MITRE ATT&CK technique(s). Kept deliberately small and
# explicit so reports stay reviewable.
ATTACK_BY_CATEGORY: Dict[str, List[Dict[str, str]]] = {
    "DCSync": [{"id": "T1003.006", "name": "OS Credential Dumping: DCSync"}],
    "Kerberoastable": [{"id": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting"}],
    "AS-REP Roastable": [{"id": "T1558.004", "name": "Steal or Forge Kerberos Tickets: AS-REP Roasting"}],
    "Privileged Kerberoastable": [{"id": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting"}],
    "Privileged AS-REP Roastable": [{"id": "T1558.004", "name": "Steal or Forge Kerberos Tickets: AS-REP Roasting"}],
    "ESC1-ESC8": [{"id": "T1649", "name": "Steal or Forge Authentication Certificates"}],
    "Shadow Credentials": [{"id": "T1556.006", "name": "Modify Authentication Process: Multi-Factor Authentication"}],
    "RBCD": [{"id": "T1550.001", "name": "Use Alternate Authentication Material: Application Access Token"}],
    "Can Configure RBCD": [{"id": "T1098", "name": "Account Manipulation"}],
    "Constrained Delegation": [{"id": "T1558", "name": "Steal or Forge Kerberos Tickets"}],
    "Unconstrained Delegation": [{"id": "T1558", "name": "Steal or Forge Kerberos Tickets"}],
    "SID History Abuse": [{"id": "T1134.005", "name": "Access Token Manipulation: SID-History Injection"}],
    "Dangerous Permissions": [{"id": "T1098", "name": "Account Manipulation"}],
    "Broad Principal ACL": [{"id": "T1098", "name": "Account Manipulation"}],
    "GPO Abuse": [{"id": "T1484.001", "name": "Domain or Tenant Policy Modification: Group Policy Modification"}],
    "GPO Content": [{"id": "T1484.001", "name": "Domain or Tenant Policy Modification: Group Policy Modification"}],
    "Trust Abuse": [{"id": "T1484.002", "name": "Domain or Tenant Policy Modification: Trust Modification"}],
    "LAPS": [{"id": "T1552.006", "name": "Unsecured Credentials: Group Policy Preferences"}],
    "LAPS Readers": [{"id": "T1552.006", "name": "Unsecured Credentials: Group Policy Preferences"}],
    "Password in Description": [{"id": "T1552.001", "name": "Unsecured Credentials: Credentials In Files"}],
    "Password Never Expires": [{"id": "T1078", "name": "Valid Accounts"}],
    "Password Not Required": [{"id": "T1078", "name": "Valid Accounts"}],
    "Password Age": [{"id": "T1110", "name": "Brute Force"}],
    "Stale Accounts": [{"id": "T1078", "name": "Valid Accounts"}],
    "Sessions": [{"id": "T1021", "name": "Remote Services"}],
    "HasSession": [{"id": "T1021", "name": "Remote Services"}],
    "Shortest Paths": [{"id": "T1021", "name": "Remote Services"}],
    "Deep Paths": [{"id": "T1021", "name": "Remote Services"}],
    "Stepping Stones": [{"id": "T1021", "name": "Remote Services"}],
    "Path Break": [{"id": "T1021", "name": "Remote Services"}],
    "Owned Paths": [{"id": "T1021", "name": "Remote Services"}],
    "Arbitrary Paths": [{"id": "T1021", "name": "Remote Services"}],
    "Azure Privileged Roles": [{"id": "T1098.003", "name": "Account Manipulation: Additional Cloud Roles"}],
    "Azure App Secrets": [{"id": "T1098.001", "name": "Account Manipulation: Additional Cloud Credentials"}],
    "Azure MFA Bypass": [{"id": "T1556.006", "name": "Modify Authentication Process: Multi-Factor Authentication"}],
    "Azure Guest Access": [{"id": "T1078.004", "name": "Valid Accounts: Cloud Accounts"}],
    "Azure Service Principal Abuse": [{"id": "T1098.001", "name": "Account Manipulation: Additional Cloud Credentials"}],
}


def attack_techniques_for(category: str) -> List[Dict[str, str]]:
    """ATT&CK techniques for a finding category (empty list when unmapped)."""
    return list(ATTACK_BY_CATEGORY.get(category or "", []))


def format_attack_ids(category: str) -> str:
    return ", ".join(t["id"] for t in attack_techniques_for(category))


def _attack_taxonomy() -> Dict[str, Dict[str, str]]:
    """Technique id -> name, deduped, for SARIF taxonomy entries."""
    taxa: Dict[str, Dict[str, str]] = {}
    for techniques in ATTACK_BY_CATEGORY.values():
        for tech in techniques:
            taxa.setdefault(tech["id"], tech)
    return taxa


# Security score -> SARIF level. 9+ is critical, 7-8 error, 5-6 warning, rest note.
def sarif_level_for(score: int) -> str:
    try:
        s = int(score)
    except (TypeError, ValueError):
        return "note"
    if s >= 8:
        return "error"
    if s >= 5:
        return "warning"
    return "note"


global_findings = []
def add_finding(category, details, score=None):
    if score is None:
        score = SEVERITY_SCORES.get(category, 5)
    global_findings.append((score, category, details))


def collapse_findings(
    findings: Optional[Sequence[Tuple[int, str, str]]] = None,
    caps: Optional[Dict[str, int]] = None,
) -> List[Tuple[int, str, str]]:
    """
    Collapse high-volume hygiene categories into scored summary rows.

    Keeps up to N detail rows per capped category (highest score first), then
    one summary finding for the remainder. Critical path categories stay intact
    unless listed in FINDING_COLLAPSE_CAPS.
    """
    src = list(findings if findings is not None else global_findings)
    cap_map = caps if caps is not None else FINDING_COLLAPSE_CAPS
    by_cat: Dict[str, List[Tuple[int, str, str]]] = defaultdict(list)
    other: List[Tuple[int, str, str]] = []
    for score, cat, det in src:
        if cat in cap_map:
            by_cat[cat].append((score, cat, det))
        else:
            other.append((score, cat, det))
    out: List[Tuple[int, str, str]] = list(other)
    for cat, rows in by_cat.items():
        rows_sorted = sorted(rows, key=lambda x: x[0], reverse=True)
        limit = cap_map[cat]
        keep = rows_sorted[:limit]
        rest = rows_sorted[limit:]
        out.extend(keep)
        if rest:
            top_score = rest[0][0]
            out.append(
                (
                    top_score,
                    cat,
                    f"{len(rest)} additional {cat} finding(s) collapsed "
                    f"(showing top {len(keep)}; full list in --export json findings_raw)",
                )
            )
    return sorted(out, key=lambda x: x[0], reverse=True)


def print_prioritized_findings(show_all=False, findings: Optional[Sequence[Tuple[int, str, str]]] = None):
    """
    Print findings summary table at end of run.

    Default: collapsed high-volume categories, top 20 by severity (skipped when empty).
    show_all / --all-findings: collapsed list of every remaining row after collapse,
    including an empty-state row when nothing was recorded.
    ``findings`` overrides the global list (suppression / baseline filtered views).
    """
    src = list(findings if findings is not None else global_findings)
    raw_total = len(src)
    sorted_findings = collapse_findings(src)
    if show_all:
        console.rule("[bold magenta]All Findings by Severity[/bold magenta]")
        title = f"All Findings · {__org__} ({len(sorted_findings)})"
        rows = sorted_findings
    else:
        if not src:
            return
        console.rule("[bold magenta]Prioritized Findings by Severity[/bold magenta]")
        title = f"Findings Summary · {__org__}"
        rows = sorted_findings[:20]
    table = Table(
        title=title,
        show_header=True,
        header_style="bold red",
    )
    table.add_column("#", style="dim", justify="right")
    table.add_column("Severity Score", style="red", justify="right")
    table.add_column("Category", style="cyan")
    table.add_column("ATT&CK", style="magenta", overflow="fold")
    table.add_column("Details", style="yellow", overflow="fold")
    if not rows:
        table.add_row("—", "—", "(none)", "—", "No findings recorded")
    else:
        for i, (score, cat, det) in enumerate(rows, 1):
            table.add_row(str(i), str(score), cat, format_attack_ids(cat) or "—", det)
    console.print(table)
    if raw_total != len(sorted_findings):
        console.print(
            f"[dim]Collapsed high-volume categories: {raw_total} raw → "
            f"{len(sorted_findings)} displayed findings[/dim]"
        )
    if not show_all and len(sorted_findings) > 20:
        console.print(
            f"[dim]... and {len(sorted_findings) - 20} more "
            f"(pass --all-findings to list every finding)[/dim]"
        )
    elif show_all:
        console.print(f"[dim]Total findings (after collapse): {len(sorted_findings)} "
                      f"(raw {raw_total})[/dim]")
# ────────────────────────────────────────────────
# Intro Banner
# ────────────────────────────────────────────────
def print_intro_banner(mode_str):
    console.rule(
        f"[bold magenta]BloodBash v{__version__}[/bold magenta]  "
        f"[bold cyan]· {__org__} Open Source[/bold cyan]",
        style="magenta",
    )
    console.print(Panel(
        f"""
[bold cyan]{__org__}[/bold cyan]  ·  Open Source Security Tooling
[dim]{__org_url__}[/dim]
                                                                                             
[red]@@@@@@@   @@@        @@@@@@    @@@@@@   @@@@@@@      @@@@@@@    @@@@@@    @@@@@@   @@@  @@@[/red]  
[red]@@@@@@@@  @@@       @@@@@@@@  @@@@@@@@  @@@@@@@@     @@@@@@@@  @@@@@@@@  @@@@@@@   @@@  @@@[/red]    
[red]@@!  @@@  @@!       @@!  @@@  @@!  @@@  @@!  @@@     @@!  @@@  @@!  @@@  !@@       @@!  @@@[/red]    
[red]!@   @!@  !@!       !@!  @!@  !@!  @!@  !@!  @!@     !@   @!@  !@!  @!@  !@!       !@!  @!@[/red]    
[red]@!@!@!@   @!!       @!@  !@!  @!@  !@!  @!@  !@!     @!@!@!@   @!@!@!@!  !!@@!!    @!@!@!@![/red]    
[red]!!!@!!!!  !!!       !@!  !!!  !@!  !!!  !@!  !!!     !!!@!!!!  !!!@!!!!   !!@!!!   !!!@!!!![/red]    
[red]!!:  !!!  !!:       !!:  !!!  !!:  !!!  !!:  !!!     !!:  !!!  !!:  !!!       !:!  !!:  !!![/red]    
[red]:!:  !:!   :!:      :!:  !:!  :!:  !:!  :!:  !:!     :!:  !:!  :!:  !:!      !:!   :!:  !:![/red]    
[red] :: ::::   :: ::::  ::::: ::  ::::: ::   :::: ::      :: ::::  ::   :::  :::: ::   ::   :::[/red]    
[red]:: : ::   : :: : :   : :  :    : :  :   :: :  :      :: : ::    :   : :  :: : :     :   : :[/red]    
                                                                                             
[bold]BloodBash[/bold] — offline SharpHound / AzureHound analyzer from [bold cyan]{__org__}[/bold cyan]
Parses collector JSON → AD/Entra attack paths & misconfigurations (no Neo4j required)
Mode: [cyan]{mode_str}[/cyan]
Supports Active Directory (SharpHound/BloodHound-Python) and Azure AD (AzureHound) data.
[yellow]For authorized security testing / red teaming only.[/yellow]
Project: [dim]{__project_url__}[/dim]
Use --help for all options.
""",
        title=f"BloodBash by {__org__}",
        border_style="bright_blue",
        padding=(1, 2)
    ))
    console.print(f"[bold cyan]{__org_tagline__}[/bold cyan]\n")
    console.print("[bold]Color guide:[/bold]")
    console.print("  [red]Red[/red]          = Critical findings (ESCs, DCSync, Azure privileged roles)")
    console.print("  [yellow]Yellow[/yellow]       = Medium risk (weak GPOs, roastable accounts, Azure MFA bypass)")
    console.print("  [green]Green[/green]        = No issues / success / principals with rights")
    console.print("  [cyan]Cyan[/cyan]         = Object names, targets, templates, types, counts")
    console.print("  [magenta]Magenta[/magenta]      = Section headers & dividers only")
    console.print("  [dim]Dim[/dim]          = Minor notes or empty results\n")
# ────────────────────────────────────────────────
# Type Mapping (Extended for Azure)
# ────────────────────────────────────────────────
TYPE_FROM_META = {
    # SharpHound AD types (plural + singular meta.type variants)
    "users": "User", "user": "User",
    "computers": "Computer", "computer": "Computer",
    "groups": "Group", "group": "Group",
    "gpos": "GPO", "gpo": "GPO",
    "ous": "OU", "ou": "OU",
    "domains": "Domain", "domain": "Domain",
    "containers": "Container", "container": "Container",
    "certtemplates": "Certificate Template", "certtemplate": "Certificate Template",
    "enterprisecas": "Enterprise CA", "enterpriseca": "Enterprise CA",
    "rootcas": "Root CA", "rootca": "Root CA",
    "aiacas": "AIA CA", "aiaca": "AIA CA",
    "ntauthstores": "NTAuth Store", "ntauthstore": "NTAuth Store",
    # AzureHound types (added support)
    "azureusers": "Azure User", "azuregroups": "Azure Group", "azureapplications": "Azure Application",
    "azureserviceprincipals": "Azure Service Principal", "azuretenants": "Azure Tenant",
    "azureroles": "Azure Role", "azuredevices": "Azure Device", "azurekeyvaults": "Azure Key Vault",
}
# ────────────────────────────────────────────────
# Abuse Suggestions Helper (Extended for Azure)
# ────────────────────────────────────────────────
# When True (--all / --quick-wins), empty detector sections omit header + "No X found".
# Explicit single-check flags keep the green confirmation that the check ran.
_QUIET_EMPTY_SECTIONS = False


def set_quiet_empty_sections(enabled: bool = True) -> None:
    global _QUIET_EMPTY_SECTIONS
    _QUIET_EMPTY_SECTIONS = bool(enabled)


class DeferredSection:
    """Section header printed only when there is content (or when not quiet-empty)."""

    def __init__(self, title: str):
        self.title = title
        self._opened = False
        self.had_content = False

    def mark(self) -> None:
        """Open the section before the first real finding line."""
        if not self._opened:
            console.rule(f"[bold magenta]{self.title}[/bold magenta]")
            self._opened = True
        self.had_content = True

    def empty(self, msg: str) -> None:
        """No hits: suppress entirely under quiet mode; otherwise show green none."""
        if self.had_content:
            return
        if _QUIET_EMPTY_SECTIONS:
            return
        if not self._opened:
            console.rule(f"[bold magenta]{self.title}[/bold magenta]")
            self._opened = True
        console.print(f"[green]{msg}[/green]")


def print_abuse_panel(vuln_type: str):
    title = f"Abuse Suggestions: {vuln_type}"
    content = ""
    border = "red"
    if vuln_type == "ESC1-ESC8 (AD CS)":
        content = """
[bold red]Impact:[/bold red] Certificate-based privilege escalation (ESC1–ESC8) → impersonate users (often admins/DA), relay attacks, or obtain high-value certificates.
Common tools: Certipy, ntlmrelayx.py (Impacket)
"""
    elif vuln_type == "DCSync":
        content = """
[bold red]Impact:[/bold red] Dump NTDS hashes (krbtgt, admins, etc.) → Golden Ticket, pass-the-hash, domain compromise.
Tools: Mimikatz or Impacket secretsdump
"""
    elif vuln_type == "GPO Abuse":
        content = """
[bold yellow]Impact:[/bold yellow] Modify GPO → deploy malicious scheduled tasks/scripts → code execution / priv esc on affected machines.
Tools: SharpGPOAbuse, pyGPOAbuse, PowerView
"""
    elif vuln_type == "Dangerous Permissions":
        content = """
[bold red]Impact:[/bold red] Varies by right — ResetPassword → account takeover; GenericAll → full control; WriteDacl → own object.
"""
    elif vuln_type == "Kerberoastable":
        content = """
[bold yellow]Impact:[/bold yellow] Request TGS → offline crack weak service account password.
Tool: Impacket
"""
    elif vuln_type == "AS-REP Roastable":
        content = """
[bold yellow]Impact:[/bold yellow] Request AS-REP without preauth → offline crack user hash.
Tools: Rubeus or Impacket
"""
    elif vuln_type == "RBCD":
        content = """
[bold red]Impact:[/bold red] Resource-Based Constrained Delegation → S4U2Self/S4U2Proxy impersonation.
Tool: Impacket rbcd.py
"""
    elif vuln_type == "SID History Abuse":
        content = """
[bold yellow]Impact:[/bold yellow] If a user has SID history from a privileged group, they may retain rights.
"""
    elif vuln_type == "Unconstrained Delegation":
        content = """
[yellow]Impact:[/yellow] Computers with unconstrained delegation can impersonate any user who authenticates to them.
"""
    elif vuln_type == "Password in Description":
        content = """
[yellow]Impact:[/yellow] Users with passwords stored in plain text in their AD description field can be exploited for credential theft.
"""
    elif vuln_type == "Azure Privileged Roles":
        content = """
[bold red]Impact:[/bold red] Users with high-privilege Azure roles (e.g., Global Admin) can compromise the entire tenant.
Tools: Azure CLI, AzureAD PowerShell, or AzureHound for path finding.
"""
    elif vuln_type == "Azure App Secrets":
        content = """
[bold red]Impact:[/bold red] Applications with exposed secrets or certificates → service account takeover, tenant compromise.
Tools: Azure CLI, MSOL PowerShell.
"""
    elif vuln_type == "Azure MFA Bypass":
        content = """
[bold yellow]Impact:[/bold yellow] Users without MFA can be phished or password sprayed easily.
Tools: Azure AD tools for MFA enforcement.
"""
    elif vuln_type == "Azure Guest Access":
        content = """
[bold yellow]Impact:[/bold yellow] Guest users may have elevated access; potential for lateral movement.
"""
    elif vuln_type == "Azure Service Principal Abuse":
        content = """
[bold red]Impact:[/bold red] Service Principals with excessive permissions → resource manipulation or data exfiltration.
Tools: Azure CLI, Azure Graph API.
"""
    if content:
        console.print(Panel(content, title=title, border_style=border))
    else:
        console.print(f"[dim]No abuse example defined for {vuln_type}[/dim]")

def _get_prop_ci(item, keys):
    if not isinstance(item, dict):
        return None
    for key in keys:
        for k, v in item.items():
            if k.lower() == key.lower() and v is not None and v != '':
                return v
    return None

def _extract_node_props(node, is_azure=False):
    """Return the property bag for a SharpHound/AzureHound object.

    SharpHound uses ``Properties``; some exports use lowercase ``properties``.
    AzureHound typically nests attributes under ``data``.
    Never returns the raw node object (avoids shared mutable state with Aces/Members).
    """
    if not isinstance(node, dict):
        return {}
    if is_azure and isinstance(node.get("data"), dict):
        return node["data"]
    for k, v in node.items():
        if k.lower() == "properties" and isinstance(v, dict):
            return v
    # Already-flattened node (tests / partial records): copy scalar-ish props only
    structural = {
        "aces", "members", "memberof", "sessions", "privilegedsessions",
        "registrysessions", "localgroups", "links", "containedby", "childobjects",
        "trusts", "allowedtoact", "allowedtodelegate", "hassidhistory",
        "objectidentifier", "isdeleted", "isaclprotected", "primarygroupsid",
        "objecttype", "isazure", "kind", "data", "start", "end", "from", "to",
        "source", "target", "label", "relationship", "relationships",
    }
    return {
        k: v for k, v in node.items()
        if k.lower() not in structural and not isinstance(v, (list, dict))
    }

def _type_from_filename(filename: str) -> Optional[str]:
    """Infer object type from collector filenames like ``20240101_users.json``."""
    if not filename:
        return None
    stem = Path(filename).stem.lower()
    stem = re.sub(r"^\d+[_\-]?", "", stem)
    # Longer keys first so azureusers wins over users
    for key, typ in sorted(TYPE_FROM_META.items(), key=lambda kv: -len(kv[0])):
        if stem == key or stem.endswith("_" + key) or stem.endswith("-" + key):
            return typ
    return None

def _normalize_object_type(raw) -> Optional[str]:
    """Map a free-form type string to a canonical BloodBash type, or None if unusable."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() == "unknown":
        return None
    low = s.lower()
    if low in TYPE_FROM_META:
        return TYPE_FROM_META[low]
    # Common props.type values from collectors
    simple = {
        "user": "User",
        "computer": "Computer",
        "group": "Group",
        "gpo": "GPO",
        "ou": "OU",
        "domain": "Domain",
        "container": "Container",
    }
    if low in simple:
        return simple[low]
    return s

def _resolve_object_type(meta_type: str, item: dict, filename: str = "") -> str:
    """Resolve object type from meta.type, item fields, props, or filename."""
    mt = (meta_type or "").lower().strip()
    if mt in TYPE_FROM_META:
        return TYPE_FROM_META[mt]
    # Explicit type on the object (various casings / schemas)
    for key in ("ObjectType", "objectType", "objecttype", "Type", "type", "kind"):
        if key in item:
            norm = _normalize_object_type(item.get(key))
            if norm:
                return norm
    props = _extract_node_props(item, is_azure=bool(item.get("IsAzure")))
    if isinstance(props, dict):
        for key in ("type", "Type", "objectType", "ObjectType", "kind"):
            norm = _normalize_object_type(props.get(key))
            if norm:
                return norm
    from_file = _type_from_filename(filename)
    if from_file:
        return from_file
    return "Unknown"

# AzureHound entity kinds (exact) → BloodBash type labels
AZURE_ENTITY_KIND_MAP = {
    "aztenant": "Azure Tenant",
    "azuser": "Azure User",
    "azgroup": "Azure Group",
    "azapp": "Azure Application",
    "azapplication": "Azure Application",
    "azserviceprincipal": "Azure Service Principal",
    "azdevice": "Azure Device",
    "azrole": "Azure Role",
    "azkeyvault": "Azure Key Vault",
    "azsubscription": "Azure Subscription",
    "azresourcegroup": "Azure Resource Group",
    "azmanagementgroup": "Azure Management Group",
    "azvm": "Azure VM",
    "azvmscaleset": "Azure VM Scale Set",
    "azfunctionapp": "Azure Function App",
    "azwebapp": "Azure Web App",
    "azautomationaccount": "Azure Automation Account",
    "azlogicapp": "Azure Logic App",
    "azcontainerregistry": "Azure Container Registry",
    "azmanagedcluster": "Azure Managed Cluster",
}

# AzureHound relationship kinds → (edge label, source field, target field, list field)
# list field holds principal refs; source/target fields are scalar resource ids.
AZURE_REL_KIND_MAP = {
    "azgroupmember": ("MemberOf", "members", "groupId"),
    "azgroupowner": ("Owns", "owners", "groupId"),
    "azappowner": ("Owns", "owners", "appId"),
    "azserviceprincipalowner": ("Owns", "owners", "servicePrincipalId"),
    "azdeviceowner": ("Owns", "owners", "deviceId"),
    "azroleassignment": ("HasRole", "roleAssignments", "roleDefinitionId"),
    "azapproleassignment": ("HasAppRole", "appRoleAssignments", "resourceId"),
    "azvmowner": ("Owns", "owners", "vmId"),
    "azvmcontributor": ("Contributor", "contributors", "vmId"),
    "azvmuseraccessadmin": ("UserAccessAdmin", "userAccessAdmins", "vmId"),
    "azvmadminlogin": ("AdminLogin", "adminLogins", "vmId"),
    "azvmaverecontributor": ("AvereContributor", "avereContributors", "vmId"),
    "azresourcegroupowner": ("Owns", "owners", "resourceGroupId"),
    "azresourcegroupuseraccessadmin": ("UserAccessAdmin", "userAccessAdmins", "resourceGroupId"),
    "azsubscriptionowner": ("Owns", "owners", "subscriptionId"),
    "azsubscriptionuseraccessadmin": ("UserAccessAdmin", "userAccessAdmins", "subscriptionId"),
    "azkeyvaultaccesspolicy": ("KeyVaultAccess", "accessPolicies", "keyVaultId"),
}


# Keys that only AzureHound / Entra exports carry. Used for case-insensitive
# Azure detection without scanning free text (names, descriptions).
_AZURE_MARKER_KEYS = frozenset({
    "@odata.context",
    "odata.context",
    "cloudanchorobject",
    "cloudanchor",
    "tenantid",
    "appid",
    "serviceprincipalid",
    "roleid",
    "onpremisesimmutableid",
})


def _has_azure_odata_link(item) -> bool:
    """True when an item carries an AzureHound/Graph context or annotation link."""
    if not isinstance(item, dict):
        return False
    for key, value in item.items():
        if str(key).startswith("@odata."):
            return True
        if isinstance(value, str) and "graph.microsoft.com" in value.lower():
            return True
    return False


def _azure_ref_id(ref) -> Optional[str]:
    """Extract an object id from an AzureHound nested principal/ref object."""
    if ref is None:
        return None
    if isinstance(ref, str):
        return ref
    if isinstance(ref, dict):
        for key in (
            "id", "objectId", "objectid", "ObjectId", "principalId",
            "principalObjectId", "appId", "deviceId", "userId", "groupId",
        ):
            if ref.get(key):
                return str(ref[key])
        owner = ref.get("owner") or ref.get("member") or ref.get("principal")
        if isinstance(owner, dict):
            return _azure_ref_id(owner)
        if isinstance(owner, str):
            return owner
    return None


def get_object_id(item):
    # Prefer SharpHound ObjectIdentifier before nested Azure data.id
    oid = _get_prop_ci(item, ('ObjectIdentifier', 'objectid', 'objectId', 'ObjectId'))
    if oid:
        return oid
    # Legacy SharpHound (pre-CE): Properties.objectsid / Guid / Name
    props = item.get("Properties") or item.get("properties")
    if isinstance(props, dict):
        oid = _get_prop_ci(
            props,
            ("objectsid", "objectSid", "objectid", "objectId", "ObjectIdentifier"),
        )
        if oid:
            return oid
    oid = _get_prop_ci(item, ("Guid", "guid", "GUID"))
    if oid:
        return oid
    data = item.get('data')
    if isinstance(data, dict):
        oid = _get_prop_ci(data, ('id', 'objectid', 'objectId', 'ObjectId', 'ObjectIdentifier'))
        if oid:
            return oid
    oid = _get_prop_ci(item, ('id',))
    if oid:
        return oid
    # Legacy name-only identity (stable, human-readable)
    name = item.get("Name") or item.get("name")
    if name and not _looks_like_sid(str(name)):
        return str(name)
    # Stable fallback for incomplete records (never use builtin hash() — it is
    # randomized per process via PYTHONHASHSEED and breaks SQLite identity).
    try:
        canonical = json.dumps(item, sort_keys=True, default=str, separators=(',', ':'))
    except (TypeError, ValueError):
        canonical = repr(item)
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return f"synth-{digest[:32]}"

ZIP_MAX_MEMBERS = 20_000
ZIP_MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024


def _safe_extract_zip(zip_path, extract_to):
    """Extract zip members only if resolved paths stay under extract_to (Zip Slip safe)."""
    extract_to = Path(extract_to).resolve()
    extract_to.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        members = [i for i in zip_ref.infolist() if i.filename and not str(i.filename).replace("\\", "/").endswith("/")]
        if len(members) > ZIP_MAX_MEMBERS:
            raise ValueError(
                f"Zip has too many files ({len(members)} > {ZIP_MAX_MEMBERS})"
            )
        total_size = 0
        for info in zip_ref.infolist():
            # Normalize separators so Windows-style ..\\ paths cannot slip on any OS
            name = (info.filename or "").replace("\\", "/")
            if not name or name.endswith('/'):
                continue
            # Reject absolute paths and Windows drive letters in member names
            if name.startswith('/') or (len(name) > 1 and name[1] == ':'):
                raise ValueError(f"Zip entry has absolute path: {name!r}")
            parts = [p for p in name.split('/') if p not in ('', '.')]
            if any(p == '..' for p in parts):
                raise ValueError(f"Zip entry escapes extract dir (Zip Slip): {name!r}")
            dest = (extract_to.joinpath(*parts)).resolve()
            try:
                dest.relative_to(extract_to)
            except ValueError:
                raise ValueError(f"Zip entry escapes extract dir (Zip Slip): {name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            claimed = int(getattr(info, "file_size", 0) or 0)
            total_size += claimed
            if total_size > ZIP_MAX_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"Zip uncompressed size exceeds {ZIP_MAX_UNCOMPRESSED_BYTES} bytes"
                )
            written = 0
            with zip_ref.open(info) as src, open(dest, 'wb') as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > ZIP_MAX_UNCOMPRESSED_BYTES:
                        raise ValueError(
                            f"Zip uncompressed size exceeds {ZIP_MAX_UNCOMPRESSED_BYTES} bytes"
                        )
                    out.write(chunk)

_MERGE_LIST_KEYS = (
    "Aces", "aces", "MemberOf", "memberof", "Members", "members",
    "Sessions", "sessions", "LocalGroups", "localgroups",
    "AllowedToAct", "allowedtoact", "HasSIDHistory", "sidhistory",
    "Trusts", "trusts",
)


def _collector_node_is_sid_only(node) -> bool:
    if not isinstance(node, dict):
        return True
    props = node.get("Properties") or node.get("properties") or {}
    if not isinstance(props, dict):
        props = {}
    name = props.get("name") or props.get("Name") or node.get("name") or ""
    sam = props.get("samaccountname") or props.get("sAMAccountName") or ""
    if sam and not _looks_like_sid(str(sam)):
        return False
    if name and not _looks_like_sid(str(name)):
        return False
    return True


def _union_collector_lists(base: dict, extra: dict) -> None:
    """Keep relationship lists from a SID-only record when the named object wins."""
    if not isinstance(base, dict) or not isinstance(extra, dict):
        return
    for key in _MERGE_LIST_KEYS:
        incoming = extra.get(key)
        if not incoming:
            continue
        current = base.get(key)
        if not current:
            base[key] = incoming
            continue
        if isinstance(current, list) and isinstance(incoming, list):
            seen = {json.dumps(x, sort_keys=True, default=str) for x in current}
            for item in incoming:
                token = json.dumps(item, sort_keys=True, default=str)
                if token not in seen:
                    current.append(item)
                    seen.add(token)


def merge_collector_nodes(existing, incoming):
    """Prefer a named principal over a SID-only object with the same id."""
    if not isinstance(existing, dict):
        return incoming
    if not isinstance(incoming, dict):
        return existing
    existing_sid = _collector_node_is_sid_only(existing)
    incoming_sid = _collector_node_is_sid_only(incoming)
    if existing_sid and not incoming_sid:
        base, extra = incoming, existing
    elif incoming_sid and not existing_sid:
        base, extra = existing, incoming
    else:
        base, extra = incoming, existing
    base = dict(base)
    _union_collector_lists(base, extra)
    return base


def load_json_dirs(paths, debug=False):
    """Load and merge SharpHound/AzureHound objects from multiple dirs/zips."""
    merged = {}
    pending_all = []
    for p in paths:
        if not p:
            continue
        part = load_json_dir(p, debug=debug)
        if not part:
            continue
        meta = part.get("__azure_pending_edges__")
        if isinstance(meta, dict):
            pending_all.extend(meta.get("_pending_edges") or [])
        label = Path(p).name
        for oid, node in part.items():
            if oid == "__azure_pending_edges__":
                continue
            if isinstance(node, dict):
                node = dict(node)
                sources = list(node.get("_collections") or [])
                if label not in sources:
                    sources.append(label)
                if oid in merged and isinstance(merged[oid], dict):
                    for prev in merged[oid].get("_collections") or []:
                        if prev not in sources:
                            sources.insert(0, prev)
                node["_collections"] = sources
            if oid in merged:
                merged[oid] = merge_collector_nodes(merged[oid], node)
                if isinstance(merged[oid], dict) and isinstance(node, dict):
                    merged[oid]["_collections"] = list(node.get("_collections") or [])
            else:
                merged[oid] = node
    if pending_all:
        merged["__azure_pending_edges__"] = {
            "ObjectIdentifier": "__azure_pending_edges__",
            "ObjectType": "Meta",
            "IsAzure": True,
            "Properties": {},
            "_pending_edges": pending_all,
        }
    return merged


def print_collection_health(G, nodes=None) -> dict:
    """Print collection completeness banner (reliability ceiling for this zip)."""
    console.rule("[bold magenta]Collection health[/bold magenta]")
    type_counts = Counter(
        str((d or {}).get("type") or "?").lower() for _, d in G.nodes(data=True)
    )
    n_users = type_counts.get("user", 0)
    n_computers = type_counts.get("computer", 0)
    n_groups = type_counts.get("group", 0)
    n_gpo = type_counts.get("gpo", 0)
    n_domain = type_counts.get("domain", 0)
    has_adcs = any(
        t in type_counts
        for t in (
            "certtemplate",
            "certificate template",
            "enterprise ca",
            "root ca",
            "ntauth store",
            "aia ca",
        )
    )
    # Session / local group coverage (edges)
    has_session = sum(1 for _, _, d in G.edges(data=True) if d.get("label") == "HasSession")
    local_admin = sum(
        1 for _, _, d in G.edges(data=True) if d.get("label") in ("LocalAdmin", "AdminTo")
    )
    can_rdp = sum(1 for _, _, d in G.edges(data=True) if d.get("label") == "CanRDP")
    trust_edges = sum(
        1
        for _, _, d in G.edges(data=True)
        if str(d.get("label") or "").lower().startswith("trusteddomain")
    )
    # Unresolved SID-like principal names on nodes
    unresolved = 0
    for _, d in G.nodes(data=True):
        name = d.get("name") or ""
        if _looks_like_sid(name):
            unresolved += 1
    ceiling = "high"
    notes = []
    if not has_adcs:
        notes.append("no ADCS objects")
        ceiling = "medium"
    if has_session == 0:
        notes.append("no HasSession edges")
        ceiling = "medium" if ceiling == "high" else ceiling
    if local_admin == 0 and can_rdp == 0:
        notes.append("no LocalAdmin/CanRDP edges")
        ceiling = "medium"
    if unresolved > 20:
        notes.append(f"{unresolved} SID-only principals")
        ceiling = "low" if unresolved > 100 else "medium"
    if n_computers < 5 and n_users < 20:
        notes.append("small collection")
    note_s = "; ".join(notes) if notes else "looks complete for AD object graph"
    console.print(
        f"  Objects: users={n_users} computers={n_computers} groups={n_groups} "
        f"gpos={n_gpo} domains={n_domain}"
    )
    console.print(
        f"  Edges: HasSession={has_session} LocalAdmin/AdminTo={local_admin} "
        f"CanRDP={can_rdp} trusts={trust_edges}"
    )
    console.print(
        f"  ADCS data: {'yes' if has_adcs else 'no'} · "
        f"SID-only nodes: {unresolved} · "
        f"[bold]Reliability ceiling: {ceiling}[/bold] ({note_s})"
    )
    health = {
        "users": n_users,
        "computers": n_computers,
        "groups": n_groups,
        "has_adcs": has_adcs,
        "has_session": has_session,
        "unresolved_sids": unresolved,
        "ceiling": ceiling,
    }
    if ceiling in ("low", "medium") and notes:
        add_finding(
            "Collection Health",
            f"Reliability ceiling {ceiling}: {note_s}",
            score=3,
        )
    return health


def load_json_dir(directory, debug=False):
    nodes = {}
    azure_pending_edges = []  # (src, dst, label) from AzureHound relationship kinds
    extract_cm = None
    try:
        path_obj = Path(directory)
        if path_obj.suffix.lower() == '.zip':
            if debug:
                print(f"Extracting {path_obj.name}...")
            # Fresh temp dir avoids merging stale JSON from a previous extract of the same stem
            extract_cm = tempfile.TemporaryDirectory(prefix="bloodbash-zip-")
            extract_to = Path(extract_cm.name)
            _safe_extract_zip(path_obj, extract_to)
            directory = str(extract_to)
        if not os.path.isdir(directory):
            raise FileNotFoundError(directory)
        files = _collector_json_relpaths(directory)
    except FileNotFoundError:
        console.print(f"[yellow]Warning: Directory '{directory}' not found. Skipping.[/yellow]")
        if extract_cm is not None:
            extract_cm.cleanup()
        return nodes
    except ValueError as e:
        console.print(f"[red]Refused to extract zip (unsafe paths): {e}[/red]")
        if extract_cm is not None:
            extract_cm.cleanup()
        return nodes
    try:
        return _parse_json_dir(directory, debug, nodes, azure_pending_edges, files)
    finally:
        if extract_cm is not None:
            extract_cm.cleanup()


POST_COLLECTION_DIR_NAMES = frozenset({
    "processed", "reports", "old", "archive", "archived", "previous",
    "backup", "backups", "cache", ".cache",
})

# Collector trees are shallow (zip root or one containing folder). Bound the
# walk so a mistaken path like $HOME cannot turn into a multi-minute scan.
COLLECTOR_MAX_DEPTH = 3


def _collector_json_relpaths(directory) -> List[str]:
    """
    Top-level and nested ``*.json`` collector files, as paths relative to root.

    SharpHound zips often unpack into a containing folder, and users unzip into
    ``bloodhound/`` subdirectories. Only the top level was read before, which
    silently loaded zero objects for those layouts.
    """
    root = Path(directory)
    found: List[str] = []
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            depth = 0 if rel_dir == "." else len(Path(rel_dir).parts)
            if depth >= COLLECTOR_MAX_DEPTH:
                dirnames[:] = []
            # Skip processed/report folders (BloodHound CE writes those next to data)
            dirnames[:] = sorted(
                d for d in dirnames
                if d.lower() not in POST_COLLECTION_DIR_NAMES and not d.startswith(".")
            )
            for name in sorted(filenames):
                if not name.lower().endswith(".json"):
                    continue
                rel = name if rel_dir == "." else os.path.join(rel_dir, name)
                found.append(rel)
    except OSError:
        return []
    return found


def _parse_json_dir(directory, debug, nodes, azure_pending_edges, files):
    with Progress() as progress:
        task = progress.add_task("[cyan]Loading JSON files...", total=len(files))
        for filename in files:
            path = os.path.join(directory, filename)
            if debug:
                console.print(f"[blue]DEBUG: Loading file: {filename}[/blue]")
            try:
                with open(path, 'r', encoding='utf-8-sig') as f:
                    raw = json.load(f)
                    if debug:
                        console.print(f"[blue]DEBUG: Top-level keys: {list(raw.keys()) if isinstance(raw, dict) else type(raw)}[/blue]")
                    meta = raw.get("meta") if isinstance(raw, dict) else None
                    meta_type = (meta or {}).get("type", "") if isinstance(meta, dict) else ""
                    meta_type = str(meta_type or "").lower()
                    # AzureHound bulk export: top-level list or {"data":[...]} of {kind,data}
                    # Important: empty list [] is valid SharpHound data — do not use
                    # `raw.get('data') or ...` (falsy empty list would fall through to raw dict
                    # and invent a synthetic node per empty certtemplates/enterprisecas file).
                    if isinstance(raw, list):
                        data = raw
                    elif isinstance(raw, dict):
                        if "data" in raw:
                            data = raw.get("data")
                        elif "Results" in raw:
                            data = raw.get("Results")
                        elif "objects" in raw:
                            data = raw.get("objects")
                        else:
                            # Legacy SharpHound (pre-CE): {"users":[...], "meta":{"type":"users"}}
                            legacy_keys = (
                                "users", "groups", "computers", "domains", "ous",
                                "gpos", "containers", "sessions", "gpomemberships",
                            )
                            data = None
                            if meta_type and isinstance(raw.get(meta_type), list):
                                data = raw.get(meta_type)
                            else:
                                for lk in legacy_keys:
                                    if isinstance(raw.get(lk), list):
                                        data = raw.get(lk)
                                        if not meta_type:
                                            meta_type = lk
                                        break
                            if data is None:
                                data = raw
                    else:
                        data = []
                    if debug:
                        console.print(f"[blue]DEBUG: data type: {type(data)}, len if list: {len(data) if isinstance(data, list) else 'not list'}[/blue]")
                    if not isinstance(data, list):
                        data = [data] if data and isinstance(data, dict) else []
                    # Legacy sessions.json is edge-only (UserName/ComputerName), not entities
                    if meta_type == "sessions" or (
                        "session" in filename.lower()
                        and data
                        and isinstance(data[0], dict)
                        and ("UserName" in data[0] or "ComputerName" in data[0])
                    ):
                        sess_pending = nodes.setdefault(
                            "__legacy_sessions__",
                            {"_pending_sessions": []},
                        )
                        if not isinstance(sess_pending, dict):
                            sess_pending = {"_pending_sessions": []}
                            nodes["__legacy_sessions__"] = sess_pending
                        pending_list = sess_pending.setdefault("_pending_sessions", [])
                        for item in data:
                            if not isinstance(item, dict):
                                continue
                            user = item.get("UserName") or item.get("userName")
                            computer = item.get("ComputerName") or item.get("computerName")
                            if user and computer:
                                pending_list.append((str(computer), str(user)))
                        if debug:
                            console.print(
                                f"[blue]DEBUG: {filename} → {len(pending_list)} legacy sessions[/blue]"
                            )
                        progress.advance(task)
                        continue
                    added = 0
                    for item in data:
                        if not isinstance(item, dict):
                            continue
                        kind_raw = item.get('kind') or item.get('Kind') or ''
                        kind_l = str(kind_raw).lower()
                        item_lower = {k.lower(): v for k, v in item.items()}
                        # Detect Azure from schema signals only. Free-text scanning
                        # misclassified AD objects whose name or description merely
                        # mentioned "azure"/"microsoft.com".
                        is_azure = (
                            meta_type.startswith("azure")
                            or bool(kind_l.startswith("az"))
                            or any(
                                k in _AZURE_MARKER_KEYS for k in item_lower.keys()
                            )
                            or _has_azure_odata_link(item)
                        )
                        # AzureHound relationship kinds → pending edges (not entity nodes)
                        rel_spec = AZURE_REL_KIND_MAP.get(kind_l)
                        is_rel_kind = bool(rel_spec) or (
                            kind_l.startswith("az")
                            and any(
                                kind_l.endswith(sfx)
                                for sfx in (
                                    "owner", "owners", "member", "members",
                                    "roleassignment", "roleassignments",
                                    "accesspolicy", "accesspolicies",
                                    "useraccessadmin", "contributor",
                                    "adminlogin", "averecontributor",
                                )
                            )
                            and kind_l not in AZURE_ENTITY_KIND_MAP
                        )
                        if is_azure and is_rel_kind:
                            if rel_spec:
                                label, list_key, target_key = rel_spec
                            else:
                                # Generic: infer label from kind suffix
                                if kind_l.endswith("member") or kind_l.endswith("members"):
                                    label, list_key, target_key = "MemberOf", "members", "groupId"
                                elif "owner" in kind_l:
                                    label, list_key, target_key = "Owns", "owners", "id"
                                elif "roleassignment" in kind_l:
                                    label, list_key, target_key = "HasRole", "roleAssignments", "roleDefinitionId"
                                elif "useraccessadmin" in kind_l:
                                    label, list_key, target_key = "UserAccessAdmin", "userAccessAdmins", "id"
                                elif "contributor" in kind_l:
                                    label, list_key, target_key = "Contributor", "contributors", "id"
                                else:
                                    label, list_key, target_key = kind_raw or "Related", "principals", "id"
                            payload = item.get('data') if isinstance(item.get('data'), dict) else item
                            target = (
                                payload.get(target_key)
                                or payload.get('groupId')
                                or payload.get('appId')
                                or payload.get('servicePrincipalId')
                                or payload.get('deviceId')
                                or payload.get('roleDefinitionId')
                                or payload.get('resourceId')
                                or payload.get('vmId')
                                or payload.get('resourceGroupId')
                                or payload.get('subscriptionId')
                                or payload.get('keyVaultId')
                                or payload.get('id')
                            )
                            refs = payload.get(list_key)
                            if refs is None:
                                refs = []
                            if not isinstance(refs, list):
                                refs = [refs] if refs else []
                            for ref in refs:
                                src = _azure_ref_id(ref)
                                if not src:
                                    continue
                                if label == "MemberOf":
                                    if target:
                                        azure_pending_edges.append((src, str(target), label))
                                elif label == "HasRole":
                                    if isinstance(ref, dict) and ref.get('principalId'):
                                        src = str(ref.get('principalId'))
                                    role_id = str(target or (ref.get('roleDefinitionId') if isinstance(ref, dict) else '') or '')
                                    if src and role_id:
                                        azure_pending_edges.append((src, role_id, label))
                                else:
                                    if src and target:
                                        azure_pending_edges.append((src, str(target), label))
                            continue  # do not create a fake entity node for relationship kinds
                        if is_azure:
                            item['IsAzure'] = True
                            # Exact map first (AZUser / azuser); then bare AzureHound kinds (User, Group)
                            obj_type = AZURE_ENTITY_KIND_MAP.get(kind_l)
                            if not obj_type and kind_l.startswith("az"):
                                # az + entity name without substring traps on relationship kinds
                                if kind_l not in AZURE_REL_KIND_MAP:
                                    bare = kind_l[2:]
                                    obj_type = AZURE_ENTITY_KIND_MAP.get("az" + bare)
                                    if not obj_type:
                                        obj_type = f"Azure {kind_raw[2:]}" if len(str(kind_raw)) > 2 else "Unknown Azure"
                            if not obj_type:
                                bare_map = {
                                    "user": "Azure User",
                                    "group": "Azure Group",
                                    "role": "Azure Role",
                                    "application": "Azure Application",
                                    "app": "Azure Application",
                                    "serviceprincipal": "Azure Service Principal",
                                    "device": "Azure Device",
                                    "tenant": "Azure Tenant",
                                    "keyvault": "Azure Key Vault",
                                    "subscription": "Azure Subscription",
                                    "resourcegroup": "Azure Resource Group",
                                    "managementgroup": "Azure Management Group",
                                    "vm": "Azure VM",
                                }
                                obj_type = bare_map.get(kind_l.replace(" ", ""), "Unknown Azure")
                            if obj_type == "Unknown Azure":
                                typ = item.get('type') or item.get('Type')
                                if typ:
                                    obj_type = f"Azure {str(typ).title()}"
                        else:
                            obj_type = _resolve_object_type(meta_type, item, filename)
                        item['ObjectType'] = obj_type
                        # Prefer objectId on flat AzureHound fixture items
                        oid = (
                            item.get('objectId')
                            or item.get('ObjectId')
                            or item.get('objectid')
                            or get_object_id(item)
                        )
                        if oid in nodes and isinstance(nodes[oid], dict):
                            # A later dump that lacks Members/Aces/MemberOf must not
                            # erase relationships from the earlier one.
                            merged_item = merge_collector_nodes(nodes[oid], item)
                            if debug and merged_item is not item:
                                console.print(
                                    f"[yellow]DEBUG: OID collision, merged: {oid}[/yellow]"
                                )
                            nodes[oid] = merged_item
                        else:
                            nodes[oid] = item
                        added += 1
                        if debug and added <= 3:  # Print first 3 items for inspection
                            console.print(f"[blue]DEBUG: Sample item keys: {list(item.keys())}[/blue]")
                            console.print(f"[blue]DEBUG: Sample item type: {obj_type}[/blue]")
                            sample_data = item.get('data') if isinstance(item.get('data'), dict) else {}
                            console.print(f"[blue]DEBUG: Sample item sample data: {dict(list(sample_data.items())[:10])}[/blue]")
                    if debug:
                        console.print(f"[blue]DEBUG: {filename} → {added} objects added[/blue]")
            except Exception as e:
                console.print(f"[yellow]Warning: Failed to parse {filename}: {e}[/yellow]")
                if debug:
                    console.print(f"[red]DEBUG: Full traceback for {filename}:[/red]\n{traceback.format_exc()}")
            progress.advance(task)
    # Stash Azure relationship edges for build_graph (attached as special key)
    if azure_pending_edges:
        nodes["__azure_pending_edges__"] = {
            "ObjectIdentifier": "__azure_pending_edges__",
            "ObjectType": "Meta",
            "IsAzure": True,
            "Properties": {},
            "_pending_edges": azure_pending_edges,
        }
    console.print(f"[green]✓ Loaded {len(nodes)} objects from {len(files)} files[/green]")
    return nodes


def _register_name_map(name_to_oid, name, oid):
    """Map full UPN/name and short SAM; never overwrite short key with a different oid."""
    if name is None or oid is None:
        return
    name_u = str(name).upper()
    name_to_oid[name_u] = oid
    short = name_u.split('@')[0].split('\\')[-1]
    if short and short not in name_to_oid:
        name_to_oid[short] = oid


def _coalesce_result_list(value) -> List[Any]:
    """
    Normalize SharpHound relationship / membership payloads to a flat list.

    Accepts:
      - None → []
      - list of refs → as-is
      - CE wrapper dict: {Results: [...], Collected, FailureReason}
      - single dict ref → [dict]
      - scalar → [scalar]
    """
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        # SharpHound CE collection wrapper
        for key in ("Results", "results", "data", "Data", "Members", "members"):
            if key in value and isinstance(value[key], list):
                return value[key]
        # Single principal ref object
        if any(
            k in value
            for k in (
                "ObjectIdentifier",
                "objectid",
                "ObjectId",
                "MemberName",
                "Name",
                "name",
                "id",
            )
        ):
            return [value]
        return []
    return [value]


def _ref_object_id(ref) -> Optional[str]:
    """Extract principal/object id from a membership or relationship ref."""
    if ref is None:
        return None
    if isinstance(ref, dict):
        for key in (
            "ObjectIdentifier",
            "objectid",
            "ObjectId",
            "id",
            "MemberName",
            "memberName",
            "Name",
            "name",
            "PrincipalSID",
            "principalsid",
        ):
            val = ref.get(key)
            if val:
                return str(val)
        return None
    return str(ref)


def _ref_object_type(ref, default: str = "Unknown") -> str:
    if not isinstance(ref, dict):
        return default
    return (
        _normalize_object_type(
            ref.get("ObjectType")
            or ref.get("objectType")
            or ref.get("MemberType")
            or ref.get("memberType")
            or ref.get("Type")
            or ref.get("type")
        )
        or default
    )


def _ensure_graph_node(G, nodes, name_to_oid, oid, name=None, typ='Unknown', props=None, is_azure=False):
    if oid is None:
        return
    if oid not in G.nodes:
        G.add_node(
            oid,
            name=str(name if name is not None else oid),
            type=typ or 'Unknown',
            props=props if isinstance(props, dict) else {},
            is_azure=bool(is_azure),
        )
        if oid not in nodes:
            _register_name_map(name_to_oid, name if name is not None else oid, oid)
    elif name and (not G.nodes[oid].get('name') or G.nodes[oid].get('name') == oid):
        G.nodes[oid]['name'] = str(name)


def _edge_label_exists(G, u, v, label) -> bool:
    if not G.has_edge(u, v):
        return False
    want = (label or '').lower()
    for data in G.get_edge_data(u, v).values():
        if (data.get('label') or '').lower() == want:
            return True
    return False


def _copy_principal_edges(G, src, dst) -> None:
    """Copy edges from a SID placeholder onto the named principal."""
    for _, v, ed in list(G.out_edges(src, data=True)):
        if v == dst:
            continue
        label = (ed or {}).get("label")
        if label:
            _add_unique_edge(G, dst, v, label)
    for u, _, ed in list(G.in_edges(src, data=True)):
        if u == dst:
            continue
        label = (ed or {}).get("label")
        if label:
            _add_unique_edge(G, u, dst, label)


def link_sid_only_principals(G) -> int:
    """Attach SID-only / foreign-principal nodes to the named object with the same SID.

    Cross-domain collections often keep the foreign SID as its own node while the
    real user lives under that SID in the other domain. MemberOf on the SID node
    is copied onto the named principal so the path is not dropped.
    """
    named = {}
    for oid, d in G.nodes(data=True):
        name = d.get("name") or ""
        sam = _prop_str_ci(d.get("props") or {}, "samaccountname")
        if (not name or _looks_like_sid(name)) and (not sam or _looks_like_sid(sam)):
            continue
        keys = []
        if _looks_like_sid(str(oid)):
            keys.append(str(oid).upper())
        for key in ("objectid", "objectidentifier"):
            val = _prop_str_ci(d.get("props") or {}, key)
            if val and _looks_like_sid(val):
                keys.append(val.upper())
        for key in keys:
            named.setdefault(key, oid)
    linked = 0
    for oid, d in list(G.nodes(data=True)):
        if oid not in G:
            continue
        name = d.get("name") or ""
        sam = _prop_str_ci(d.get("props") or {}, "samaccountname")
        if name and not _looks_like_sid(name):
            continue
        if sam and not _looks_like_sid(sam):
            continue
        keys = []
        if _looks_like_sid(str(oid)):
            keys.append(str(oid).upper())
        if _looks_like_sid(name):
            keys.append(name.upper())
        real = None
        for key in keys:
            cand = named.get(key)
            if cand and cand != oid and cand in G:
                real = cand
                break
        if not real:
            continue
        _copy_principal_edges(G, oid, real)
        G.nodes[oid]["name"] = G.nodes[real].get("name") or name
        G.nodes[oid]["type"] = G.nodes[real].get("type") or d.get("type")
        props = dict(d.get("props") or {})
        props["resolvedfrom"] = keys[0]
        G.nodes[oid]["props"] = props
        G.nodes[oid]["resolved_oid"] = real
        linked += 1
    if linked and hasattr(G, "graph"):
        G.graph.pop("_bb_domain_sids", None)
    return linked


def _add_unique_edge(G, u, v, label, **attrs):
    """Add edge only if no multi-edge with the same label already exists."""
    if u is None or v is None or not label:
        return False
    if _edge_label_exists(G, u, v, label):
        return False
    G.add_edge(u, v, label=label, **attrs)
    return True


def _sid_suffix(oid: str) -> str:
    """Normalize SID / domain-prefixed SID to a comparable tail (e.g. S-1-5-11)."""
    s = str(oid or "")
    # DOMAIN-S-1-5-11 or plain S-1-5-11
    idx = s.upper().find("S-1-")
    if idx >= 0:
        return s[idx:].upper()
    return s.upper()


def _node_domain_key(d: dict) -> str:
    props = d.get("props") or {}
    dom = (
        props.get("domain")
        or props.get("Domain")
        or props.get("domainsid")
        or ""
    )
    if not dom:
        name = d.get("name") or ""
        if "@" in name:
            dom = name.rsplit("@", 1)[-1]
        elif name.count(".") >= 1 and not name.upper().startswith("S-1-"):
            # computer FQDN-style DOMAIN.LOCAL
            parts = name.split(".", 1)
            if len(parts) == 2 and parts[1]:
                dom = parts[1]
    return str(dom).upper().strip()


def add_well_known_group_memberships(G) -> int:
    """Synthesize BloodHound-style well-known MemberOf edges missing from SharpHound JSON.

    SharpHound does not emit Domain Users → Authenticated Users → Everyone (etc.).
    BloodHound CE adds these at ingest so every Domain User inherits ACLs granted
    to AUTHENTICATED USERS / EVERYONE. Without them, compromise dossiers and path
    finding under-report (e.g. GenericWrite on GPOs held by Authenticated Users).
    """
    # domain_key -> role -> oid
    by_domain: Dict[str, Dict[str, str]] = defaultdict(dict)
    global_roles: Dict[str, List[str]] = defaultdict(list)

    for oid, d in G.nodes(data=True):
        if d.get("is_azure"):
            continue
        typ = str(d.get("type") or "").lower()
        if typ not in ("group", "unknown", ""):
            continue
        name = (d.get("name") or "").upper()
        sid = _sid_suffix(oid)
        dom = _node_domain_key(d) or "_GLOBAL_"
        role = None
        if sid.endswith("-513") or name.startswith("DOMAIN USERS@") or name == "DOMAIN USERS":
            role = "domain_users"
        elif sid.endswith("-515") or name.startswith("DOMAIN COMPUTERS@"):
            role = "domain_computers"
        elif sid.endswith("-516") or name.startswith("DOMAIN CONTROLLERS@"):
            role = "domain_controllers"
        elif sid == "S-1-5-11" or "AUTHENTICATED USERS" in name:
            role = "authenticated_users"
        elif sid == "S-1-1-0" or name.startswith("EVERYONE@"):
            role = "everyone"
        elif sid == "S-1-5-32-545" or (
            (name.startswith("USERS@") or name == "USERS") and "DOMAIN USERS" not in name
        ):
            role = "builtin_users"
        if not role:
            continue
        if role in ("authenticated_users", "everyone", "builtin_users"):
            global_roles[role].append(oid)
        by_domain[dom][role] = oid

    added = 0

    def _pick(role: str, dom: str, roles: dict) -> Optional[str]:
        if roles.get(role):
            return roles[role]
        cands = global_roles.get(role) or []
        if not cands:
            return None
        dom_compact = dom.replace(".", "")
        for cand in cands:
            cname = (G.nodes[cand].get("name") or "").upper()
            coid = str(cand).upper().replace(".", "")
            if dom != "_GLOBAL_" and (dom in cname or dom_compact in coid):
                return cand
        return cands[0] if len(cands) == 1 else None

    def _link(src, dst) -> None:
        nonlocal added
        if src and dst and src in G and dst in G:
            if _add_unique_edge(G, src, dst, "MemberOf"):
                added += 1

    for dom, roles in by_domain.items():
        if dom == "_GLOBAL_" and not any(
            r in roles for r in ("domain_users", "domain_computers", "domain_controllers")
        ):
            # Only link pure well-known globals when no domain-scoped groups keyed here
            au = roles.get("authenticated_users")
            ev = roles.get("everyone")
            _link(au, ev)
            continue
        du = roles.get("domain_users")
        dc = roles.get("domain_computers")
        dctrl = roles.get("domain_controllers")
        au = _pick("authenticated_users", dom, roles)
        ev = _pick("everyone", dom, roles)
        bu = _pick("builtin_users", dom, roles)

        # BloodHound CE well-known nesting
        _link(du, au)
        _link(dc, au)
        _link(dctrl, au)
        _link(au, ev)
        _link(du, bu)
        _link(au, bu)

    return added


def build_graph(nodes, db_path=None, debug=False):
    G = nx.MultiDiGraph()
    name_to_oid = {}
    relationship_edges = []
    placeholder_counter = 0
    if debug:
        console.print(f"[blue]DEBUG: Starting graph build with {len(nodes)} raw nodes[/blue]")
    azure_pending = []
    meta_pending = nodes.pop("__azure_pending_edges__", None)
    if isinstance(meta_pending, dict):
        azure_pending = list(meta_pending.get("_pending_edges") or [])

    legacy_sessions = []
    meta_sess = nodes.pop("__legacy_sessions__", None)
    if isinstance(meta_sess, dict):
        legacy_sessions = list(meta_sess.get("_pending_sessions") or [])

    with tqdm(total=len(nodes), desc="Building graph", unit="node") as pbar:
        for oid, node in nodes.items():
            if oid in ("__azure_pending_edges__", "__legacy_sessions__"):
                pbar.update(1)
                continue
            is_azure = node.get('IsAzure', False)
            # SharpHound: Properties / properties; Azure: data
            props = _extract_node_props(node, is_azure=is_azure)
            if not isinstance(props, dict):
                props = {}
            name = (
                props.get('name') or props.get('Name') or props.get('displayName')
                or node.get('name') or node.get('Name') or oid
            )
            # Prefer non-Unknown types: ObjectType may be "Unknown" when meta was
            # missing, which is truthy and previously blocked props.type fallback.
            obj_type = (
                _normalize_object_type(node.get('ObjectType'))
                or _normalize_object_type(node.get('Type'))
                or _normalize_object_type(props.get('type') or props.get('Type'))
                or 'Unknown'
            )
            if not oid.startswith('rel_'):
                collections = node.get("_collections") or []
                if collections and isinstance(props, dict):
                    props = dict(props)
                    props["_collections"] = list(collections)
                G.add_node(oid, name=name, type=obj_type, props=props, is_azure=is_azure)
                _register_name_map(name_to_oid, name, oid)
            # Check for standalone relationships (various formats)
            if 'start' in node and 'end' in node and 'label' in node:
                relationship_edges.append((node['start'], node['end'], node['label']))
            elif 'from' in node and 'to' in node and 'relationship' in node:
                relationship_edges.append((node['from'], node['to'], node['relationship']))
            elif 'source' in node and 'target' in node and ('type' in node or 'label' in node):
                relationship_edges.append((node['source'], node['target'], node.get('type') or node.get('label')))
            # AD relationships (case-insensitive for Azure too)
            # AllowedToAct is inverted vs other list fields: SharpHound puts the
            # *resource* (computer) as the object and lists principals who may act
            # on it. BloodHound path direction is principal → AllowedToAct → resource.
            ad_rels = ['MemberOf', 'AdminTo', 'HasSession', 'AllowedToAct', 'HasSIDHistory']
            for key in ad_rels:
                rels = None
                for nk in node.keys():
                    if nk.lower() == key.lower():
                        rels = node[nk]
                        break
                if rels is None:
                    continue
                rels = _coalesce_result_list(rels)
                for rel in rels:
                    target = _ref_object_id(rel)
                    if not target:
                        continue
                    rel_type = _ref_object_type(rel, default='Unknown')
                    # Resolve name→SID when legacy/display names used
                    target_res = name_to_oid.get(str(target).upper()) or str(target)
                    _ensure_graph_node(
                        G, nodes, name_to_oid, target_res,
                        name=str(target), typ=rel_type,
                    )
                    if key.lower() == 'allowedtoact':
                        # principal (listed) → AllowedToAct → resource (this node)
                        _add_unique_edge(G, target_res, oid, key)
                    else:
                        _add_unique_edge(G, oid, target_res, key)
            # SharpHound CE stores group membership on groups as Members
            # (not MemberOf on users). Emit member → MemberOf → group edges.
            # Also accept CE wrapper {Results:[...]} and legacy MemberName refs.
            members = None
            for nk in node.keys():
                if nk.lower() == 'members':
                    members = node[nk]
                    break
            if members is not None:
                for rel in _coalesce_result_list(members):
                    member_id = _ref_object_id(rel)
                    member_type = _ref_object_type(rel, default='Unknown')
                    if member_id:
                        mid_s = str(member_id)
                        resolved = name_to_oid.get(mid_s.upper()) or mid_s
                        _ensure_graph_node(
                            G, nodes, name_to_oid, resolved,
                            name=mid_s, typ=member_type,
                        )
                        _add_unique_edge(G, resolved, oid, 'MemberOf')
            # PrimaryGroupSID is often not listed in group Members; still a MemberOf edge
            primary_group = None
            for nk in node.keys():
                if nk.lower() in ('primarygroupsid', 'primarygroup'):
                    primary_group = node[nk]
                    break
            if not primary_group and isinstance(props, dict):
                primary_group = (
                    props.get('primarygroupsid')
                    or props.get('PrimaryGroupSID')
                    or props.get('primaryGroupSID')
                )
            if primary_group:
                pg_s = str(primary_group)
                pg_id = name_to_oid.get(pg_s.upper()) or pg_s
                _ensure_graph_node(
                    G, nodes, name_to_oid, pg_id,
                    name=pg_s, typ='Group',
                )
                _add_unique_edge(G, oid, pg_id, 'MemberOf')
            # SharpHound CE nested session collections:
            # {Results: [{UserSID, ComputerSID}], Collected, FailureReason}
            # BloodHound edge: Computer -HasSession-> User (dedupe across collections)
            session_users = set()
            for session_key in ('Sessions', 'PrivilegedSessions', 'RegistrySessions'):
                block = None
                for nk in node.keys():
                    if nk.lower() == session_key.lower():
                        block = node[nk]
                        break
                if block is None:
                    continue
                results = []
                if isinstance(block, dict):
                    results = block.get('Results') or block.get('results') or []
                elif isinstance(block, list):
                    results = block
                for entry in results:
                    if not isinstance(entry, dict):
                        continue
                    user_sid = (
                        entry.get('UserSID')
                        or entry.get('ObjectIdentifier')
                        or entry.get('objectid')
                    )
                    if user_sid:
                        session_users.add(user_sid)
            for user_sid in session_users:
                _ensure_graph_node(
                    G, nodes, name_to_oid, user_sid,
                    name=str(user_sid), typ='User',
                )
                _add_unique_edge(G, oid, user_sid, 'HasSession')
            # SharpHound CE LocalGroups: list of local groups with Results members.
            # Map well-known RIDs to BloodHound-style edges (principal → right → computer).
            local_groups = None
            for nk in node.keys():
                if nk.lower() == 'localgroups':
                    local_groups = node[nk]
                    break
            if isinstance(local_groups, list):
                for lg in local_groups:
                    if not isinstance(lg, dict):
                        continue
                    group_sid = str(lg.get('ObjectIdentifier') or lg.get('objectid') or '')
                    group_name = str(lg.get('Name') or lg.get('name') or '').lower()
                    rid = group_sid.rsplit('-', 1)[-1] if group_sid else ''
                    label = None
                    if rid == '544' or 'administrator' in group_name:
                        label = 'LocalAdmin'
                    elif rid == '555' or 'remote desktop' in group_name:
                        label = 'CanRDP'
                    elif rid == '562' or 'distributed com' in group_name:
                        label = 'ExecuteDCOM'
                    if not label:
                        continue
                    members = lg.get('Results') or lg.get('results') or []
                    if not isinstance(members, list):
                        members = [members] if members else []
                    for member in members:
                        mid = None
                        mid_type = 'Unknown'
                        if isinstance(member, dict):
                            mid = (
                                member.get('ObjectIdentifier')
                                or member.get('objectid')
                                or member.get('ObjectId')
                                or member.get('id')
                                or member.get('Name')
                                or member.get('name')
                            )
                            mid_type = (
                                _normalize_object_type(
                                    member.get('ObjectType')
                                    or member.get('objectType')
                                    or member.get('Type')
                                )
                                or 'Unknown'
                            )
                        else:
                            mid = member
                        if mid:
                            mid_s = str(mid)
                            mid_res = name_to_oid.get(mid_s.upper()) or mid_s
                            _ensure_graph_node(
                                G, nodes, name_to_oid, mid_res,
                                name=mid_s, typ=mid_type,
                            )
                            _add_unique_edge(G, mid_res, oid, label)
            # Legacy SharpHound: LocalAdmins / RemoteDesktopUsers / DcomUsers as name lists
            for leg_key, leg_label in (
                ('LocalAdmins', 'LocalAdmin'),
                ('RemoteDesktopUsers', 'CanRDP'),
                ('DcomUsers', 'ExecuteDCOM'),
            ):
                leg = None
                for nk in node.keys():
                    if nk.lower() == leg_key.lower():
                        leg = node[nk]
                        break
                if not isinstance(leg, list):
                    continue
                for member in leg:
                    mid = None
                    mid_type = 'Unknown'
                    if isinstance(member, dict):
                        mid = (
                            member.get('ObjectIdentifier')
                            or member.get('Name')
                            or member.get('name')
                        )
                        mid_type = (
                            _normalize_object_type(
                                member.get('ObjectType')
                                or member.get('Type')
                                or member.get('type')
                            )
                            or 'Unknown'
                        )
                    else:
                        mid = member
                    if not mid:
                        continue
                    mid_s = str(mid)
                    mid_res = name_to_oid.get(mid_s.upper()) or mid_s
                    _ensure_graph_node(
                        G, nodes, name_to_oid, mid_res,
                        name=mid_s, typ=mid_type,
                    )
                    _add_unique_edge(G, mid_res, oid, leg_label)
            # ACLs (case-insensitive key; tolerate null / non-dict entries)
            aces = None
            for nk in node.keys():
                if nk.lower() == 'aces':
                    aces = node[nk]
                    break
            if aces is None:
                aces = []
            if not isinstance(aces, list):
                aces = [aces] if aces else []
            for ace in aces:
                if not isinstance(ace, dict):
                    continue
                principal = (
                    ace.get('PrincipalSID')
                    or ace.get('PrincipalObjectIdentifier')
                    or ace.get('principalsid')
                )
                principal_name = (
                    ace.get('PrincipalName')
                    or ace.get('principalName')
                    or ace.get('Principal')
                )
                right = ace.get('RightName') or ace.get('rightName') or ace.get('Right')
                # Legacy SharpHound: RightName=ExtendedRight + AceType=GetChanges/GetChangesAll
                ace_type = (
                    ace.get('AceType')
                    or ace.get('aceType')
                    or ace.get('RightGuid')
                    or ""
                )
                if right and str(right).lower() in (
                    'extendedright', 'extendedrights', 'allextendedrights'
                ) and ace_type:
                    at = str(ace_type).strip()
                    if at and at.lower() not in ('all', ''):
                        right = at  # GetChanges / GetChangesAll / etc.
                if not principal and principal_name:
                    pn = str(principal_name)
                    principal = name_to_oid.get(pn.upper()) or pn
                if principal and right:
                    ptype = (
                        _normalize_object_type(
                            ace.get('PrincipalType') or ace.get('principalType')
                        )
                        or 'Unknown'
                    )
                    pname = str(principal_name or principal)
                    # Prefer already-registered SID for this display name
                    if principal_name:
                        mapped = name_to_oid.get(str(principal_name).upper())
                        if mapped:
                            principal = mapped
                    _ensure_graph_node(
                        G, nodes, name_to_oid, principal,
                        name=pname, typ=ptype,
                    )
                    _add_unique_edge(G, principal, oid, right)
            # GPO Links on domains/OUs: container -GPLink→ GPO (BloodHound direction)
            links = None
            for nk in node.keys():
                if nk.lower() == 'links':
                    links = node[nk]
                    break
            if isinstance(links, list):
                for link in links:
                    if not isinstance(link, dict):
                        continue
                    gpo_guid = (
                        link.get('GUID')
                        or link.get('Guid')
                        or link.get('ObjectIdentifier')
                        or link.get('objectid')
                    )
                    if not gpo_guid:
                        continue
                    _ensure_graph_node(
                        G, nodes, name_to_oid, gpo_guid,
                        name=str(gpo_guid), typ='GPO',
                    )
                    enforced = link.get('IsEnforced')
                    if enforced is None:
                        enforced = link.get('isEnforced')
                    _add_unique_edge(
                        G, oid, gpo_guid, 'GPLink',
                        is_enforced=bool(enforced) if enforced is not None else None,
                    )
            # Containment: ContainedBy {ObjectIdentifier} → parent -Contains→ child
            contained_by = None
            for nk in node.keys():
                if nk.lower() == 'containedby':
                    contained_by = node[nk]
                    break
            if isinstance(contained_by, dict):
                parent_id = (
                    contained_by.get('ObjectIdentifier')
                    or contained_by.get('objectid')
                    or contained_by.get('ObjectId')
                )
                if parent_id:
                    parent_type = (
                        _normalize_object_type(
                            contained_by.get('ObjectType') or contained_by.get('objectType')
                        )
                        or 'Unknown'
                    )
                    _ensure_graph_node(
                        G, nodes, name_to_oid, parent_id,
                        name=str(parent_id), typ=parent_type,
                    )
                    _add_unique_edge(G, parent_id, oid, 'Contains')
            # Azure relationships (case-insensitive). Skip MemberOf — already handled in ad_rels.
            azure_rels = [
                'HasRole', 'Owns', 'CanRead', 'CanWrite', 'CanDelete', 'Execute',
                'AddMembers', 'ResetPassword', 'AddSecret', 'AddCertificate', 'AddOwner',
                'GetChanges', 'GetChangesAll', 'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner',
            ]
            for key in azure_rels:
                rels = None
                for nk in node.keys():
                    if nk.lower() == key.lower():
                        rels = node[nk]
                        break
                if rels is None:
                    continue
                if not isinstance(rels, list):
                    rels = [rels] if rels else []
                for rel in rels:
                    target = (rel.get('ObjectIdentifier') or rel.get('id')) if isinstance(rel, dict) else rel
                    if not target:
                        continue
                    _ensure_graph_node(
                        G, nodes, name_to_oid, target,
                        name=str(target), typ='Unknown', is_azure=True,
                    )
                    _add_unique_edge(G, oid, target, key)
            # Handle Azure 'Relationships' property if present
            if is_azure:
                rels_prop = None
                for nk in node.keys():
                    if nk.lower() == 'relationships':
                        rels_prop = node[nk]
                        break
                if rels_prop and isinstance(rels_prop, list):
                    for rel in rels_prop:
                        if isinstance(rel, dict):
                            rel_type = rel.get('RelationshipType') or rel.get('relationshipType') or rel.get('type')
                            target = rel.get('TargetObjectId') or rel.get('targetObjectId') or rel.get('target')
                            if rel_type and target:
                                _ensure_graph_node(
                                    G, nodes, name_to_oid, target,
                                    name=str(target), typ='Unknown', is_azure=True,
                                )
                                _add_unique_edge(G, oid, target, rel_type)
            # SharpHound domain Trusts[] → TrustedDomain edges for trust abuse detection
            if str(obj_type).lower() == 'domain' or (isinstance(props, dict) and props.get('domain') and 'Trusts' in node):
                trusts = None
                for nk in node.keys():
                    if nk.lower() == 'trusts':
                        trusts = node[nk]
                        break
                if isinstance(trusts, list):
                    for t in trusts:
                        if not isinstance(t, dict):
                            continue
                        t_sid = t.get('TargetDomainSid') or t.get('targetDomainSid')
                        t_name = (
                            t.get('TargetDomainName')
                            or t.get('targetDomainName')
                            or t.get('TargetName')  # legacy SharpHound
                            or t.get('targetName')
                            or t_sid
                        )
                        direction = t.get('TrustDirection') or t.get('trustDirection') or 'Unknown'
                        ttype = t.get('TrustType') or t.get('trustType') or ''
                        sid_filtering = t.get('SidFilteringEnabled')
                        if sid_filtering is None:
                            sid_filtering = t.get('sidFilteringEnabled')
                        target_oid = None
                        if t_sid and t_sid in G.nodes:
                            target_oid = t_sid
                        elif t_sid and t_sid in nodes:
                            target_oid = t_sid
                            if target_oid not in G.nodes:
                                G.add_node(
                                    target_oid,
                                    name=str(t_name),
                                    type='Domain',
                                    props={'name': t_name, 'domainsid': t_sid},
                                    is_azure=False,
                                )
                        else:
                            # Placeholder domain node by name/sid
                            target_oid = t_sid or f"trust-{t_name}"
                            if target_oid not in G.nodes:
                                G.add_node(
                                    target_oid,
                                    name=str(t_name),
                                    type='Domain',
                                    props={'name': t_name, 'domainsid': t_sid},
                                    is_azure=False,
                                )
                        label = f"TrustedDomain:{direction}"
                        if ttype:
                            label = f"{label}:{ttype}"
                        _add_unique_edge(G, oid, target_oid, label, sid_filtering=sid_filtering)
                        dir_l = str(direction).lower()
                        if dir_l in ('bidirectional', 'both', '2', 'inbound,outbound'):
                            _add_unique_edge(
                                G, target_oid, oid, label, sid_filtering=sid_filtering,
                            )
            # SID History property list → HasSIDHistory edges when not already present
            raw_sidhist = None
            if isinstance(props, dict):
                raw_sidhist = (
                    props.get('sidhistory')
                    or props.get('SidHistory')
                    or props.get('sidHistory')
                )
            if raw_sidhist:
                if not isinstance(raw_sidhist, list):
                    raw_sidhist = [raw_sidhist]
                for sh in raw_sidhist:
                    sid_val = sh.get('ObjectIdentifier') if isinstance(sh, dict) else sh
                    if not sid_val:
                        continue
                    _ensure_graph_node(
                        G, nodes, name_to_oid, sid_val,
                        name=str(sid_val), typ='Unknown',
                    )
                    _add_unique_edge(G, oid, sid_val, 'HasSIDHistory')
            pbar.update(1)
    if debug:
        console.print(f"[blue]DEBUG: Main graph build complete - {G.number_of_nodes()} nodes, {G.number_of_edges()} edges[/blue]")
    # AzureHound relationship-kind edges collected during load
    azure_edges_added = 0
    for src, dst, label in azure_pending:
        if not src or not dst or not label:
            continue
        _ensure_graph_node(G, nodes, name_to_oid, src, name=str(src), typ='Unknown', is_azure=True)
        _ensure_graph_node(G, nodes, name_to_oid, dst, name=str(dst), typ='Unknown', is_azure=True)
        if _add_unique_edge(G, src, dst, label):
            azure_edges_added += 1
    if azure_edges_added:
        console.print(f"[green]Added {azure_edges_added} AzureHound relationship edges[/green]")
    # Legacy sessions.json: Computer -HasSession→ User (by display name)
    sess_added = 0
    for computer_name, user_name in legacy_sessions:
        c_oid = name_to_oid.get(str(computer_name).upper()) or str(computer_name)
        u_oid = name_to_oid.get(str(user_name).upper()) or str(user_name)
        _ensure_graph_node(
            G, nodes, name_to_oid, c_oid, name=str(computer_name), typ="Computer"
        )
        _ensure_graph_node(
            G, nodes, name_to_oid, u_oid, name=str(user_name), typ="User"
        )
        if _add_unique_edge(G, c_oid, u_oid, "HasSession"):
            sess_added += 1
    if sess_added:
        console.print(f"[green]Added {sess_added} legacy session edges[/green]")
    console.print("[cyan]Processing standalone relationships...[/cyan]")
    added = 0
    placeholders_added = 0
    for start, end, label in relationship_edges:
        start = str(start) if start is not None else ""
        end = str(end) if end is not None else ""
        if not start or not end:
            continue
        start_u = start.upper()
        end_u = end.upper()
        start_norm = start_u.split('@')[0].split('\\')[-1]
        end_norm = end_u.split('@')[0].split('\\')[-1]
        start_oid = None
        if start in G.nodes:
            start_oid = start
        elif start_u in name_to_oid:
            start_oid = name_to_oid[start_u]
        elif start_norm in name_to_oid:
            start_oid = name_to_oid[start_norm]
        else:
            start_oid = f"placeholder_{placeholder_counter}"
            placeholder_counter += 1
            G.add_node(start_oid, name=start, type='Unknown', props={}, is_azure=False)
            _register_name_map(name_to_oid, start, start_oid)
            placeholders_added += 1
        end_oid = None
        if end in G.nodes:
            end_oid = end
        elif end_u in name_to_oid:
            end_oid = name_to_oid[end_u]
        elif end_norm in name_to_oid:
            end_oid = name_to_oid[end_norm]
        else:
            end_oid = f"placeholder_{placeholder_counter}"
            placeholder_counter += 1
            G.add_node(end_oid, name=end, type='Unknown', props={}, is_azure=False)
            _register_name_map(name_to_oid, end, end_oid)
            placeholders_added += 1
        if start_oid and end_oid:
            if _add_unique_edge(G, start_oid, end_oid, label):
                added += 1
    console.print(f"[green]Added {added} relationship edges ({placeholders_added} placeholder nodes created)[/green]")
    wk = add_well_known_group_memberships(G)
    if wk:
        console.print(f"[green]Added {wk} well-known group MemberOf edges (Auth Users / Everyone / …)[/green]")
    linked = link_sid_only_principals(G)
    if linked:
        console.print(f"[green]Linked {linked} SID-only principal(s) to named objects[/green]")
    console.print(f"[green]✓ Graph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges[/green]")
    if debug:
        console.print(f"[blue]DEBUG: Final graph stats - Nodes: {G.number_of_nodes()} | Edges: {G.number_of_edges()}[/blue]")
    if db_path:
        save_graph_to_db(G, db_path)
    return G, name_to_oid

# Bump when build_graph edge/node semantics change so auto-cache invalidates.
GRAPH_CACHE_SCHEMA_VERSION = 2


def default_graph_cache_dir() -> Path:
    """User cache dir for automatic graph SQLite snapshots."""
    env = os.environ.get("BLOODBASH_CACHE_DIR") or os.environ.get("XDG_CACHE_HOME")
    if env:
        base = Path(env).expanduser()
        # BLOODBASH_CACHE_DIR is the bloodbash root; XDG_CACHE_HOME needs a subdir
        if os.environ.get("BLOODBASH_CACHE_DIR"):
            return base
        return base / "bloodbash"
    return Path.home() / ".cache" / "bloodbash"


def _normalize_source_paths(paths: Sequence[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        if not p:
            continue
        try:
            out.append(str(Path(p).expanduser().resolve()))
        except OSError:
            out.append(str(Path(p).expanduser()))
    return out


def collect_collection_file_records(paths: Sequence[str]) -> List[Tuple[str, int, int]]:
    """
    Stable (path, size, mtime_ns) records for fingerprinting.

    Matches ingest: zip as a whole; directories contribute top-level ``*.json`` only
    (same as load_json_dir). Missing paths are recorded so fingerprint changes.
    """
    records: List[Tuple[str, int, int]] = []
    for raw in _normalize_source_paths(paths):
        p = Path(raw)
        if p.is_file() and p.suffix.lower() == ".zip":
            try:
                st = p.stat()
                records.append((str(p), int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))))
            except OSError:
                records.append((str(p), -1, -1))
            continue
        if p.is_dir():
            try:
                names = sorted(
                    f for f in os.listdir(p) if f.lower().endswith(".json")
                )
            except OSError:
                records.append((str(p) + os.sep, -1, -1))
                continue
            # Nested collector trees are ingested too, so they must invalidate cache
            nested = _collector_json_relpaths(p)
            if not names and not nested:
                records.append((str(p) + os.sep, 0, 0))
            for name in dict.fromkeys(list(names) + nested):
                fp = p / name
                try:
                    st = fp.stat()
                    records.append(
                        (
                            str(fp),
                            int(st.st_size),
                            int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))),
                        )
                    )
                except OSError:
                    records.append((str(fp), -1, -1))
            continue
        records.append((str(p), -1, -1))
    records.sort(key=lambda r: r[0])
    return records


def compute_collection_fingerprint(
    paths: Sequence[str],
    *,
    schema_version: int = GRAPH_CACHE_SCHEMA_VERSION,
    app_version: Optional[str] = None,
) -> str:
    """
    SHA-256 fingerprint of collection inputs + graph schema version.

    Includes app version so releases that change ingest still invalidate caches
    even if schema constant was not bumped.
    """
    app_v = app_version if app_version is not None else __version__
    payload = {
        "schema": int(schema_version),
        "app": str(app_v),
        "files": [
            {"path": path, "size": size, "mtime_ns": mtime}
            for path, size, mtime in collect_collection_file_records(paths)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def auto_graph_cache_path(
    fingerprint: str,
    cache_dir: Optional[os.PathLike] = None,
) -> Path:
    """Deterministic SQLite path under the cache directory for a fingerprint."""
    base = Path(cache_dir) if cache_dir is not None else default_graph_cache_dir()
    short = (fingerprint or "unknown")[:16]
    return base / f"graph-{short}.db"


def _ensure_graph_cache_meta_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT
        )
        """
    )


def write_graph_cache_meta(db_path: str, meta: Dict[str, Any]) -> None:
    """Upsert key/value metadata into a graph SQLite DB."""
    conn = sqlite3.connect(db_path)
    try:
        _ensure_graph_cache_meta_table(conn)
        for key, value in meta.items():
            if value is None:
                continue
            if isinstance(value, (dict, list)):
                stored = json.dumps(value, sort_keys=True, separators=(",", ":"))
            else:
                stored = str(value)
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                (str(key), stored),
            )
        conn.commit()
    finally:
        conn.close()


def read_graph_cache_meta(db_path: str) -> Dict[str, str]:
    """Return meta key→value strings; empty if table missing or unreadable."""
    if not db_path or not os.path.isfile(db_path):
        return {}
    try:
        conn = sqlite3.connect(db_path)
        try:
            _ensure_graph_cache_meta_table(conn)
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
            return {str(k): ("" if v is None else str(v)) for k, v in rows}
        finally:
            conn.close()
    except sqlite3.Error:
        return {}


def graph_cache_is_valid(
    db_path: str,
    expected_fingerprint: Optional[str],
    *,
    require_fingerprint: bool = True,
) -> bool:
    """
    True when DB exists and matches expected fingerprint / schema.

    Legacy DBs (no meta table / no fingerprint) are invalid when
    require_fingerprint is True so stale explicit --db files are rebuilt
    against current inputs. When require_fingerprint is False (db-only reopen
    with no usable sources), any readable graph DB is accepted.
    """
    if not db_path or not os.path.isfile(db_path):
        return False
    try:
        conn = sqlite3.connect(db_path)
        try:
            n = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='nodes'"
            ).fetchone()
            if not n:
                return False
        finally:
            conn.close()
    except sqlite3.Error:
        return False
    meta = read_graph_cache_meta(db_path)
    if not require_fingerprint:
        return True
    if not expected_fingerprint:
        return False
    if meta.get("fingerprint") != expected_fingerprint:
        return False
    try:
        schema = int(meta.get("schema_version") or -1)
    except (TypeError, ValueError):
        schema = -1
    if schema != GRAPH_CACHE_SCHEMA_VERSION:
        return False
    return True


def save_graph_to_db(G, db_path, meta: Optional[Dict[str, Any]] = None):
    """
    Persist graph snapshot to SQLite.

    Optional ``meta`` is stored in a ``meta`` table (fingerprint, sources, …)
    so automatic caches can validate reuse.
    """
    parent = os.path.dirname(os.path.abspath(db_path)) or "."
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS nodes (oid TEXT PRIMARY KEY, name TEXT, type TEXT, props TEXT, is_azure INTEGER)''')
    c.execute('''CREATE TABLE IF NOT EXISTS edges (start_oid TEXT, end_oid TEXT, label TEXT, attrs TEXT)''')
    _ensure_graph_cache_meta_table(conn)
    # Replace full snapshot: nodes upsert, edges must be cleared or they accumulate
    # on every re-save (no unique constraint on edges).
    # Migrate older DBs that only had (start, end, label)
    c.execute("PRAGMA table_info(edges)")
    edge_cols = {row[1] for row in c.fetchall()}
    if "attrs" not in edge_cols:
        c.execute("ALTER TABLE edges ADD COLUMN attrs TEXT")
    c.execute('DELETE FROM edges')
    c.execute('DELETE FROM nodes')
    for n, d in G.nodes(data=True):
        c.execute(
            "INSERT INTO nodes VALUES (?, ?, ?, ?, ?)",
            (
                n,
                d.get('name', n),
                d.get('type', 'Unknown'),
                json.dumps(d.get('props') if d.get('props') is not None else {}),
                int(d.get('is_azure', False)),
            ),
        )
    for u, v, d in G.edges(data=True):
        label = d.get('label', '')
        extra = {k: val for k, val in d.items() if k != 'label'}
        c.execute(
            "INSERT INTO edges VALUES (?, ?, ?, ?)",
            (u, v, label, json.dumps(extra) if extra else None),
        )
    conn.commit()
    conn.close()
    if meta:
        write_graph_cache_meta(db_path, meta)
    console.print(f"[green]Graph saved to DB: {db_path}[/green]")


def load_graph_from_db(db_path):
    G = nx.MultiDiGraph()
    name_to_oid = {}
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("SELECT oid, name, type, props, is_azure FROM nodes")
    for oid, name, typ, props, is_azure in c.fetchall():
        G.add_node(oid, name=name, type=typ, props=json.loads(props), is_azure=bool(is_azure))
        _register_name_map(name_to_oid, name, oid)
    c.execute("PRAGMA table_info(edges)")
    edge_cols = {row[1] for row in c.fetchall()}
    if "attrs" in edge_cols:
        c.execute("SELECT start_oid, end_oid, label, attrs FROM edges")
        rows = c.fetchall()
    else:
        c.execute("SELECT start_oid, end_oid, label FROM edges")
        rows = [(u, v, lab, None) for u, v, lab in c.fetchall()]
    for u, v, label, attrs_json in rows:
        attrs = {}
        if attrs_json:
            try:
                attrs = json.loads(attrs_json) or {}
            except (TypeError, ValueError, json.JSONDecodeError):
                attrs = {}
        if not isinstance(attrs, dict):
            attrs = {}
        G.add_edge(u, v, label=label, **{k: val for k, val in attrs.items() if k != "label"})
    conn.close()
    console.print(f"[green]Graph loaded from DB: {db_path}[/green]")
    return G, name_to_oid


def sources_have_collection_data(paths: Sequence[str]) -> bool:
    """True if any path is a zip or a directory with at least one collector JSON."""
    for raw in paths:
        if not raw:
            continue
        p = Path(raw).expanduser()
        try:
            if p.is_file() and p.suffix.lower() == ".zip":
                return True
            if p.is_dir() and _collector_json_relpaths(p):
                return True
        except OSError:
            continue
    return False


def load_or_build_graph(
    paths: Sequence[str],
    *,
    db_path: Optional[str] = None,
    cache_dir: Optional[str] = None,
    no_cache: bool = False,
    rebuild_cache: bool = False,
    debug: bool = False,
) -> Tuple[Any, Any, Dict[str, Any]]:
    """
    Load graph from SQLite cache when fingerprint matches, otherwise ingest + build.

    Returns ``(G, name_to_oid, info)`` where info includes cache_hit, cache_path,
    fingerprint, and source_paths.
    """
    path_list = [p for p in paths if p]
    if not path_list:
        path_list = ["."]
    has_data = sources_have_collection_data(path_list)
    fingerprint = compute_collection_fingerprint(path_list) if has_data else None

    # Explicit --db path, else auto path under cache dir (when caching enabled)
    if db_path:
        cache_path = str(Path(db_path).expanduser())
    elif no_cache:
        cache_path = None
    else:
        if fingerprint:
            cdir = Path(cache_dir).expanduser() if cache_dir else default_graph_cache_dir()
            cache_path = str(auto_graph_cache_path(fingerprint, cdir))
        else:
            cache_path = None

    info: Dict[str, Any] = {
        "cache_hit": False,
        "cache_path": cache_path,
        "fingerprint": fingerprint,
        "source_paths": list(path_list),
        "rebuilt": False,
    }

    env_no_cache = os.environ.get("BLOODBASH_NO_CACHE", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    use_cache = not no_cache and not env_no_cache

    # Attempt cache load
    if use_cache and cache_path and os.path.isfile(cache_path) and not rebuild_cache:
        require_fp = bool(fingerprint)
        if graph_cache_is_valid(cache_path, fingerprint, require_fingerprint=require_fp):
            G, name_to_oid = load_graph_from_db(cache_path)
            info["cache_hit"] = True
            if fingerprint:
                console.print(
                    f"[dim]Graph cache hit[/dim] (fingerprint {fingerprint[:12]}…) "
                    f"— skip re-ingest. [dim]--rebuild-cache[/dim] to force rebuild."
                )
            else:
                console.print(
                    "[dim]Graph cache hit[/dim] (db-only reopen; no collection JSON found). "
                    "Point at a SharpHound dir/zip to refresh."
                )
            return G, name_to_oid, info
        if os.path.isfile(cache_path) and fingerprint:
            meta = read_graph_cache_meta(cache_path)
            reason = "fingerprint mismatch or missing meta"
            if meta.get("fingerprint") and meta.get("fingerprint") != fingerprint:
                reason = "collection changed"
            elif meta.get("schema_version") and str(meta.get("schema_version")) != str(
                GRAPH_CACHE_SCHEMA_VERSION
            ):
                reason = "cache schema version mismatch"
            console.print(
                f"[yellow]Graph cache stale ({reason}); rebuilding from sources…[/yellow]"
            )

    if not has_data:
        # No JSON/zip to ingest
        if cache_path and os.path.isfile(cache_path) and use_cache and not rebuild_cache:
            # Last-resort: load explicit/auto db without fingerprint (legacy)
            if graph_cache_is_valid(cache_path, None, require_fingerprint=False):
                G, name_to_oid = load_graph_from_db(cache_path)
                info["cache_hit"] = True
                console.print(
                    "[yellow]Loaded graph from DB without validating collection "
                    "(no JSON/zip sources found).[/yellow]"
                )
                return G, name_to_oid, info
        console.print("[red]No objects loaded. Exiting.[/red]")
        sys.exit(1)

    if len(path_list) > 1:
        console.print(f"[dim]Merging {len(path_list)} collection path(s)…[/dim]")
        nodes = load_json_dirs(path_list, debug=debug)
    else:
        nodes = load_json_dir(path_list[0], debug=debug)
    if not nodes:
        console.print("[red]No objects loaded. Exiting.[/red]")
        sys.exit(1)

    # build_graph saves when db_path passed; we control meta write ourselves
    G, name_to_oid = build_graph(nodes, db_path=None, debug=debug)
    info["rebuilt"] = True

    if use_cache and cache_path and fingerprint:
        meta = {
            "fingerprint": fingerprint,
            "schema_version": str(GRAPH_CACHE_SCHEMA_VERSION),
            "app_version": __version__,
            "sources": path_list,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "nodes": str(G.number_of_nodes()),
            "edges": str(G.number_of_edges()),
        }
        try:
            save_graph_to_db(G, cache_path, meta=meta)
            console.print(
                f"[dim]Graph cached for reuse[/dim] → {cache_path} "
                f"(fingerprint {fingerprint[:12]}…)"
            )
        except OSError as e:
            console.print(f"[yellow]Could not write graph cache ({e}); continuing.[/yellow]")
    elif db_path and not use_cache:
        # Explicit --db with --no-cache still persists when user asked for a file
        try:
            meta = {
                "fingerprint": fingerprint or "",
                "schema_version": str(GRAPH_CACHE_SCHEMA_VERSION),
                "app_version": __version__,
                "sources": path_list,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            save_graph_to_db(G, db_path, meta=meta if fingerprint else None)
        except OSError as e:
            console.print(f"[yellow]Could not write --db ({e}); continuing.[/yellow]")

    return G, name_to_oid, info


# ────────────────────────────────────────────────
# VERBOSE SUMMARY (Extended for Azure)
# ────────────────────────────────────────────────
def list_domains(G) -> List[dict]:
    """List AD domains and Azure tenants present in the graph."""
    found: Dict[str, dict] = {}
    for n, d in G.nodes(data=True):
        props = d.get("props") or {}
        name = d.get("name") or ""
        typ = str(d.get("type") or "").lower()
        is_azure = bool(d.get("is_azure", False))
        if typ == "domain" or (not is_azure and typ == "domain"):
            key = name.upper() if name else str(n).upper()
            found[key] = {
                "name": name or str(n),
                "kind": "AD Domain",
                "id": props.get("domain") or props.get("objectid") or n,
            }
            continue
        if is_azure and ("tenant" in typ or props.get("tenantId") or props.get("tenantid")):
            tid = props.get("tenantId") or props.get("tenantid") or name or str(n)
            key = f"AZ:{tid}".upper()
            found[key] = {
                "name": str(tid),
                "kind": "Azure Tenant",
                "id": tid,
            }
            continue
        # Fallback: domain property on objects
        dom = props.get("domain") or props.get("Domain")
        if dom and not is_azure:
            key = str(dom).upper()
            if key not in found:
                found[key] = {
                    "name": str(dom),
                    "kind": "AD Domain",
                    "id": str(dom),
                }
        tid = props.get("tenantId") or props.get("tenantid")
        if tid and is_azure:
            key = f"AZ:{tid}".upper()
            if key not in found:
                found[key] = {
                    "name": str(tid),
                    "kind": "Azure Tenant",
                    "id": str(tid),
                }
    return sorted(found.values(), key=lambda x: (x["kind"], x["name"].upper()))


def print_list_domains(G):
    console.rule("[bold magenta]Domains / Tenants in collection[/bold magenta]")
    rows = list_domains(G)
    if not rows:
        console.print("[yellow]No domains or tenants found[/yellow]")
        return
    table = Table(title="Available domains")
    table.add_column("Kind", style="dim")
    table.add_column("Name", style="cyan")
    table.add_column("Id / filter value", style="green")
    for r in rows:
        table.add_row(r["kind"], r["name"], str(r["id"]))
    console.print(table)
    console.print(
        "[dim]Use --domain NAME to filter analysis (case-insensitive).[/dim]"
    )


def warn_if_domain_filter_empty(G, domain_filter=None) -> bool:
    """
    Warn (and flag) when --domain matches nothing.

    Previously an unknown domain silently produced an empty analysis and exit 0,
    which looked like a clean result.
    """
    if not domain_filter:
        return False
    matches = sum(1 for _, d in G.nodes(data=True) if _domain_matches(d, domain_filter))
    if matches:
        return False
    known = sorted({r["name"] for r in list_domains(G)})
    console.print(
        f"[bold red]No objects match --domain {domain_filter}.[/bold red] "
        "Nothing was analyzed; this is not a clean result."
    )
    if known:
        console.print(f"[dim]Domains in this collection: {', '.join(known[:10])}[/dim]")
    return True


def print_verbose_summary(G, domain_filter=None):
    console.rule("[bold magenta]VERBOSE SUMMARY[/bold magenta]")
    types_count = defaultdict(int)
    azure_count = 0
    ad_count = 0
    for _, d in G.nodes(data=True):
        if not _domain_matches(d, domain_filter):
            continue
        types_count[d.get('type') or 'Unknown'] += 1
        if d.get('is_azure', False):
            azure_count += 1
        else:
            ad_count += 1
    table = Table(title="Object Types", show_header=True, header_style="bold cyan")
    table.add_column("Type", style="green")
    table.add_column("Count", justify="right")
    for t, cnt in sorted(types_count.items(), key=lambda x: x[1], reverse=True):
        table.add_row(t, str(cnt))
    console.print(table)
    console.print(f"[cyan]AD Objects: {ad_count} | Azure Objects: {azure_count}[/cyan]")
    users = [d.get('name') for _, d in G.nodes(data=True) if str(d.get('type') or '').lower() in ['user', 'azure user'] and _domain_matches(d, domain_filter)]
    if users:
        console.print(f"\n[bold cyan]Users (AD + Azure) ({len(users)}):[/bold cyan]")
        for name in sorted(users)[:30]:
            console.print(f"  • {name}")
    else:
        console.print("\n[yellow]No User objects found[/yellow]")
# ────────────────────────────────────────────────
# Helpers (Extended for Azure)
# ────────────────────────────────────────────────
UAC_FLAGS = {
    0x00000001: "SCRIPT",
    0x00000002: "ACCOUNTDISABLE",
    0x00000008: "HOMEDIR_REQUIRED",
    0x00000010: "LOCKOUT",
    0x00000020: "PASSWD_NOTREQD",
    0x00000040: "PASSWD_CANT_CHANGE",
    0x00000080: "ENCRYPTED_TEXT_PWD_ALLOWED",
    0x00000100: "TEMP_DUPLICATE_ACCOUNT",
    0x00000200: "NORMAL_ACCOUNT",
    0x00000800: "INTERDOMAIN_TRUST_ACCOUNT",
    0x00001000: "WORKSTATION_TRUST_ACCOUNT",
    0x00002000: "SERVER_TRUST_ACCOUNT",
    0x00010000: "DONT_EXPIRE_PASSWORD",
    0x00020000: "MNS_LOGON_ACCOUNT",
    0x00040000: "SMARTCARD_REQUIRED",
    0x00080000: "TRUSTED_FOR_DELEGATION",
    0x00100000: "NOT_DELEGATED",
    0x00200000: "USE_DES_KEY_ONLY",
    0x00400000: "DONT_REQ_PREAUTH",
    0x00800000: "PASSWORD_EXPIRED",
    0x01000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    0x04000000: "PARTIAL_SECRETS_ACCOUNT",
}

def decode_uac(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return str(value)
    flags = [name for bit, name in UAC_FLAGS.items() if value & bit]
    if flags:
        return f"{value} ({', '.join(flags)})"
    return str(value)


def format_lastlog_bucket(props, now: Optional[float] = None) -> Optional[str]:
    """Human last-logon age band for privilege-context tags (quickwin-style).

    Returns NEVER / < 1 year / > 1 year / > 2 years / > 3 years / > 5 years /
    > 10 years, or None when no timestamp property is present.
    """
    if not isinstance(props, dict):
        return None
    raw = _prop_raw_ci(
        props,
        [
            "lastlogontimestamp",
            "lastLogonTimestamp",
            "lastlogon",
            "lastLogon",
            "LastLogonTimestamp",
            "LastLogon",
        ],
    )
    if raw is None:
        return None
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return None
    if v in (0, -1):
        return "NEVER"
    ts = parse_ad_timestamp(v)
    if ts is None:
        return "NEVER"
    days = _days_since(ts, now=now)
    if days is None:
        return None
    years = days / 365.0
    if years > 10:
        return "> 10 years"
    if years > 5:
        return "> 5 years"
    if years > 3:
        return "> 3 years"
    if years > 2:
        return "> 2 years"
    if years > 1:
        return "> 1 year"
    return "< 1 year"


def format_privilege_context_tags(d: dict, now: Optional[float] = None) -> str:
    """Compact tags: [AdminCount] [OWNED] [LASTLOG: …] for credential findings."""
    props = (d or {}).get("props") or {}
    parts: List[str] = []
    if get_bool_prop_ci(props, ["admincount", "adminCount", "AdminCount"]):
        parts.append("[AdminCount]")
    if get_bool_prop_ci(props, ["owned", "Owned"]):
        parts.append("[OWNED]")
    bucket = format_lastlog_bucket(props, now=now)
    if bucket is not None:
        parts.append(f"[LASTLOG: {bucket}]")
    return (" " + " ".join(parts)) if parts else ""

def get_bool_prop_ci(props, keys, default=False):
    if not isinstance(props, dict):
        return default
    for key in keys:
        for p_key in props:
            if p_key.lower() == key.lower():
                val = props[p_key]
                if isinstance(val, str):
                    low = val.strip().lower()
                    if low in ('false', '0', 'no', 'off', 'disabled', ''):
                        return False
                    if low in ('true', '1', 'yes', 'on', 'enabled'):
                        return True
                return bool(val)
    return default


def _account_is_enabled(props, default=True) -> bool:
    """Resolve enabled state from explicit bool and/or UAC ACCOUNTDISABLE (0x2)."""
    if not isinstance(props, dict):
        return default
    raw_enabled = _prop_raw_ci(props, ['enabled', 'Enabled'])
    if raw_enabled is not None:
        return get_bool_prop_ci(props, ['enabled', 'Enabled'], default=default)
    uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
    try:
        if uac_raw is not None and int(uac_raw) & 0x2:
            return False
    except (TypeError, ValueError):
        pass
    return default


def _prop_raw_ci(props, keys, default=None):
    """Case-insensitive property lookup returning the raw value."""
    if not isinstance(props, dict):
        return default
    for key in keys:
        for p_key in props:
            if p_key.lower() == key.lower():
                return props[p_key]
    return default

def _principal_sam(name: str) -> str:
    """SAM / short account name from UPN, DOMAIN\\user, or plain name."""
    if not name:
        return ""
    nl = str(name).lower().strip()
    return nl.split("@")[0].split("\\")[-1].strip()


def _is_builtin_administrators_name(name: str) -> bool:
    """True only for Builtin Administrators — not 'System Administrators' etc."""
    if not name:
        return False
    nl = str(name).lower().strip()
    sam = _principal_sam(name)
    if sam == "administrators":
        return True
    if nl.startswith("administrators@"):
        return True
    if "builtin\\administrators" in nl or nl.endswith("\\administrators"):
        return True
    return False


def _is_default_high_priv_name(name):
    """Built-in / expected high-privilege principals (noise filters)."""
    if not name:
        return False
    nl = str(name).lower()
    sam = _principal_sam(name)
    if _is_builtin_administrators_name(name):
        return True
    # Phrase matches (safe as multi-word / anchored SAM)
    phrase_needles = (
        "domain admins",
        "enterprise admins",
        "schema admins",
        "nt authority",
        "enterprise domain controllers",
        "enterprise key admins",
        "account operators",
        "backup operators",
        "print operators",
        "server operators",
    )
    if any(n in nl for n in phrase_needles):
        return True
    # SAM / UPN-prefix matches (avoid 'administrators@' substring trap)
    if sam in (
        "domain admins",
        "enterprise admins",
        "schema admins",
        "domain controllers",
        "enterprise domain controllers",
        "enterprise key admins",
        "key admins",
        "krbtgt",
        "account operators",
        "backup operators",
        "print operators",
        "server operators",
    ):
        return True
    if nl.startswith("domain controllers@") or nl.startswith("key admins@"):
        return True
    if nl.startswith("krbtgt@"):
        return True
    return False

def _is_classic_high_value_name(name: str) -> bool:
    """True for DA/EA/Admins/krbtgt/DC-style names — not every *ADMIN* group."""
    if not name:
        return False
    if _is_builtin_administrators_name(name):
        return True
    nl = str(name).lower()
    needles = (
        "domain admins",
        "enterprise admins",
        "schema admins",
        "enterprise domain controllers",
        "domain controllers",
        "enterprise key admins",
        "key admins@",
        "dnsadmins",
        "account operators",
        "backup operators",
        "server operators",
        "print operators",
        "group policy creator owners",
        "krbtgt",
        "global admin",
        "privileged role admin",
        "enterprise ca",
        "root ca",
        "ntauth",
    )
    return any(n in nl for n in needles)


def get_high_value_targets(G, domain_filter=None, include_all_highvalue=False):
    """
    Collect high-value attack targets.

    Default: classic names (DA/EA/Admins/krbtgt/DCs/CA) + Azure privileged roles.
    SharpHound ``highvalue`` alone is **not** enough for arbitrary groups (enterprise
    floods of workstation *_ADMINISTRATORS-GG). Use include_all_highvalue=True or
    CLI ``--all-highvalue`` to honor every collector highvalue flag.
    """
    # Prefer full group/role phrases; avoid bare "dc" which matches CDC-FILESERVER etc.
    # Do not treat every Certificate Template as HV (was: 'ca' in typ).
    # Builtin Administrators only via _is_builtin_administrators_name — bare
    # "administrators" matches workstation *_ADMINISTRATORS-GG groups (enterprise flood).
    ad_keywords = [
        'domain admins', 'enterprise admins', 'schema admins',
        'krbtgt', 'domain controllers', 'dnsadmins', 'enterprise key admins',
        'enterprise ca', 'root ca', 'ntauth store', 'ntauth',
        'builtin\\administrators',
    ]
    azure_keywords = [
        'global admin', 'user admin', 'application admin', 'exchange admin', 'sharepoint admin',
        'azure ad join', 'intune admin', 'security admin', 'conditional access admin', 'privileged role admin'
    ]
    ca_types = {
        'enterprise ca', 'root ca', 'aia ca', 'ntauth store', 'nt auth store',
    }
    targets = []
    for n, d in G.nodes(data=True):
        if not _domain_matches(d, domain_filter):
            continue
        disp = d.get('name') or ''
        name = disp.lower()
        typ = str(d.get('type') or '').lower()
        is_azure = d.get('is_azure', False)
        props = d.get('props') or {}
        marked_hv = get_bool_prop_ci(props, ['highvalue', 'HighValue'])
        # Domain Controllers are always HV (dangerous ACL / RBCD targets). Name is
        # often DC01.domain — not "domain controllers" — and highvalue-flood filter
        # must not drop them when collector marks highvalue.
        if (
            not is_azure
            and typ == 'computer'
            and get_bool_prop_ci(
                props, ['isdc', 'IsDC', 'IsDomainController', 'isDomainController']
            )
        ):
            targets.append((n, d['name'], d['type']))
            continue
        # Explicit SharpHound highvalue: only classic names / domains / adminCount users
        # unless include_all_highvalue (enterprise: highvalue floods workstation admin groups)
        if marked_hv:
            if include_all_highvalue:
                targets.append((n, d['name'], d['type']))
                continue
            if typ == 'domain' or (is_azure and 'tenant' in typ):
                targets.append((n, d['name'], d['type']))
                continue
            if _is_classic_high_value_name(disp):
                targets.append((n, d['name'], d['type']))
                continue
            if typ == 'user' and get_bool_prop_ci(props, ['admincount', 'adminCount']):
                targets.append((n, d['name'], d['type']))
                continue
            # else: ignore non-classic highvalue marks (e.g. HOST_ADMINISTRATORS-GG)
        if not is_azure and _is_builtin_administrators_name(disp):
            targets.append((n, d['name'], d['type']))
            continue
        keywords = azure_keywords if is_azure else ad_keywords
        is_ca_type = (not is_azure) and (typ in ca_types or typ.endswith(' ca'))
        # Azure custom roles are not inherently high value; only privileged role
        # names or roles the collector marks highvalue qualify.
        if is_azure and 'role' in typ:
            if any(k in name for k in keywords) or marked_hv:
                targets.append((n, d['name'], d['type']))
            continue
        if any(k in name for k in keywords) or is_ca_type:
            targets.append((n, d['name'], d['type']))
    return sorted(targets, key=lambda x: x[1])


# ────────────────────────────────────────────────
# BloodHound-shaped projection (task-list compatibility)
# ────────────────────────────────────────────────
# Task lists address nodes by Neo4j label. BloodBash stores a single ``type``
# string, so the projection maps that string onto the collector's label.
PROJECTION_LABELS = {
    # SharpHound AD
    "user": "User",
    "computer": "Computer",
    "group": "Group",
    "domain": "Domain",
    "ou": "OU",
    "gpo": "GPO",
    "container": "Container",
    "base": "Base",
    "certificate template": "CertTemplate",
    "enterprise ca": "EnterpriseCA",
    "root ca": "RootCA",
    "aia ca": "AIACA",
    "ntauth store": "NTAuthStore",
    # AzureHound
    "azure user": "AZUser",
    "azure group": "AZGroup",
    "azure application": "AZApp",
    "azure service principal": "AZServicePrincipal",
    "azure role": "AZRole",
    "azure device": "AZDevice",
    "azure tenant": "AZTenant",
    "azure subscription": "AZSubscription",
    "azure resource group": "AZResourceGroup",
    "azure management group": "AZManagementGroup",
    "azure vm": "AZVM",
    "azure key vault": "AZKeyVault",
}

PROJECTION_UNKNOWN_LABEL = "Unknown"

# Rights that come from a DACL entry. BloodHound sets ``isacl=true`` on the
# edges it derives from these, and PlumHound filters on it.
PROJECTION_ACE_RIGHTS = frozenset({
    "genericall", "genericwrite", "writedacl", "writeowner", "owns",
    "allextendedrights", "forcechangepassword", "addmember",
    "addkeycredentiallink", "writeaccountrestrictions", "readgmsapassword",
    "getchanges", "getchangesall", "getchangesinfilteredset",
    "allowedtoact", "addallowedtoact", "writegplink", "writepublicinformation",
    "writespn", "sqladmin", "dcsync", "readlapspassword", "enroll",
    "autoenroll", "delegate", "trustedtoauth", "addself", "writemembership",
})

# id(G) alone can be reused after GC; store the source graph so a stale entry
# cannot be handed back for a different graph.
_PROJECTION_CACHE: Dict[Tuple[int, Tuple[str, ...]], Tuple[Any, Any]] = {}

# BloodHound relationship names that the collector does not emit directly.
PROJECTION_EDGE_ALIASES = {
    "adminTo": "AdminTo",
    "localadmin": "AdminTo",
    "trusteddomain": "TrustedBy",
}

PROJECTION_DERIVED_EDGES = ("DCSync", "AllowedToDelegate")


def projection_label(raw) -> str:
    """Neo4j label for a BloodBash ``type`` string (``Unknown`` when unmapped)."""
    if raw is None:
        return PROJECTION_UNKNOWN_LABEL
    key = str(raw).strip().lower()
    if not key:
        return PROJECTION_UNKNOWN_LABEL
    label = PROJECTION_LABELS.get(key)
    if label:
        return label
    # Accept raw collector meta.type values ("certTemplates") as well.
    normalized = _normalize_object_type(raw)
    if normalized:
        return PROJECTION_LABELS.get(str(normalized).strip().lower(), PROJECTION_UNKNOWN_LABEL)
    return PROJECTION_UNKNOWN_LABEL


def _normalize_owned_principals(owned) -> Tuple[str, ...]:
    """Accept ``--owned`` style CSV, a sequence, or None; return sorted upper names."""
    if not owned:
        return ()
    if isinstance(owned, str):
        parts = [p.strip() for p in owned.split(",")]
    else:
        parts = [str(p).strip() for p in owned]
    return tuple(sorted({p.upper() for p in parts if p}))


def project_node_props(G, oid, data, high_value_ids=None, owned_names=()) -> dict:
    """Lowercased BloodHound-style property bag for one node.

    ``objectid`` is materialized from the node key because SharpHound does not
    duplicate it inside ``Properties``. Derived flags stay in the projection so
    the analysis graph is never mutated.
    """
    props = data.get("props") or {}
    out: Dict[str, Any] = {}
    for key, value in props.items():
        if isinstance(key, str):
            out[key.lower()] = value
    out["objectid"] = oid
    if "name" not in out:
        out["name"] = data.get("name") or oid
    if "domain" not in out:
        dom = _primary_domain(data)
        if dom:
            out["domain"] = dom

    out["highvalue"] = bool(high_value_ids and oid in high_value_ids)

    name_u = str(out.get("name") or "").upper()
    out["owned"] = bool(owned_names) and (
        name_u in owned_names or str(oid).upper() in owned_names
    )

    typ = str(data.get("type") or "").lower()
    if typ == "user":
        out["hasspn"] = _user_has_spn(props)
    return out


def _projection_trust_attrs(label: str, attrs: Optional[dict] = None) -> Dict[str, Any]:
    """Split ``TrustedDomain:<direction>:<type>`` into BloodHound edge props."""
    parts = str(label).split(":")
    direction = parts[1] if len(parts) > 1 else "Unknown"
    ttype = parts[2] if len(parts) > 2 else ""
    src = attrs or {}
    sid_filtering = src.get("sid_filtering", src.get("sidfiltering"))
    return {
        "trustdirection": direction,
        "trusttype": ttype,
        "transitive": str(direction).lower() == "bidirectional",
        "sidfiltering": sid_filtering,
    }


def _projection_delegation_targets(G, props: dict) -> List[str]:
    """Node ids referenced by msDS-AllowedToDelegateTo style properties."""
    raw = _prop_raw_ci(
        props,
        ["msds-allowedtodelegateto", "allowedtodelegateto", "allowedtodelegate"],
    )
    if raw is None:
        return []
    entries = raw if isinstance(raw, list) else [raw]
    targets = []
    for entry in entries:
        if entry is None:
            continue
        text = str(entry).strip()
        if not text:
            continue
        service = text.split("/", 1)[-1] if "/" in text else text
        candidates = {text.upper(), service.upper(), service.split(".", 1)[0].upper()}
        for oid, d in G.nodes(data=True):
            name_u = str(d.get("name") or "").upper()
            sam_u = str((d.get("props") or {}).get("samaccountname") or "").upper()
            short_u = name_u.split("@")[0].split(".", 1)[0]
            if candidates & {name_u, sam_u, short_u}:
                targets.append(oid)
                break
    return list(dict.fromkeys(targets))


def project_relationship(G, u, v, label, attrs) -> Tuple[str, Dict[str, Any], List[Tuple[str, Dict[str, Any]]]]:
    """Return ``(canonical_label, canonical_attrs, extra_aliases)`` for one edge.

    Azure ``Owns`` is renamed to ``AZOwns`` because the Entra queries address it
    that way and Azure nodes never appear in AD queries. Every other alias is
    additive: the collector's relationship name is kept so the analysis
    detectors keep working, and the BloodHound name is added alongside it.
    ``DCSync`` needs two separate rights on the same target, so it is derived
    after the whole edge set is known rather than per edge.
    """
    attrs = dict(attrs or {})
    label = label or ""
    label_l = str(label).lower()
    src = G.nodes.get(u) or {}
    dst = G.nodes.get(v) or {}

    if label_l == "owns" and src.get("is_azure") and dst.get("is_azure"):
        return "AZOwns", attrs, []

    aliases: List[Tuple[str, Dict[str, Any]]] = []
    if label_l == "localadmin":
        aliases.append(("AdminTo", {}))
    elif label_l.startswith("trusteddomain"):
        aliases.append(("TrustedBy", _projection_trust_attrs(label, attrs)))
    if label_l in PROJECTION_ACE_RIGHTS:
        # BloodHound marks every ACE-derived edge. PlumHound's "Direct
        # Relationships" tasks filter on it.
        attrs["isacl"] = True
    return label, attrs, aliases


def _projection_dcsync_edges(G) -> List[Tuple[str, str, Dict[str, Any]]]:
    """Principals holding both GetChanges and GetChangesAll on the same domain."""
    held: Dict[Tuple[str, str], set] = defaultdict(set)
    for u, v, data in G.edges(data=True):
        label_l = str((data or {}).get("label") or "").lower()
        if label_l not in ("getchanges", "getchangesall"):
            continue
        dst = G.nodes.get(v) or {}
        if str(dst.get("type") or "").lower() == "domain":
            held[(u, v)].add(label_l)
    return [
        (u, v, {"source": "GetChanges+GetChangesAll"})
        for (u, v), rights in held.items()
        if len(rights) == 2
    ]


def _projection_delegation_edges(G) -> List[Tuple[str, str, Dict[str, Any]]]:
    """``AllowedToDelegate`` edges from msDS-AllowedToDelegateTo properties."""
    existing = {
        (u, v)
        for u, v, data in G.edges(data=True)
        if str((data or {}).get("label") or "").lower() in ("allowedtodelegate", "allowedtoact")
    }
    out = []
    for oid, data in G.nodes(data=True):
        for target in _projection_delegation_targets(G, data.get("props") or {}):
            if target == oid or (oid, target) in existing:
                continue
            out.append((oid, target, {}))
    return out


def build_bloodhound_projection(G, owned=None, domain_filter=None):
    """Return a read-only Neo4j-shaped view of ``G`` (labels + props + edges).

    Cached per ``(graph, owned)`` so repeated task runs do not re-derive flags.
    Every edge carries ``label`` and ``rel_type``. Relationship names that
    BloodHound uses but the collector does not emit are synthesized:
    ``AdminTo`` (from ``LocalAdmin``), ``TrustedBy`` (from ``TrustedDomain:*``),
    ``DCSync`` (both replication rights), ``AllowedToDelegate`` (from
    delegation properties) and ``AZOwns`` (Azure principals only).
    """
    if G is None:
        return nx.MultiDiGraph()
    owned_names = _normalize_owned_principals(owned)
    cache_key = (id(G), owned_names)
    cached = _PROJECTION_CACHE.get(cache_key)
    if cached is not None and cached[0] is G:
        return cached[1]

    high_value_ids = {
        oid for oid, _name, _typ in get_high_value_targets(G, domain_filter)
    }
    P = nx.MultiDiGraph()
    P.graph["projection_of"] = id(G)
    for oid, data in G.nodes(data=True):
        props = project_node_props(G, oid, data, high_value_ids, owned_names)
        base = projection_label(data.get("type"))
        # BloodHound labels every AD object :Base alongside its concrete kind.
        # Entra nodes carry only their AZ* label.
        labels = [base] if data.get("is_azure") else [base, "Base"]
        P.add_node(
            oid,
            name=data.get("name") or oid,
            type=data.get("type"),
            labels=labels,
            props=props,
            is_azure=bool(data.get("is_azure")),
        )
    for u, v, key, data in G.edges(keys=True, data=True):
        attrs = {k: val for k, val in (data or {}).items() if k != "label"}
        label = (data or {}).get("label") or ""
        canonical, merged, aliases = project_relationship(G, u, v, label, attrs)
        if str(label).lower() == "gplink":
            # The collector writes Links[] on the container, so the analysis
            # graph runs container -> GPO. BloodHound points GPLink the other
            # way, from the GPO to the OU, Domain or Site it applies to.
            P.add_edge(v, u, key=("gplink", key), label=canonical,
                       rel_type=canonical, **merged)
            continue
        P.add_edge(u, v, key=key, label=canonical, rel_type=canonical, **merged)
        for alias, alias_attrs in aliases:
            # Key explicitly. A keyless add lets NetworkX pick the next integer,
            # which a later edge on the same pair can overwrite.
            P.add_edge(u, v, key=("alias", alias, key), label=alias, rel_type=alias, **alias_attrs)
    for u, v, attrs in _projection_dcsync_edges(G):
        P.add_edge(u, v, label="DCSync", rel_type="DCSync", **attrs)
    for u, v, attrs in _projection_delegation_edges(G):
        P.add_edge(u, v, label="AllowedToDelegate", rel_type="AllowedToDelegate", **attrs)
    _PROJECTION_CACHE[cache_key] = (G, P)
    return P


def clear_projection_cache() -> None:
    """Drop cached projections (tests and long-lived watch runs)."""
    _PROJECTION_CACHE.clear()


# ────────────────────────────────────────────────
# PlumHound-style task lists (.tasks parser)
# ────────────────────────────────────────────────
# A task line is a four-element Python list literal:
#   ["Title", "FORMAT", "OutFile", "CYPHER"]
# Parsing is deliberately permissive on layout and strict on semantics: one
# broken line is reported and skipped so the rest of an engagement list runs.
TASK_FORMATS = frozenset({"CSV", "HTML", "HTMLCSV", "STDOUT", "ZIP"})

# PlumHound ships "HTLMCSV" in a couple of task files; accept the typo.
TASK_FORMAT_ALIASES = {
    "HTLMCSV": "HTMLCSV",
    "HTML-CSV": "HTMLCSV",
    "TXT": "CSV",
}

TASK_SENTINELS = frozenset({"REPORT-INDEX", "ZIP-TASKS"})

TASK_FORMAT_EXTENSIONS = {
    "CSV": ".csv",
    "HTML": ".html",
    "HTMLCSV": ".html",
    "STDOUT": "",
    "ZIP": ".zip",
}


class TaskListError(ValueError):
    """Raised when a task list cannot be read at all (missing file, IO error)."""


class TaskQueryError(ValueError):
    """Raised when a task query cannot be parsed or executed."""


@dataclass
class TaskSpec:
    """One parsed task line."""

    title: str
    fmt: str
    outfile: str
    query: str
    line_no: int = 0
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def is_sentinel(self) -> bool:
        return self.query.strip().upper() in TASK_SENTINELS

    def effective_outfile(self) -> str:
        """Output filename with the format's extension when it has none."""
        name = (self.outfile or "").strip()
        if not name:
            return ""
        ext = TASK_FORMAT_EXTENSIONS.get(self.fmt, "")
        if not ext:
            return name
        if os.path.splitext(name)[1]:
            return name
        return name + ext


def _normalize_task_format(raw: str) -> Optional[str]:
    key = str(raw or "").strip().upper()
    if not key:
        return None
    key = TASK_FORMAT_ALIASES.get(key, key)
    return key if key in TASK_FORMATS else None


def parse_task_line(line: str, line_no: int = 0) -> TaskSpec:
    """Parse one task line. Failures are returned as a ``TaskSpec`` with ``error``."""
    text = (line or "").strip().lstrip("\ufeff")
    try:
        parsed = ast.literal_eval(text)
    except (ValueError, SyntaxError) as exc:
        return TaskSpec("", "", "", "", line_no=line_no, error=f"unparseable line: {exc}")
    if not isinstance(parsed, (list, tuple)):
        return TaskSpec("", "", "", "", line_no=line_no, error="task must be a list literal")
    if len(parsed) != 4:
        return TaskSpec(
            "", "", "", "", line_no=line_no,
            error=f"expected 4 fields (title, format, file, query), got {len(parsed)}",
        )
    title, fmt_raw, outfile, query = (str(p) if p is not None else "" for p in parsed)
    fmt = _normalize_task_format(fmt_raw)
    if not fmt:
        return TaskSpec(
            title, fmt_raw, outfile, query, line_no=line_no,
            error=f"unsupported format {fmt_raw!r} (use {', '.join(sorted(TASK_FORMATS))})",
        )
    query = query.strip()
    if not query:
        return TaskSpec(title, fmt, outfile, query, line_no=line_no, error="empty query")
    return TaskSpec(title, fmt, outfile, query, line_no=line_no)


def parse_task_file(path: str) -> List[TaskSpec]:
    """Parse a ``.tasks`` file into specs. Blank and comment lines are skipped."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Task list not found: {path}")
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise TaskListError(f"Cannot read task list {path}: {exc}") from exc
    specs: List[TaskSpec] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        specs.append(parse_task_line(stripped, line_no=idx))
    return specs


def summarize_task_list(specs: Sequence[TaskSpec]) -> Dict[str, Any]:
    """Counts used by the validator and the run summary."""
    errors = [s for s in specs if not s.ok]
    return {
        "tasks": len(specs),
        "valid": len(specs) - len(errors),
        "errors": len(errors),
        "sentinels": sum(1 for s in specs if s.ok and s.is_sentinel),
        "formats": dict(Counter(s.fmt for s in specs if s.ok)),
    }


def validate_task_list_cli(paths: Sequence[str], prog: Optional[str] = None) -> int:
    """Print a parsed-task table. Exit 0 when every list is clean, 2 otherwise."""
    prog = _display_prog_name(prog)
    total_errors = 0
    for path in paths:
        try:
            specs = parse_task_file(path)
        except (OSError, TaskListError) as exc:
            console.print(f"[red]{exc}[/red]")
            total_errors += 1
            continue
        summary = summarize_task_list(specs)
        total_errors += summary["errors"]
        table = Table(
            title=f"{path} — {summary['valid']}/{summary['tasks']} task(s)",
            show_header=True,
            header_style="bold cyan",
            expand=True,
        )
        table.add_column("Line", justify="right")
        table.add_column("Title")
        table.add_column("Format")
        table.add_column("Output")
        table.add_column("Status")
        for spec in specs:
            status = "[green]ok[/green]" if spec.ok else f"[red]{rich_escape(spec.error or 'error')}[/red]"
            table.add_row(
                str(spec.line_no),
                rich_escape(spec.title),
                rich_escape(spec.fmt),
                rich_escape(spec.effective_outfile()),
                status,
            )
        console.print(table)
        if summary["errors"]:
            console.print(
                f"[yellow]{summary['errors']} line(s) cannot run; "
                "the remaining tasks are still valid[/yellow]"
            )
    if total_errors:
        console.print(f"[red]Task list validation failed: {total_errors} error(s)[/red]")
        return 2
    console.print(f"[green]Task lists valid[/green] ({len(paths)} file(s))")
    console.print(f"[dim]Run with: {prog} DIR --tasks FILE --tasks-out DIR[/dim]")
    return 0


def _task_safe_filename(name: str, fallback: str = "report") -> str:
    """Basename only, no traversal, no characters that break a zip entry."""
    raw = (name or "").strip().replace("\\", "/")
    base = os.path.basename(raw) or fallback
    base = re.sub(r"[^A-Za-z0-9._@-]+", "_", base).strip("._") or fallback
    return base


def _task_columns_from_rows(rows: Sequence[Sequence[Any]]) -> List[str]:
    width = max((len(r) for r in rows), default=0)
    return [f"col{i + 1}" for i in range(width)]


class TaskResult:
    """Rows and columns produced by one task, plus its run status."""

    __slots__ = ("title", "columns", "rows", "query", "status", "error", "duration")

    def __init__(
        self,
        title: str,
        columns: Sequence[str],
        rows: Sequence[Sequence[Any]],
        query: str = "",
        status: str = "ok",
        error: Optional[str] = None,
        duration: float = 0.0,
    ):
        self.title = title
        self.columns = list(columns or [])
        self.rows = [list(r) for r in (rows or [])]
        self.query = query
        self.status = status
        self.error = error
        self.duration = duration

    @property
    def row_count(self) -> int:
        return len(self.rows)

    def __repr__(self) -> str:
        return f"TaskResult(title={self.title!r}, rows={self.row_count}, status={self.status!r})"


def write_task_csv(result: TaskResult, export_dir: str, filename: str) -> str:
    """One CSV per task, header always written."""
    path = os.path.join(os.path.abspath(export_dir), _task_safe_filename(filename, "report.csv"))
    columns = result.columns or _task_columns_from_rows(result.rows)
    return write_csv_file(path, columns, result.rows)


def write_task_html(result: TaskResult, export_dir: str, filename: str) -> str:
    """One HTML page per task, with the query shown for traceability."""
    path = os.path.join(os.path.abspath(export_dir), _task_safe_filename(filename, "report.html"))
    columns = result.columns or _task_columns_from_rows(result.rows)
    body = (
        f"<p class='meta'>{result.row_count} row(s)</p>"
        f"<div class='query'><code>{escape(result.query)}</code></div>"
        + _html_table(columns, result.rows)
    )
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html_page(result.title or "Task Report", body))
    return path


def write_task_stdout(result: TaskResult) -> None:
    """Print one task result to the console."""
    console.rule(f"[bold cyan]{rich_escape(result.title or 'Task')}[/bold cyan]")
    if not result.rows:
        console.print("[dim]no rows[/dim]")
        return
    columns = result.columns or _task_columns_from_rows(result.rows)
    table = Table(show_header=True, header_style="bold cyan", expand=False)
    for col in columns:
        table.add_column(str(col), overflow="fold")
    for row in result.rows:
        table.add_row(*(rich_escape(str(c)) if c is not None else "" for c in row))
    console.print(table)


def write_task_result(result: TaskResult, spec: TaskSpec, export_dir: str) -> List[str]:
    """Write one task's output in the format its spec asked for."""
    if result.status != "ok":
        return []
    stem = spec.effective_outfile() or _task_safe_filename(spec.title or "report")
    stem = _task_safe_filename(stem, "report")
    fmt = spec.fmt
    written: List[str] = []
    if fmt == "STDOUT":
        write_task_stdout(result)
        return []
    if fmt == "CSV":
        base = stem if stem.lower().endswith(".csv") else stem + ".csv"
        written.append(write_task_csv(result, export_dir, base))
    elif fmt == "HTML":
        base = stem if stem.lower().endswith(".html") else stem + ".html"
        written.append(write_task_html(result, export_dir, base))
    elif fmt == "HTMLCSV":
        base = stem[:-5] if stem.lower().endswith(".html") else stem
        written.append(write_task_html(result, export_dir, base + ".html"))
        written.append(write_task_csv(result, export_dir, base + ".csv"))
    return written


def write_task_index(results: Sequence[Tuple[TaskResult, TaskSpec, Sequence[str]]], export_dir: str) -> str:
    """``index.csv`` + ``index.html`` listing every task and its row count."""
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    headers = ["Title", "Format", "Rows", "Status", "Files", "Query"]
    rows = []
    for result, spec, files in results:
        rows.append([
            spec.title or result.title,
            spec.fmt,
            result.row_count,
            result.status,
            "; ".join(os.path.basename(p) for p in files),
            spec.query,
        ])
    csv_path = write_csv_file(os.path.join(export_dir, "index.csv"), headers, rows)

    cards = []
    for row in rows:
        title, fmt, count, status, files, query = row
        if files:
            links = ", ".join(
                f'<a href="{escape(name)}">{escape(name)}</a>' for name in files.split("; ")
            )
        else:
            links = escape(status)
        cards.append(
            "<tr>"
            f"<td>{escape(str(title))}</td>"
            f"<td>{escape(str(fmt))}</td>"
            f"<td>{escape(str(count))}</td>"
            f"<td>{links}</td>"
            "</tr>"
        )
    body = (
        f"<p class='meta'>{len(rows)} task(s)</p>"
        "<table><thead><tr><th>Title</th><th>Format</th><th>Rows</th>"
        "<th>Output</th></tr></thead><tbody>"
        + "".join(cards)
        + "</tbody></table>"
    )
    html_path = os.path.join(export_dir, "index.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(render_html_page("Task Report Index", body))
    return csv_path


def zip_task_outputs(source_dir: str, zip_path: str) -> str:
    """Zip a task output directory, skipping the archive if it lives inside it."""
    source_dir = os.path.abspath(source_dir)
    zip_path = os.path.abspath(zip_path)
    parent = os.path.dirname(zip_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(source_dir):
            for name in files:
                full = os.path.join(root, name)
                if os.path.abspath(full) == zip_path:
                    continue
                zf.write(full, arcname=os.path.relpath(full, source_dir))
    console.print(f"[green]Exported task zip:[/green] {zip_path}")
    return zip_path


def default_task_executor(G, owned=None, domain_filter=None):
    """Return ``execute(query, projection)`` backed by the native evaluator."""
    def _execute(query, projection=None):
        view = projection
        if view is None:
            view = build_bloodhound_projection(
                G, owned=owned, domain_filter=domain_filter
            )
        return execute_task_query(query, view)
    return _execute


def run_task_specs(
    specs: Sequence[TaskSpec],
    G,
    export_dir: str,
    execute=None,
    owned=None,
    domain_filter=None,
) -> List[str]:
    """Execute every parsed task and write its output.

    ``execute(query, projection)`` returns a ``TaskResult``; it is injected so
    the writers can be tested independently. Task failures are reported and the
    run continues, matching PlumHound's per-task error handling. ``REPORT-INDEX``
    writes the index at its position in the list; when the list has no sentinel
    an index is written at the end.
    """
    if execute is None:
        execute = default_task_executor(G, owned=owned, domain_filter=domain_filter)
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    written: List[str] = []
    results: List[Tuple[TaskResult, TaskSpec, Sequence[str]]] = []
    has_index_sentinel = any(
        s.ok and s.is_sentinel and s.query.strip().upper() == "REPORT-INDEX" for s in specs
    )
    console.print(f"[bold]Running {len(specs)} task(s)[/bold] → {export_dir}")
    for spec in specs:
        if not spec.ok:
            console.print(
                f"[yellow]line {spec.line_no}: skipped "
                f"({rich_escape(spec.error or 'error')})[/yellow]"
            )
            results.append((
                TaskResult("", [], [], status="error", error=spec.error),
                spec,
                [],
            ))
            continue
        if spec.is_sentinel:
            sentinel = spec.query.strip().upper()
            if sentinel == "REPORT-INDEX":
                written.append(write_task_index(results, export_dir))
            else:
                archive = _task_safe_filename(
                    spec.effective_outfile() or "task-reports.zip", "task-reports.zip"
                )
                written.append(zip_task_outputs(export_dir, os.path.join(export_dir, archive)))
            results.append((TaskResult(spec.title, [], [], query=spec.query), spec, []))
            continue
        started = time.time()
        try:
            result = execute(spec.query, None)
        except Exception as exc:  # query errors are per task, never fatal
            console.print(
                f"[yellow]{rich_escape(spec.title or 'task')}: "
                f"{rich_escape(str(exc))}[/yellow]"
            )
            results.append((
                TaskResult(
                    spec.title, [], [], query=spec.query, status="error", error=str(exc)
                ),
                spec,
                [],
            ))
            continue
        result.title = spec.title or result.title
        result.query = spec.query
        result.duration = time.time() - started
        files = write_task_result(result, spec, export_dir)
        written.extend(files)
        results.append((result, spec, files))
        console.print(
            f"  [green]{rich_escape(spec.title or 'task')}[/green]: {result.row_count} row(s)"
        )
    if not has_index_sentinel:
        written.append(write_task_index(results, export_dir))
    return written


# ────────────────────────────────────────────────
# Native Cypher subset evaluator (task lists)
# ────────────────────────────────────────────────
# Task lists are written against Neo4j. Rather than require a graph database,
# this module evaluates the read-only subset those lists actually use against
# the projection graph. Anything outside the subset raises TaskQueryError with
# the offending text, so a task is reported and skipped instead of silently
# producing an empty report.
TASK_MAX_HOPS = 10

TASK_WRITE_CLAUSES = frozenset({
    "CREATE", "MERGE", "SET", "DELETE", "DETACH", "REMOVE", "FOREACH",
})
TASK_UNSUPPORTED_CLAUSES = frozenset({"CALL", "LOAD", "USE", "PROFILE", "EXPLAIN"})

TASK_AGGREGATES = frozenset({"count", "collect", "sum", "avg", "min", "max"})

TASK_SCALAR_FUNCTIONS = frozenset({
    "labels", "type", "head", "last", "size", "length", "keys", "properties",
    "toupper", "tolower", "tointeger", "tofloat", "tostring", "coalesce",
    "datetime", "timestamp", "exists", "startnode", "endnode", "nodes",
    "relationships", "range",
})

_TOKEN_SPEC = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
    | (?P<bname>`[^`]*`)
    | (?P<param>\$[A-Za-z_]\w*)
    | (?P<num>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
    | (?P<name>[A-Za-z_]\w*)
    | (?P<op><>|<=|>=|=~|\.\.|<>|[<>=+\-*/%])
    | (?P<punct>[()\[\]{},:.|])
    """,
    re.VERBOSE,
)


class _Token:
    __slots__ = ("kind", "text", "value")

    def __init__(self, kind: str, text: str, value: Any = None):
        self.kind = kind
        self.text = text
        self.value = value

    def __repr__(self) -> str:
        return f"_Token({self.kind},{self.text!r})"


def _task_tokenize(text: str) -> List[_Token]:
    tokens: List[_Token] = []
    pos = 0
    while pos < len(text):
        match = _TOKEN_SPEC.match(text, pos)
        if not match:
            raise TaskQueryError(f"unexpected character {text[pos]!r} in: {text}")
        pos = match.end()
        kind = match.lastgroup
        raw = match.group()
        if kind == "ws":
            continue
        if kind == "str":
            try:
                value = ast.literal_eval(raw)
            except (ValueError, SyntaxError) as exc:
                raise TaskQueryError(f"bad string literal {raw}: {exc}") from exc
            tokens.append(_Token("str", raw, value))
        elif kind == "bname":
            tokens.append(_Token("name", raw, raw[1:-1]))
        elif kind == "num":
            if re.search(r"[.eE]", raw):
                value = float(raw)
            else:
                value = int(raw)
            tokens.append(_Token("num", raw, value))
        elif kind == "param":
            tokens.append(_Token("param", raw, raw[1:]))
        elif kind == "name":
            tokens.append(_Token("name", raw, raw))
        else:
            tokens.append(_Token("op" if kind == "op" else "punct", raw))
    return tokens


class _NodeRef:
    __slots__ = ("oid",)

    def __init__(self, oid):
        self.oid = oid

    def __eq__(self, other):
        return isinstance(other, _NodeRef) and other.oid == self.oid

    def __hash__(self):
        return hash(("node", self.oid))

    def __repr__(self) -> str:
        return f"<node {self.oid}>"


class _RelRef:
    __slots__ = ("rel_type", "attrs")

    def __init__(self, rel_type: str, attrs: Optional[dict] = None):
        self.rel_type = rel_type
        self.attrs = attrs or {}

    def __eq__(self, other):
        return (
            isinstance(other, _RelRef)
            and other.rel_type == self.rel_type
            and other.attrs == self.attrs
        )

    def __hash__(self):
        return hash(("rel", self.rel_type))


class _DateTime:
    """Marker so ``datetime(...)`` renders consistently through ``toString``."""

    def __init__(self, epoch_seconds: Optional[float]):
        self.epoch_seconds = epoch_seconds

    def iso(self) -> str:
        if self.epoch_seconds is None:
            return ""
        try:
            return datetime.fromtimestamp(
                float(self.epoch_seconds), tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return ""


class _NodePat:
    __slots__ = ("var", "label", "props", "inline_where")

    def __init__(self, var, label, props):
        self.var = var
        self.label = label
        self.props = props or {}
        self.inline_where = None


class _RelPat:
    __slots__ = ("var", "types", "min_hops", "max_hops", "direction")

    def __init__(self, var, types, min_hops, max_hops, direction):
        self.var = var
        self.types = types
        self.min_hops = min_hops
        self.max_hops = max_hops
        self.direction = direction


class _Clause:
    __slots__ = ("kind", "optional", "patterns", "expr", "items", "order", "limit",
                 "distinct", "unwind_expr", "unwind_alias", "where", "path_var", "text")

    def __init__(self, kind: str, **kwargs):
        self.kind = kind
        self.optional = kwargs.get("optional", False)
        self.patterns = kwargs.get("patterns")
        self.expr = kwargs.get("expr")
        self.items = kwargs.get("items")
        self.order = kwargs.get("order")
        self.limit = kwargs.get("limit")
        self.distinct = kwargs.get("distinct", False)
        self.unwind_expr = kwargs.get("unwind_expr")
        self.unwind_alias = kwargs.get("unwind_alias")
        self.where = kwargs.get("where")
        self.path_var = kwargs.get("path_var")
        self.text = kwargs.get("text", "")

    def __repr__(self) -> str:
        return f"_Clause({self.kind})"


class _ReturnItem:
    __slots__ = ("expr", "alias", "text")

    def __init__(self, expr, alias, text):
        self.expr = expr
        self.alias = alias
        self.text = text

    def name(self) -> str:
        return self.alias or self.text


class ParsedQuery(list):
    """Clause list for the first query part, with every UNION part attached."""

    def __init__(self, parts: List[List[_Clause]], union_all: Optional[List[bool]] = None):
        super().__init__(parts[0] if parts else [])
        self.parts = parts
        # union_all[i] describes the separator before parts[i + 1].
        self.union_all = list(union_all or [])


_CLAUSE_STARTS = frozenset({
    "MATCH", "OPTIONAL", "WHERE", "WITH", "RETURN", "ORDER", "LIMIT", "UNWIND",
    "UNION", "SKIP",
})


class _QueryParser:
    def __init__(self, text: str):
        self.text = text.strip()
        self.tokens = _task_tokenize(self.text)
        self.i = 0

    # ── token helpers ────────────────────────────────────────────
    def peek(self, offset: int = 0) -> Optional[_Token]:
        idx = self.i + offset
        return self.tokens[idx] if idx < len(self.tokens) else None

    def at_end(self) -> bool:
        return self.i >= len(self.tokens)

    def advance(self) -> _Token:
        tok = self.peek()
        if tok is None:
            raise TaskQueryError(f"unexpected end of query in: {self.text}")
        self.i += 1
        return tok

    def keyword(self, tok: Optional[_Token]) -> str:
        if tok is None or tok.kind != "name":
            return ""
        return tok.text.upper()

    def match_keyword(self, *names: str) -> bool:
        if self.keyword(self.peek()) in names:
            self.i += 1
            return True
        return False

    def expect_keyword(self, name: str) -> None:
        if not self.match_keyword(name):
            tok = self.peek()
            found = tok.text if tok else "end of query"
            raise TaskQueryError(f"expected {name}, found {found!r} in: {self.text}")

    def expect_punct(self, ch: str) -> None:
        tok = self.peek()
        if tok is None or tok.text != ch:
            found = tok.text if tok else "end of query"
            raise TaskQueryError(f"expected {ch!r}, found {found!r} in: {self.text}")
        self.i += 1

    def match_punct(self, ch: str) -> bool:
        tok = self.peek()
        if tok is not None and tok.text == ch:
            self.i += 1
            return True
        return False

    def at_clause_boundary(self) -> bool:
        return self.keyword(self.peek()) in _CLAUSE_STARTS or self.at_end()

    # ── query level ──────────────────────────────────────────────
    def parse(self) -> ParsedQuery:
        if not self.tokens:
            raise TaskQueryError("empty query")
        parts: List[List[_Clause]] = []
        union_all: List[bool] = []
        while True:
            parts.append(self.parse_clauses())
            if not self.match_keyword("UNION"):
                break
            union_all.append(self.match_keyword("ALL"))
        if not self.at_end():
            tok = self.peek()
            raise TaskQueryError(
                f"unexpected trailing input {tok.text!r} in: {self.text}"
            )
        return ParsedQuery(parts, union_all)

    def parse_clauses(self) -> List[_Clause]:
        clauses: List[_Clause] = []
        while not self.at_end():
            tok = self.peek()
            kw = self.keyword(tok)
            if kw == "UNION":
                break
            if kw in TASK_WRITE_CLAUSES:
                raise TaskQueryError(
                    f"unsupported clause {kw}: BloodBash queries are read-only ({self.text})"
                )
            if kw in TASK_UNSUPPORTED_CLAUSES:
                raise TaskQueryError(f"unsupported clause {kw} in: {self.text}")
            if kw == "OPTIONAL":
                self.i += 1
                self.expect_keyword("MATCH")
                clauses.append(self.parse_match(optional=True))
            elif kw == "MATCH":
                self.i += 1
                clauses.append(self.parse_match(optional=False))
            elif kw == "WHERE":
                self.i += 1
                clauses.append(_Clause("where", expr=self.parse_expr(), text="WHERE"))
            elif kw == "WITH":
                self.i += 1
                clauses.append(self.parse_projection("with"))
            elif kw == "RETURN":
                self.i += 1
                clauses.append(self.parse_projection("return"))
            elif kw == "UNWIND":
                self.i += 1
                clauses.append(self.parse_unwind())
            elif kw == "ORDER":
                self.i += 1
                self.expect_keyword("BY")
                clauses.append(_Clause("order", order=self.parse_order_items(), text="ORDER BY"))
            elif kw == "LIMIT":
                self.i += 1
                tok = self.advance()
                if tok.kind != "num":
                    raise TaskQueryError(f"LIMIT needs a number, found {tok.text!r}")
                clauses.append(_Clause("limit", limit=int(tok.value), text="LIMIT"))
            elif kw == "SKIP":
                raise TaskQueryError(f"unsupported clause SKIP in: {self.text}")
            else:
                raise TaskQueryError(
                    f"unsupported clause {tok.text!r} in: {self.text}"
                )
        return clauses

    def parse_match(self, optional: bool) -> _Clause:
        path_var = None
        patterns: List[Any] = []
        while True:
            tok = self.peek()
            nxt = self.peek(1)
            if (
                tok is not None and tok.kind == "name"
                and nxt is not None and nxt.text == "="
            ):
                # ``p = pattern`` binds a path variable; tasks project endpoints,
                # so the binding is recorded and the pattern matched normally.
                if path_var is None:
                    path_var = tok.text
                self.i += 2
            patterns.append(self.parse_chain())
            if not self.match_punct(","):
                break
        return _Clause(
            "match", optional=optional, patterns=patterns, path_var=path_var, text="MATCH"
        )

    def parse_chain(self) -> List[Any]:
        tok = self.peek()
        if tok is not None and tok.kind == "name" and tok.text.upper() in (
            "SHORTESTPATH", "ALLSHORTESTPATHS"
        ):
            expr = self.parse_primary()
            return [expr]
        chain: List[Any] = [self.parse_node()]
        while True:
            tok = self.peek()
            if tok is None:
                break
            if tok.text == "<":
                self.i += 1
                self.expect_punct("-")
                rel = self.parse_rel(inbound=True)
                self.expect_punct("-")
                chain.append(rel)
                chain.append(self.parse_node())
            elif tok.text == "-":
                self.i += 1
                rel = self.parse_rel(inbound=False)
                self.expect_punct("-")
                outbound = self.match_punct(">")
                rel.direction = "out" if outbound else "both"
                chain.append(rel)
                chain.append(self.parse_node())
            else:
                break
        return chain

    def parse_node(self) -> _NodePat:
        self.expect_punct("(")
        var = None
        label = None
        props: Dict[str, Any] = {}
        tok = self.peek()
        if tok is not None and tok.kind == "name":
            var = tok.text
            self.i += 1
        if self.match_punct(":"):
            label = self.advance().text
        if self.match_punct("{"):
            props = self.parse_map_body()
        inline_where = None
        if self.match_keyword("WHERE"):
            inline_where = self.parse_expr()
        self.expect_punct(")")
        pat = _NodePat(var, label, props)
        pat.inline_where = inline_where
        return pat

    def parse_rel(self, inbound: bool) -> _RelPat:
        var = None
        types: List[str] = []
        min_hops, max_hops = 1, 1
        if self.match_punct("["):
            tok = self.peek()
            nxt = self.peek(1)
            if (
                tok is not None and tok.kind == "name"
                and nxt is not None and nxt.text in (":", "*", "]", "|")
            ):
                var = tok.text
                self.i += 1
            if self.match_punct(":"):
                types.append(self.advance().text)
                while self.match_punct("|"):
                    self.match_punct(":")
                    types.append(self.advance().text)
            if self.match_punct("*"):
                min_hops, max_hops = self.parse_hop_range()
            self.expect_punct("]")
        return _RelPat(var, types, min_hops, max_hops, "in" if inbound else "out")

    def parse_hop_range(self) -> Tuple[int, int]:
        low = None
        high = None
        tok = self.peek()
        if tok is not None and tok.kind == "num":
            low = int(tok.value)
            self.i += 1
        if self.peek() is not None and self.peek().text == "..":
            self.i += 1
            tok = self.peek()
            if tok is not None and tok.kind == "num":
                high = int(tok.value)
                self.i += 1
        if low is None and high is None:
            return 1, TASK_MAX_HOPS
        if low is None:
            return 1, high
        if high is None:
            return low, TASK_MAX_HOPS
        return low, high

    def parse_map_body(self) -> Dict[str, Any]:
        props: Dict[str, Any] = {}
        if self.match_punct("}"):
            return props
        while True:
            key = self.advance().text
            self.expect_punct(":")
            props[key.lower()] = self.parse_expr()
            if self.match_punct(","):
                continue
            self.expect_punct("}")
            return props

    def parse_projection(self, kind: str) -> _Clause:
        distinct = self.match_keyword("DISTINCT")
        items = [self.parse_return_item()]
        while self.match_punct(","):
            items.append(self.parse_return_item())
        where = None
        order = None
        limit = None
        while True:
            kw = self.keyword(self.peek())
            if kw == "WHERE":
                self.i += 1
                where = self.parse_expr()
            elif kw == "ORDER":
                self.i += 1
                self.expect_keyword("BY")
                order = self.parse_order_items()
            elif kw == "LIMIT":
                self.i += 1
                tok = self.advance()
                limit = int(tok.value)
            else:
                break
        if order and any(_contains_aggregate(e) for e, _d in order):
            # ORDER BY count(...) refers to the projection alias of the same
            # expression in Neo4j; sort by the projected column instead.
            def _norm(text: str) -> str:
                return re.sub(r"[\s()]+", "", str(text)).lower()

            alias_by_text = {
                _norm(item.text): item.name() for item in items if item.alias
            }
            rewritten = []
            for expr, descending in order:
                key = _norm(_expr_text(expr))
                if key in alias_by_text:
                    rewritten.append((("var", alias_by_text[key]), descending))
                else:
                    rewritten.append((expr, descending))
            order = rewritten
        return _Clause(
            kind, items=items, distinct=distinct, where=where, order=order,
            limit=limit, text=kind.upper(),
        )

    def parse_return_item(self) -> _ReturnItem:
        start = self.i
        expr = self.parse_expr()
        text = " ".join(t.text for t in self.tokens[start:self.i]).strip()
        alias = None
        if self.match_keyword("AS"):
            alias = self.advance().text
        return _ReturnItem(expr, alias, text)

    def parse_order_items(self) -> List[Tuple[Any, bool]]:
        out: List[Tuple[Any, bool]] = []
        while True:
            expr = self.parse_expr()
            if self.match_keyword("AS"):
                self.advance()  # ORDER BY alias labels are cosmetic in Neo4j
            descending = False
            if self.match_keyword("DESC", "DESCENDING"):
                descending = True
            else:
                self.match_keyword("ASC", "ASCENDING")
            out.append((expr, descending))
            if not self.match_punct(","):
                return out

    def parse_unwind(self) -> _Clause:
        expr = self.parse_expr()
        self.expect_keyword("AS")
        alias = self.advance().text
        return _Clause("unwind", unwind_expr=expr, unwind_alias=alias, text="UNWIND")

    # ── expressions ──────────────────────────────────────────────
    def parse_expr(self):
        return self.parse_or()

    def parse_or(self):
        left = self.parse_and()
        while self.match_keyword("OR"):
            left = ("or", left, self.parse_and())
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.match_keyword("AND"):
            left = ("and", left, self.parse_not())
        return left

    def parse_not(self):
        if self.match_keyword("NOT"):
            return ("not", self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self):
        left = self.parse_additive()
        tok = self.peek()
        kw = self.keyword(tok)
        if tok is not None and tok.text in ("=", "<>", "<", "<=", ">=", ">", "=~"):
            self.i += 1
            return ("cmp", tok.text, left, self.parse_additive())
        if kw in ("CONTAINS", "IN"):
            self.i += 1
            return ("cmp", kw, left, self.parse_additive())
        if kw == "STARTS":
            self.i += 1
            self.expect_keyword("WITH")
            return ("cmp", "STARTS WITH", left, self.parse_additive())
        if kw == "ENDS":
            self.i += 1
            self.expect_keyword("WITH")
            return ("cmp", "ENDS WITH", left, self.parse_additive())
        if kw == "IS":
            self.i += 1
            negate = self.match_keyword("NOT")
            self.expect_keyword("NULL")
            return ("isnull", left, negate)
        return left

    def parse_additive(self):
        left = self.parse_multiplicative()
        while True:
            tok = self.peek()
            if tok is None or tok.text not in ("+", "-"):
                return left
            self.i += 1
            left = ("arith", tok.text, left, self.parse_multiplicative())

    def parse_multiplicative(self):
        left = self.parse_unary()
        while True:
            tok = self.peek()
            if tok is None or tok.text not in ("*", "/", "%"):
                return left
            self.i += 1
            left = ("arith", tok.text, left, self.parse_unary())

    def parse_unary(self):
        if self.peek() is not None and self.peek().text == "-":
            self.i += 1
            return ("neg", self.parse_unary())
        if self.peek() is not None and self.peek().text == "+":
            self.i += 1
            return self.parse_unary()
        return self.parse_primary()

    def parse_primary(self):
        tok = self.advance()
        if tok.kind == "str":
            return ("lit", tok.value)
        if tok.kind == "num":
            return ("lit", tok.value)
        if tok.kind == "param":
            return ("param", tok.value)
        if tok.text == "(":
            expr = self.parse_expr()
            self.expect_punct(")")
            return expr
        if tok.text == "[":
            items = []
            if not self.match_punct("]"):
                items.append(self.parse_expr())
                while self.match_punct(","):
                    items.append(self.parse_expr())
                self.expect_punct("]")
            return ("list", items)
        if tok.text == "{":
            body = self.parse_map_body()
            return ("map", body)
        if tok.kind != "name":
            raise TaskQueryError(f"unexpected token {tok.text!r} in: {self.text}")
        name = tok.text
        upper = name.upper()
        if upper == "TRUE":
            return ("lit", True)
        if upper == "FALSE":
            return ("lit", False)
        if upper == "NULL":
            return ("lit", None)
        if upper in ("SHORTESTPATH", "ALLSHORTESTPATHS") and self.peek() is not None and self.peek().text == "(":
            self.i += 1
            chain = self.parse_chain()
            self.expect_punct(")")
            return ("pathfn", upper, chain)
        if upper in ("ANY", "ALL", "NONE", "SINGLE") and self.peek() is not None and self.peek().text == "(":
            self.i += 1
            var = self.advance().text
            self.expect_keyword("IN")
            coll = self.parse_expr()
            predicate = None
            if self.match_keyword("WHERE"):
                predicate = self.parse_expr()
            self.expect_punct(")")
            return ("quant", upper, var, coll, predicate)
        if upper == "EXISTS" and self.peek() is not None and self.peek().text == "(":
            save = self.i
            self.i += 1
            if self.peek() is not None and self.peek().text == "(":
                chain = self.parse_chain()
                self.expect_punct(")")
                return ("exists_pattern", chain)
            self.i = save
        if self.peek() is not None and self.peek().text == "(":
            self.i += 1
            args = []
            distinct = self.match_keyword("DISTINCT")
            if self.peek() is not None and self.peek().text == "*":
                self.i += 1
                args.append(("star",))
                self.expect_punct(")")
            elif self.match_punct(")"):
                pass
            else:
                args.append(self.parse_expr())
                while self.match_punct(","):
                    args.append(self.parse_expr())
                self.expect_punct(")")
            return self.parse_postfix(("func", name, args, distinct))
        node = ("var", name)
        return self.parse_postfix(node)

    def parse_postfix(self, node):
        while True:
            nxt = self.peek()
            if nxt is not None and nxt.text == ".":
                self.i += 1
                prop = self.advance()
                node = ("prop", node, prop.text)
            elif nxt is not None and nxt.text == "[":
                self.i += 1
                index = self.parse_expr()
                self.expect_punct("]")
                node = ("index", node, index)
            else:
                return node


def parse_cypher(text: str) -> ParsedQuery:
    """Parse a task query. Raises ``TaskQueryError`` for unsupported constructs."""
    return _QueryParser(text).parse()


# ── evaluation ───────────────────────────────────────────────────
def _prop_value(P, ref, prop: str):
    if isinstance(ref, _DateTime):
        if prop.lower() == "epochseconds":
            return ref.epoch_seconds
        return None
    if isinstance(ref, _RelRef):
        if prop in ref.attrs:
            return ref.attrs[prop]
        return ref.attrs.get(prop.lower())
    if not isinstance(ref, _NodeRef):
        return None
    props = (P.nodes.get(ref.oid) or {}).get("props") or {}
    if prop in props:
        return props[prop]
    return props.get(prop.lower())


def _is_node_value(value) -> bool:
    return isinstance(value, _NodeRef)


def _render(P, value):
    """For display: nodes become their name, relationships their type."""
    if isinstance(value, _NodeRef):
        return (P.nodes.get(value.oid) or {}).get("name") or value.oid
    if isinstance(value, _RelRef):
        return value.rel_type
    if isinstance(value, _DateTime):
        return value.iso()
    if isinstance(value, list):
        return [_render(P, v) for v in value]
    return value


def _truthy(value) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value != ""
    if isinstance(value, list):
        return len(value) > 0
    return True


def _compare(op: str, left, right) -> bool:
    if op == "=":
        return left == right
    if op == "<>":
        return left != right
    if op in ("<", "<=", ">", ">="):
        if left is None or right is None:
            return False
        try:
            if op == "<":
                return left < right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            return left >= right
        except TypeError:
            return False
    if op == "=~":
        if left is None or right is None:
            return False
        try:
            return re.fullmatch(str(right), str(left)) is not None
        except re.error as exc:
            raise TaskQueryError(f"bad regular expression {right!r}: {exc}") from exc
    if op == "CONTAINS":
        return left is not None and right is not None and str(right) in str(left)
    if op == "STARTS WITH":
        return left is not None and right is not None and str(left).startswith(str(right))
    if op == "ENDS WITH":
        return left is not None and right is not None and str(left).endswith(str(right))
    if op == "IN":
        if not isinstance(right, list):
            return False
        return left in right
    raise TaskQueryError(f"unsupported comparison operator {op}")


def _eval_expr(P, expr, row: Dict[str, Any]):
    kind = expr[0]
    if kind == "lit":
        return expr[1]
    if kind == "param":
        raise TaskQueryError(f"query parameters are not supported: ${expr[1]}")
    if kind == "var":
        return row.get(expr[1])
    if kind == "prop":
        base = _eval_expr(P, expr[1], row)
        return _prop_value(P, base, expr[2])
    if kind == "index":
        base = _eval_expr(P, expr[1], row)
        idx = _eval_expr(P, expr[2], row)
        if isinstance(base, list) and isinstance(idx, int):
            return base[idx] if -len(base) <= idx < len(base) else None
        return None
    if kind == "list":
        return [_eval_expr(P, e, row) for e in expr[1]]
    if kind == "map":
        return {k: _eval_expr(P, v, row) for k, v in expr[1].items()}
    if kind == "and":
        return _truthy(_eval_expr(P, expr[1], row)) and _truthy(_eval_expr(P, expr[2], row))
    if kind == "or":
        return _truthy(_eval_expr(P, expr[1], row)) or _truthy(_eval_expr(P, expr[2], row))
    if kind == "not":
        return not _truthy(_eval_expr(P, expr[1], row))
    if kind == "neg":
        value = _eval_expr(P, expr[1], row)
        return -value if isinstance(value, (int, float)) else value
    if kind == "isnull":
        is_null = _eval_expr(P, expr[1], row) is None
        return (not is_null) if expr[2] else is_null
    if kind == "cmp":
        return _compare(expr[1], _eval_expr(P, expr[2], row), _eval_expr(P, expr[3], row))
    if kind == "arith":
        return _arith(expr[1], _eval_expr(P, expr[2], row), _eval_expr(P, expr[3], row))
    if kind == "quant":
        name, var, coll_expr, predicate = expr[1], expr[2], expr[3], expr[4]
        coll = _eval_expr(P, coll_expr, row)
        if not isinstance(coll, list):
            coll = [coll] if coll is not None else []
        results = []
        for element in coll:
            local = dict(row)
            local[var] = element
            results.append(_truthy(_eval_expr(P, predicate, local)) if predicate else bool(element))
        if name == "ANY":
            return any(results)
        if name == "ALL":
            return all(results)
        if name == "NONE":
            return not any(results)
        return sum(1 for r in results if r) == 1
    if kind == "exists_pattern":
        return bool(_match_chain(P, expr[1], row))
    if kind == "pathfn":
        raise TaskQueryError("shortestPath() is only valid as a MATCH path")
    if kind == "func":
        return _call_function(P, expr[1], expr[2], expr[3], row)
    raise TaskQueryError(f"unsupported expression {kind}")


def _arith(op: str, left, right):
    if op == "+":
        if isinstance(left, list) and isinstance(right, list):
            return left + right
        if isinstance(left, list):
            return left + [right]
        if isinstance(right, list):
            return [left] + right
        if left is None or right is None:
            return None
        if isinstance(left, str) or isinstance(right, str):
            return f"{left}{right}"
        return left + right
    if left is None or right is None:
        return None
    if op == "-":
        return left - right
    if op == "*":
        return left * right
    if op == "/":
        return left / right if right else None
    if op == "%":
        return left % right if right else None
    raise TaskQueryError(f"unsupported arithmetic operator {op}")


def _call_function(P, name: str, args, distinct: bool, row):
    key = name.lower()
    if key in TASK_AGGREGATES:
        raise TaskQueryError(f"aggregate {name} used outside a projection")
    values = [_eval_expr(P, a, row) for a in args]
    if key == "labels":
        ref = values[0] if values else None
        if not isinstance(ref, _NodeRef):
            return []
        return list((P.nodes.get(ref.oid) or {}).get("labels") or [])
    if key == "type":
        ref = values[0] if values else None
        return ref.rel_type if isinstance(ref, _RelRef) else None
    if key == "head":
        seq = values[0] if values else None
        if isinstance(seq, list):
            return seq[0] if seq else None
        return None
    if key == "last":
        seq = values[0] if values else None
        return seq[-1] if isinstance(seq, list) and seq else None
    if key in ("size", "length"):
        seq = values[0] if values else None
        return len(seq) if isinstance(seq, (list, str)) else None
    if key == "keys":
        ref = values[0] if values else None
        if isinstance(ref, _NodeRef):
            return sorted(((P.nodes.get(ref.oid) or {}).get("props") or {}).keys())
        return []
    if key == "properties":
        ref = values[0] if values else None
        if isinstance(ref, _NodeRef):
            return dict((P.nodes.get(ref.oid) or {}).get("props") or {})
        return {}
    if key == "toupper":
        return str(values[0]).upper() if values and values[0] is not None else None
    if key == "tolower":
        return str(values[0]).lower() if values and values[0] is not None else None
    if key == "tointeger":
        if values and values[0] is not None:
            try:
                return int(float(values[0]))
            except (TypeError, ValueError):
                return None
        return None
    if key == "tofloat":
        try:
            return float(values[0]) if values and values[0] is not None else None
        except (TypeError, ValueError):
            return None
    if key == "tostring":
        if not values or values[0] is None:
            return None
        value = values[0]
        if isinstance(value, _DateTime):
            return value.iso()
        return str(_render(P, value))
    if key == "coalesce":
        for value in values:
            if value is not None:
                return value
        return None
    if key == "datetime":
        spec = values[0] if values else None
        epoch = None
        if isinstance(spec, dict):
            epoch = spec.get("epochSeconds", spec.get("epochseconds"))
        elif isinstance(spec, (int, float)):
            epoch = spec
        elif spec is None:
            epoch = time.time()
        return _DateTime(epoch)
    if key == "timestamp":
        return int(time.time() * 1000)
    if key == "exists":
        return values[0] is not None if values else False
    if key == "nodes":
        return values[0] if values else []
    if key == "relationships":
        return []
    if key == "range":
        if len(values) >= 2:
            start, end = int(values[0]), int(values[1])
            return list(range(start, end + 1))
        return []
    raise TaskQueryError(f"unsupported function {name} in: {_current_query_text()}")


_CURRENT_QUERY = {"text": ""}


def _current_query_text() -> str:
    return _CURRENT_QUERY["text"]


# ── pattern matching ─────────────────────────────────────────────
def _node_matches(P, pat: _NodePat, ref, row) -> bool:
    if pat.inline_where is not None:
        local = dict(row)
        if pat.var:
            local[pat.var] = ref
        if not _truthy(_eval_expr(P, pat.inline_where, local)):
            return False
    data = P.nodes.get(ref.oid) or {}
    if pat.label:
        labels = [str(l).lower() for l in (data.get("labels") or [])]
        if pat.label.lower() not in labels:
            return False
    props = data.get("props") or {}
    for key, expr in (pat.props or {}).items():
        expected = _eval_expr(P, expr, row) if isinstance(expr, tuple) else expr
        actual = props.get(key.lower())
        if isinstance(expected, bool):
            if bool(actual) != expected:
                return False
        elif actual != expected:
            return False
    return True


def _edge_candidates(P, cur: _NodeRef, rel: _RelPat):
    if rel.direction == "out":
        edges = P.out_edges(cur.oid, keys=True, data=True)
        pairs = [((v), data) for _u, v, _k, data in edges]
    elif rel.direction == "in":
        edges = P.in_edges(cur.oid, keys=True, data=True)
        pairs = [((u), data) for u, _v, _k, data in edges]
    else:
        edges = list(P.out_edges(cur.oid, keys=True, data=True))
        edges += [(_v, _u, k, d) for _u, _v, k, d in P.in_edges(cur.oid, keys=True, data=True)]
        pairs = [((other), data) for _a, other, _k, data in edges]
    for other, data in pairs:
        rel_type = str((data or {}).get("rel_type") or (data or {}).get("label") or "")
        if rel.types and rel_type not in rel.types and rel_type.upper() not in {t.upper() for t in rel.types}:
            continue
        yield _NodeRef(other), _RelRef(rel_type, data or {})


def _expand(P, start: _NodeRef, rel: _RelPat):
    """Yield ``(endpoint, relationship)`` pairs within the hop range."""
    wanted = {t.upper() for t in rel.types}
    min_hops = max(0, rel.min_hops)
    max_hops = max(min_hops, rel.max_hops)
    if min_hops == 0:
        yield start, _RelRef(rel.types[0] if rel.types else "", {})
    if max_hops == 0:
        return
    frontier = [(start, None)]
    seen_depth = {start.oid: 0}
    for depth in range(1, max_hops + 1):
        nxt = []
        for node, _ in frontier:
            for endpoint, relref in _edge_candidates(P, node, rel):
                if wanted and relref.rel_type.upper() not in wanted:
                    continue
                if depth >= min_hops:
                    yield endpoint, relref
                if seen_depth.get(endpoint.oid, 10 ** 9) <= depth:
                    continue
                seen_depth[endpoint.oid] = depth
                nxt.append((endpoint, relref))
        frontier = nxt
        if not frontier:
            return


def _path_fn_rows(P, name: str, inner_chain, base_row) -> List[Dict[str, Any]]:
    """Rows for ``shortestPath`` / ``allShortestPaths`` over one pattern.

    Each reachable endpoint pair is emitted once. ``shortestPath`` keeps only
    the endpoints at the minimum hop count; ``allShortestPaths`` keeps every
    endpoint reachable within the same bound. Tasks project endpoint variables,
    so the path itself is not needed.
    """
    if len(inner_chain) != 3:
        raise TaskQueryError(
            f"{name}() needs a single relationship pattern in: {_current_query_text()}"
        )
    start_pat, rel, end_pat = inner_chain
    if not isinstance(start_pat, _NodePat) or not isinstance(end_pat, _NodePat):
        raise TaskQueryError(
            f"{name}() needs node patterns on both ends in: {_current_query_text()}"
        )
    wanted = {t.upper() for t in rel.types}
    max_hops = max(1, min(rel.max_hops or TASK_MAX_HOPS, TASK_MAX_HOPS))
    out: List[Dict[str, Any]] = []

    def endpoints(start_ref):
        """Hop distance for every endpoint reachable from ``start_ref``."""
        distances = {}
        frontier = [start_ref]
        seen = {start_ref.oid}
        for depth in range(1, max_hops + 1):
            nxt = []
            for node in frontier:
                for endpoint, relref in _edge_candidates(P, node, rel):
                    if wanted and relref.rel_type.upper() not in wanted:
                        continue
                    if endpoint.oid in seen:
                        continue
                    seen.add(endpoint.oid)
                    distances.setdefault(depth, []).append(endpoint)
                    nxt.append(endpoint)
            frontier = nxt
            if not frontier:
                break
        return distances

    bound_start = base_row.get(start_pat.var) if start_pat.var else None
    bound_end = base_row.get(end_pat.var) if end_pat.var else None
    candidate_starts = (
        [bound_start] if isinstance(bound_start, _NodeRef) else [
            _NodeRef(oid) for oid in P.nodes
        ]
    )
    for start_ref in candidate_starts:
        if not _node_matches(P, start_pat, start_ref, base_row):
            continue
        distances = endpoints(start_ref)
        if not distances:
            continue
        # Neo4j expands shortestPath over every (start, end) pair, so with both
        # endpoints unbound the projected result is plain reachability within
        # the hop bound. Task lists only project endpoints, never the path.
        for level in sorted(distances):
            for endpoint in distances[level]:
                if isinstance(bound_end, _NodeRef) and endpoint != bound_end:
                    continue
                if not _node_matches(P, end_pat, endpoint, base_row):
                    continue
                row = dict(base_row)
                if start_pat.var:
                    row[start_pat.var] = start_ref
                if end_pat.var:
                    row[end_pat.var] = endpoint
                out.append(row)
    return out


def _match_chain(P, chain, base_row) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if len(chain) == 1 and isinstance(chain[0], tuple) and chain[0][0] == "pathfn":
        return _path_fn_rows(P, chain[0][1], chain[0][2], base_row)

    def rec(pos: int, bindings: Dict[str, Any], cur: Optional[_NodeRef]):
        if pos >= len(chain):
            results.append(dict(bindings))
            return
        pat = chain[pos]
        if pos == 0:
            bound = bindings.get(pat.var) if pat.var else None
            if isinstance(bound, _NodeRef):
                if _node_matches(P, pat, bound, bindings):
                    rec(1, bindings, bound)
                return
            for oid in P.nodes:
                ref = _NodeRef(oid)
                if not _node_matches(P, pat, ref, bindings):
                    continue
                local = dict(bindings)
                if pat.var:
                    local[pat.var] = ref
                rec(1, local, ref)
            return
        rel = chain[pos]
        nxt = chain[pos + 1]
        for endpoint, relref in _expand(P, cur, rel):
            if not _node_matches(P, nxt, endpoint, bindings):
                continue
            local = dict(bindings)
            if rel.var:
                local[rel.var] = relref
            if nxt.var:
                if nxt.var in local and local[nxt.var] != endpoint:
                    continue
                local[nxt.var] = endpoint
            rec(pos + 2, local, endpoint)

    rec(0, dict(base_row), None)
    return results


# ── clause execution ────────────────────────────────────────────
def _rows_from_chain(P, chain, rows) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in rows:
        out.extend(_match_chain(P, chain, row))
    return out


def _apply_match(P, clause: _Clause, rows) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in rows:
        produced: List[Dict[str, Any]] = [dict(row)]
        for chain in clause.patterns:
            produced = _rows_from_chain(P, chain, produced)
            if not produced:
                break
        if clause.path_var:
            for item in produced:
                item[clause.path_var] = []
        if produced:
            out.extend(produced)
        elif clause.optional:
            out.append(dict(row))
    return out


def _apply_where(P, expr, rows) -> List[Dict[str, Any]]:
    return [row for row in rows if _truthy(_eval_expr(P, expr, row))]


def _is_aggregate(expr) -> bool:
    if expr[0] == "func" and expr[1].lower() in TASK_AGGREGATES:
        return True
    return False


def _aggregate(P, expr, rows) -> Any:
    name = expr[1].lower()
    distinct = expr[3]
    star = bool(expr[2]) and expr[2][0] == ("star",)
    if star:
        return len(rows)
    values = []
    for row in rows:
        value = _eval_expr(P, expr[2][0], row)
        if value is None:
            continue
        values.append(value)
    if distinct:
        deduped = []
        for value in values:
            if value not in deduped:
                deduped.append(value)
        values = deduped
    if name == "count":
        return len(values)
    if name == "collect":
        return values
    if name == "sum":
        return sum(values) if values else 0
    if name == "avg":
        return (sum(values) / len(values)) if values else None
    if name == "min":
        return min(values) if values else None
    if name == "max":
        return max(values) if values else None
    raise TaskQueryError(f"unsupported aggregate {expr[1]}")


def _expr_text(expr) -> str:
    """Best-effort source-shaped text for an expression, used for alias matching."""
    kind = expr[0]
    if kind in ("lit",):
        return repr(expr[1])
    if kind == "var":
        return expr[1]
    if kind == "prop":
        return f"{_expr_text(expr[1])}.{expr[2]}"
    if kind == "func":
        inner = ", ".join(_expr_text(a) for a in expr[2])
        prefix = "DISTINCT " if expr[3] else ""
        return f"{expr[1]}({prefix}{inner})"
    if kind == "cmp":
        return f"{_expr_text(expr[2])} {expr[1]} {_expr_text(expr[3])}"
    return kind


def _contains_aggregate(expr) -> bool:
    if _is_aggregate(expr):
        return True
    if not isinstance(expr, tuple):
        return False
    for part in expr[1:]:
        if isinstance(part, tuple) and _contains_aggregate(part):
            return True
        if isinstance(part, list) and any(
            isinstance(x, tuple) and _contains_aggregate(x) for x in part
        ):
            return True
    return False


def _iter_aggregate_exprs(expr):
    if _is_aggregate(expr):
        yield expr
        return
    if not isinstance(expr, tuple):
        return
    for part in expr[1:]:
        if isinstance(part, tuple):
            yield from _iter_aggregate_exprs(part)


def _materialize_aggregates(P, expr, rows):
    """Replace aggregate sub-expressions with literals computed over ``rows``.

    ``head(collect(x))`` is common in task lists, so aggregates must work
    anywhere inside a projection expression, not only at the top level.
    """
    if _is_aggregate(expr):
        return ("lit", _aggregate(P, expr, rows))
    kind = expr[0]
    if kind == "func":
        return ("func", expr[1], [_materialize_aggregates(P, a, rows) for a in expr[2]], expr[3])
    if kind in ("cmp",):
        return ("cmp", expr[1], _materialize_aggregates(P, expr[2], rows), _materialize_aggregates(P, expr[3], rows))
    if kind in ("and", "or"):
        return (kind, _materialize_aggregates(P, expr[1], rows), _materialize_aggregates(P, expr[2], rows))
    if kind == "arith":
        return ("arith", expr[1], _materialize_aggregates(P, expr[2], rows), _materialize_aggregates(P, expr[3], rows))
    if kind == "not":
        return ("not", _materialize_aggregates(P, expr[1], rows))
    if kind == "isnull":
        return ("isnull", _materialize_aggregates(P, expr[1], rows), expr[2])
    if kind == "list":
        return ("list", [_materialize_aggregates(P, e, rows) for e in expr[1]])
    return expr


def _group_key(values) -> tuple:
    """Hashable stand-in for a grouping tuple.

    ``labels(x)`` and ``collect(x)`` yield lists, so the grouping key must be
    built from a stable representation while the row keeps the real values.
    """
    key = []
    for value in values:
        if isinstance(value, (list, dict)):
            key.append(repr(value))
        else:
            key.append(value)
    return tuple(key)


def _project(P, clause: _Clause, rows) -> Tuple[List[str], List[Dict[str, Any]]]:
    items: List[_ReturnItem] = list(clause.items or [])
    columns = [item.name() for item in items]
    aggregated = any(_contains_aggregate(item.expr) for item in items)
    out: List[Dict[str, Any]] = []
    if aggregated:
        group_items = [item for item in items if not _contains_aggregate(item.expr)]
        groups: Dict[tuple, List[Dict[str, Any]]] = {}
        group_values: Dict[tuple, tuple] = {}
        for row in rows:
            values = tuple(
                _render(P, _eval_expr(P, item.expr, row)) for item in group_items
            )
            key = _group_key(values)
            groups.setdefault(key, []).append(row)
            group_values.setdefault(key, values)
        for key, group_rows in groups.items():
            combined = dict(group_rows[0])
            for item, value in zip(group_items, group_values[key]):
                combined[item.name()] = value
            for item in items:
                if _is_aggregate(item.expr):
                    combined[item.name()] = _aggregate(P, item.expr, group_rows)
                elif _contains_aggregate(item.expr):
                    materialized = _materialize_aggregates(P, item.expr, group_rows)
                    combined[item.name()] = _eval_expr(P, materialized, combined)
            out.append(combined)
    else:
        for row in rows:
            combined = dict(row)
            for item in items:
                combined[item.name()] = _eval_expr(P, item.expr, row)
            out.append(combined)
    if clause.distinct:
        seen = set()
        deduped = []
        for row in out:
            key = tuple(repr(row.get(col)) for col in columns)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(row)
        out = deduped
    return columns, out


def _sort_rows(P, rows, order) -> List[Dict[str, Any]]:
    for expr, descending in reversed(list(order or [])):
        def key(row, expr=expr):
            value = _eval_expr(P, expr, row)
            if isinstance(value, _NodeRef):
                return (0, str((P.nodes.get(value.oid) or {}).get("name") or ""))
            if value is None:
                return (2, "")
            if isinstance(value, (int, float)):
                return (1, value)
            return (0, str(value))

        rows = sorted(rows, key=key, reverse=descending)
    return rows


def _apply_unwind(P, clause: _Clause, rows) -> List[Dict[str, Any]]:
    out = []
    for row in rows:
        value = _eval_expr(P, clause.unwind_expr, row)
        if not isinstance(value, list):
            if value is None:
                continue
            value = [value]
        for element in value:
            local = dict(row)
            local[clause.unwind_alias] = element
            out.append(local)
    return out


def _run_part(P, clauses: List[_Clause], seed_rows) -> Tuple[List[str], List[Dict[str, Any]]]:
    rows = list(seed_rows)
    columns: List[str] = []
    for clause in clauses:
        if clause.kind == "match":
            rows = _apply_match(P, clause, rows)
        elif clause.kind == "where":
            rows = _apply_where(P, clause.expr, rows)
        elif clause.kind == "with":
            cols, rows = _project(P, clause, rows)
            if clause.where is not None:
                rows = _apply_where(P, clause.where, rows)
            if clause.order:
                rows = _sort_rows(P, rows, clause.order)
            if clause.limit is not None:
                rows = rows[: clause.limit]
            rows = [
                {k: v for k, v in row.items() if k in set(cols)}
                for row in rows
            ]
            columns = cols
        elif clause.kind == "unwind":
            rows = _apply_unwind(P, clause, rows)
        elif clause.kind == "return":
            columns, rows = _project(P, clause, rows)
            if clause.order:
                rows = _sort_rows(P, rows, clause.order)
            if clause.limit is not None:
                rows = rows[: clause.limit]
        elif clause.kind == "order":
            rows = _sort_rows(P, rows, clause.order)
        elif clause.kind == "limit":
            rows = rows[: clause.limit]
        else:
            raise TaskQueryError(f"unsupported clause {clause.kind}")
    return columns, rows


def execute_task_query(query: str, projection) -> TaskResult:
    """Run one task query against the projection and return its rows."""
    text = (query or "").strip()
    _CURRENT_QUERY["text"] = text
    if not text:
        raise TaskQueryError("empty query")
    if projection is None:
        raise TaskQueryError("no graph available for query")
    parsed = parse_cypher(text)
    columns: List[str] = []
    all_rows: List[List[Any]] = []
    for index, part in enumerate(parsed.parts):
        cols, rows = _run_part(projection, part, [{}])
        if not columns:
            columns = cols
        elif cols != columns:
            raise TaskQueryError("UNION parts must return the same columns")
        part_rows = [
            [_render(projection, row.get(col)) for col in columns] for row in rows
        ]
        if index > 0 and not parsed.union_all[index - 1]:
            seen = {tuple(repr(c) for c in r) for r in all_rows}
            part_rows = [r for r in part_rows if tuple(repr(c) for c in r) not in seen]
        all_rows.extend(part_rows)
    return TaskResult(title="", columns=columns, rows=all_rows, query=text)


def list_bundled_task_lists() -> List[Dict[str, str]]:
    """Example task lists shipped under ``tasks/`` (MIT, authored for BloodBash)."""
    directory = _builtin_tasks_dir()
    rows: List[Dict[str, str]] = []
    if not directory.is_dir():
        return rows
    for path in sorted(directory.glob("*.tasks")):
        rows.append({
            "name": path.name,
            "path": str(path),
            "tasks": str(len(parse_task_file(str(path)))),
        })
    return rows


def print_bundled_task_lists() -> None:
    rows = list_bundled_task_lists()
    if not rows:
        console.print("[yellow]No example task lists found under tasks/[/yellow]")
        return
    table = Table(title="Example task lists", show_header=True, header_style="bold cyan")
    table.add_column("File")
    table.add_column("Tasks", justify="right")
    table.add_column("Path")
    for row in rows:
        table.add_row(row["name"], row["tasks"], row["path"])
    console.print(table)
    console.print(
        "[dim]Run one with: bloodbash DIR --tasks "
        f"{rows[0]['path']} --tasks-out ./task-reports[/dim]"
    )


def _recording_executor(execute, failures: List[str]):
    """Wrap an executor so failed task titles can drive ``--tasks-strict``."""
    def _run(query, projection=None):
        try:
            return execute(query, projection)
        except Exception as exc:
            failures.append(str(exc))
            raise
    return _run


def _builtin_tasks_dir() -> Path:
    try:
        base = Path(__file__).resolve().parent
    except NameError:
        base = Path.cwd()
    return base / "tasks"


def run_tasks_for_cli(
    paths: Sequence[str],
    G,
    export_dir: str,
    strict: bool = False,
    fmt_override: Optional[str] = None,
    owned=None,
    domain_filter=None,
) -> List[str]:
    """Parse and run every list into one output directory.

    ``strict`` turns a parse or query failure into an exception so the CLI can
    exit non-zero; the default matches PlumHound and keeps going.
    """
    specs: List[TaskSpec] = []
    parse_errors: List[str] = []
    for path in paths:
        file_specs = parse_task_file(path)
        for spec in file_specs:
            if not spec.ok:
                parse_errors.append(f"{path}:{spec.line_no}: {spec.error}")
            if fmt_override and spec.ok:
                spec.fmt = fmt_override
        specs.extend(file_specs)
    if parse_errors:
        for line in parse_errors:
            console.print(f"[yellow]{rich_escape(line)}[/yellow]")
        if strict:
            raise TaskListError(f"{len(parse_errors)} task line(s) could not be parsed")
    if not specs:
        console.print("[yellow]No tasks found in the supplied list(s)[/yellow]")
        return []
    execute = default_task_executor(G, owned=owned, domain_filter=domain_filter)
    failures: List[str] = []
    wrapped = _recording_executor(execute, failures)
    written = run_task_specs(
        specs,
        G,
        export_dir,
        execute=wrapped,
        owned=owned,
        domain_filter=domain_filter,
    )
    if strict and failures:
        raise TaskQueryError(
            f"{len(failures)} task(s) failed: " + "; ".join(failures[:5])
        )
    console.print(
        f"[green]Task reports written:[/green] {os.path.abspath(export_dir)} "
        f"({len(written)} file(s))"
    )
    return written


def format_path(G, path):
    if not path or len(path) < 1:
        return "[dim]Invalid path[/dim]"
    if len(path) == 1:
        return f"[bold cyan]{G.nodes[path[0]].get('name', path[0])}[/bold cyan] (self)"
    parts = []
    for i in range(len(path)-1):
        u, v = path[i], path[i+1]
        edges = G.get_edge_data(u, v)
        label = next(iter(edges.values()))['label'] if edges else '???'
        uname = G.nodes[u].get('name', u) if u in G.nodes else u
        parts.append(f"[bold cyan]{uname}[/bold cyan] --[[yellow]{label}[/yellow]]-->")
    last = path[-1]
    lname = G.nodes[last].get('name', last) if last in G.nodes else last
    parts.append(f"[bold red]{lname}[/bold red]")
    return " ".join(parts)
def get_indirect_paths(G, source, target, max_depth=5):
    paths = []
    if source not in G or target not in G:
        return []
    try:
        for path in nx.all_simple_paths(G, source, target, cutoff=max_depth):
            if len(path) > 2:
                paths.append(path)
        return paths[:5]
    except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError):
        return []
# ────────────────────────────────────────────────
# All analysis functions (unchanged except where noted)
# ────────────────────────────────────────────────
# Patterns that look like secrets in AD description (avoid ticket text FPs like "account: 138894")
PASSWORD_IN_DESC_PATTERNS = (
    r"\bpassword\s*[:=]\s*\S+",
    r"\bpwd\s*[:=]\s*\S+",
    r"\bpass(?:word)?\s*[:=]\s*\S+",
    r"\bcredentials?\s*[:=]\s*\S+",
    r"\bsecret\s*[:=]\s*\S+",
    r"\bpasswd\s*[:=]\s*\S+",
)


def print_password_in_descriptions(G, domain_filter=None):
    sec = DeferredSection("Passwords in User Descriptions (AD)")
    found = False
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):  # Skip Azure for AD-specific checks
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() == 'user':
            props = d.get('props') or {}
            description = props.get('description') or ''
            if description:
                for pattern in PASSWORD_IN_DESC_PATTERNS:
                    if re.search(pattern, description, re.IGNORECASE):
                        found = True
                        sec.mark()
                        console.print(
                            f"[yellow]Potential password in description[/yellow]: "
                            f"[green]{rich_escape(str(d['name']))}[/green] - "
                            f"'{rich_escape(str(description))}'"
                        )
                        add_finding(
                            "Password in Description",
                            f"User {d['name']} has potential password in description",
                            score=6,
                        )
                        break
    if found:
        print_abuse_panel("Password in Description")
    else:
        sec.empty("No passwords detected in user descriptions")

def print_password_never_expires(G, domain_filter=None):
    sec = DeferredSection("Users with 'Password Never Expires' Set (AD)")
    found = False
    hits = 0
    max_display = 50
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() != 'user':
            continue
        props = d.get('props') or {}
        # SharpHound CE uses pwdneverexpires; also accept UAC DONT_EXPIRE_PASSWORD
        password_never_expires = get_bool_prop_ci(
            props, ['passwordneverexpires', 'PasswordNeverExpires', 'pwdneverexpires']
        )
        if not password_never_expires:
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            try:
                password_never_expires = bool(int(uac_raw) & 0x10000)
            except (TypeError, ValueError):
                pass
        if password_never_expires and _account_is_enabled(props):
            name = d.get('name') or ''
            # krbtgt / well-known system accounts are expected noise
            sam = _principal_sam(name)
            if sam in ('krbtgt',) or name.upper().startswith('KRBTGT@'):
                continue
            if _is_default_high_priv_name(name) and 'admin' in sam:
                # keep DA users if flagged PNE — still report
                pass
            found = True
            hits += 1
            sec.mark()
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            uac_str = f" | UAC: {decode_uac(uac_raw)}" if uac_raw is not None else ""
            if hits <= max_display:
                console.print(f"[yellow]Password Never Expires enabled[/yellow]: [green]{d['name']}[/green]{uac_str}")
            # Cap individual findings; summarize large domains
            if hits <= 15:
                add_finding("Password Never Expires", f"User {d['name']} has 'Password Never Expires' set")
    if hits > max_display:
        console.print(f"  [dim]... and {hits - max_display} more[/dim]")
    if hits > 15:
        add_finding(
            "Password Never Expires",
            f"{hits} enabled users have Password Never Expires (list truncated in findings)",
            score=4,
        )
    if found:
        console.print(Panel("[bold yellow]Impact:[/bold yellow] Passwords may never expire, leading to old/weak passwords persisting indefinitely.\n[bold]Mitigation:[/bold] Review and enforce password policies; consider resetting passwords for affected accounts.\n[bold]Tools:[/bold] Use PowerShell (Get-ADUser) or AD tools to audit.", title="Abuse Suggestions: Password Never Expires", border_style="yellow"))
    else:
        sec.empty("No users with 'Password Never Expires' found")

def print_password_not_required(G, domain_filter=None):
    sec = DeferredSection("Users with 'Password Not Required' Set (AD)")
    found = False
    hits = 0
    max_display = 50
    # Hygiene: few detail findings + one summary (collapse_findings also caps)
    max_detail_findings = 15
    samples = []
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() != 'user':
            continue
        props = d.get('props') or {}
        # SharpHound CE uses passwordnotreqd; also accept UAC PASSWD_NOTREQD
        password_not_required = get_bool_prop_ci(
            props, ['passwordnotrequired', 'PasswordNotRequired', 'passwordnotreqd']
        )
        if not password_not_required:
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            try:
                password_not_required = bool(int(uac_raw) & 0x20)
            except (TypeError, ValueError):
                pass
        if password_not_required and _account_is_enabled(props):
            found = True
            hits += 1
            sec.mark()
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            uac_str = f" | UAC: {decode_uac(uac_raw)}" if uac_raw is not None else ""
            if hits <= max_display:
                console.print(
                    f"[red]Password Not Required enabled[/red]: "
                    f"[green]{d['name']}[/green]{uac_str}"
                )
            if hits <= max_detail_findings:
                samples.append(d['name'])
                add_finding(
                    "Password Not Required",
                    f"User {d['name']} has 'Password Not Required' set",
                )
    if hits > max_display:
        console.print(f"  [dim]... and {hits - max_display} more[/dim]")
    if hits > max_detail_findings:
        add_finding(
            "Password Not Required",
            f"{hits} enabled users have Password Not Required "
            f"(showing {max_detail_findings} samples; use --export json for more)",
            score=8,
        )
    elif hits:
        console.print(f"[dim]Found {hits} enabled user(s) with Password Not Required[/dim]")
    if found:
        console.print(Panel("[bold red]Impact:[/bold red] No password required for login, enabling easy account takeover or unauthorized access.\n[bold]Abuse:[/bold] Log in without a password; escalate privileges if account has rights.\n[bold]Mitigation:[/bold] Enforce passwords; disable or monitor such accounts.\n[bold]Tools:[/bold] ADUC, PowerShell, or BloodHound for auditing.", title="Abuse Suggestions: Password Not Required", border_style="red"))
    else:
        sec.empty("No users with 'Password Not Required' found")

def _is_expected_key_credential_holder(name: str) -> bool:
    """
    Principals that legitimately hold AddKeyCredentialLink / key-admin rights
    in most domains (Windows Hello / Key Admins). Not interesting as shadow-cred
    attack paths by themselves.
    """
    if not name:
        return False
    if _is_default_high_priv_name(name):
        return True
    nl = str(name).lower()
    expected = (
        "key admins@",
        "enterprise key admins",
        "key admins ",
        "msol_",  # Azure AD Connect sync accounts often have broad rights
    )
    return any(x in nl for x in expected)


def print_shadow_credentials(G, domain_filter=None):
    sec = DeferredSection("Shadow Credentials Detection (AD)")
    # Primary: AddKeyCredentialLink (direct msDS-KeyCredentialLink write) — high signal.
    # Secondary: strong ACL control (GenericAll / WriteDacl / WriteOwner) on *users*
    # from non-default principals. GenericWrite on computers is common connector noise
    # and is not reported as a shadow-cred path (use can-configure RBCD / other modules).
    found_abuse = False
    found_existing = False
    primary_labels = {'addkeycredentiallink'}
    # Strong secondary on users only. GenericWrite on computers is connector noise.
    secondary_user_labels = {
        'genericall',
        'genericwrite',
        'writeowner',
        'writedacl',
    }
    # Collect (principal, label, is_primary) -> list of target display names
    primary_hits = []  # list of (uname, label, tname, ttype)
    secondary_agg = defaultdict(list)  # (uname, label) -> [tname, ...]

    targets = []
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d.get('type', '').lower() not in ('user', 'computer'):
            continue
        targets.append(n)

    for tid in targets:
        tname = G.nodes[tid]['name']
        ttype = G.nodes[tid]['type']
        ttype_l = str(ttype).lower()
        for u, _, edata in G.in_edges(tid, data=True):
            label = edata.get('label') or ''
            ll = label.lower()
            uname = G.nodes[u]['name']
            # Skip built-in / key-admin / broad principals
            if _is_expected_key_credential_holder(uname):
                continue
            if _is_broad_principal_name(uname):
                continue
            if ll in primary_labels:
                primary_hits.append((uname, label, tname, ttype))
            elif ll in secondary_user_labels and ttype_l == 'user':
                secondary_agg[(uname, label)].append(tname)

    # Primary: aggregate by principal+right (enterprise: one SID may hit thousands)
    primary_agg: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for uname, label, tname, ttype in primary_hits:
        primary_agg[(uname, label)].append(tname)
    max_primary_detail = 40
    max_primary_findings = 50
    primary_items = sorted(primary_agg.items(), key=lambda kv: len(kv[1]), reverse=True)
    for i, ((uname, label), tnames) in enumerate(primary_items):
        found_abuse = True
        sec.mark()
        n_targets = len(tnames)
        examples = ", ".join(tnames[:3])
        extra = f" … +{n_targets - 3} more" if n_targets > 3 else ""
        if i < max_primary_detail:
            if n_targets == 1:
                console.print(
                    f"[red]Shadow Credentials abuse right[/red]: "
                    f"[green]{uname}[/green] --[{label}]--> "
                    f"[cyan]{tnames[0]}[/cyan]"
                )
            else:
                console.print(
                    f"[red]Shadow Credentials abuse right[/red]: "
                    f"[green]{uname}[/green] --[{label}]--> "
                    f"[cyan]{n_targets}[/cyan] principal(s) "
                    f"[dim]({examples}{extra})[/dim]"
                )
        if i < max_primary_findings:
            if n_targets == 1:
                add_finding(
                    "Shadow Credentials",
                    f"{uname} has {label} on {tnames[0]} (shadow credential path)",
                    score=8,
                )
            else:
                add_finding(
                    "Shadow Credentials",
                    f"{uname} has {label} on {n_targets} principal(s) "
                    f"(e.g. {examples}{extra}) — shadow credential path",
                    score=8,
                )
    if len(primary_items) > max_primary_findings:
        add_finding(
            "Shadow Credentials",
            f"{len(primary_items) - max_primary_findings} additional principals with "
            f"AddKeyCredentialLink-style rights (truncated)",
            score=8,
        )

    # Secondary: aggregate per principal+right; skip bulk noise
    max_secondary_detail = 30
    max_targets_for_finding = 25  # more than this is usually over-delegation inventory noise
    secondary_items = sorted(
        secondary_agg.items(),
        key=lambda kv: len(kv[1]),
        reverse=True,
    )
    for i, ((uname, label), tnames) in enumerate(secondary_items):
        n_targets = len(tnames)
        if n_targets > max_targets_for_finding:
            continue
        found_abuse = True
        sec.mark()
        examples = ", ".join(tnames[:3])
        extra = f" … +{n_targets - 3} more" if n_targets > 3 else ""
        if i < max_secondary_detail:
            console.print(
                f"[yellow]Shadow Credentials ACL path[/yellow]: "
                f"[green]{uname}[/green] --[{label}]--> "
                f"[cyan]{n_targets}[/cyan] user principal(s) "
                f"[dim]({examples}{extra})[/dim]"
            )
        add_finding(
            "Shadow Credentials",
            f"{uname} has {label} on {n_targets} user(s) "
            f"(e.g. {examples}{extra}) — possible shadow credential path",
            score=7,
        )
    skipped_bulk = sum(1 for _, tnames in secondary_items if len(tnames) > max_targets_for_finding)
    if skipped_bulk:
        sec.mark()
        console.print(
            f"[dim]… suppressed {skipped_bulk} bulk secondary ACL pair(s) "
            f"(>{max_targets_for_finding} user targets each — connector/over-delegation noise)[/dim]"
        )

    # Informational: objects that already have key credentials populated
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d.get('type', '').lower() not in ('user', 'computer'):
            continue
        props = d.get('props') or {}
        key_credential_link = get_bool_prop_ci(
            props, ['keycredentiallink', 'msds-keycredentiallink', 'KeyCredentialLink']
        )
        # Non-empty list/string also counts
        if not key_credential_link:
            raw = props.get('keycredentiallink') or props.get('msds-keycredentiallink') or props.get('KeyCredentialLink')
            if isinstance(raw, (list, str)) and raw:
                key_credential_link = True
        if key_credential_link:
            found_existing = True
            sec.mark()
            console.print(
                f"[yellow]Existing KeyCredentialLink[/yellow] (informational): "
                f"[green]{d['name']}[/green] — may be Windows Hello / legitimate device creds"
            )
    if found_abuse:
        print_abuse_panel("Shadow Credentials")
    if not found_abuse and not found_existing:
        sec.empty(
            "No Shadow Credentials abuse rights or existing KeyCredentialLink found"
        )
    elif not found_abuse and found_existing:
        console.print(
            "[dim]No non-default AddKeyCredentialLink / ACL abuse rights found; "
            "existing KeyCredentialLink entries listed above are informational only[/dim]"
        )

def print_gpo_content_parsing(G, domain_filter=None):
    sec = DeferredSection("GPO Content Parsing for Exploitable Settings (AD)")
    found = False
    exploitable_keys = ['taskname', 'scriptpath', 'scheduledtask', 'TaskName', 'ScriptPath', 'ScheduledTask']
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d.get('type', '').lower() != 'gpo':
            continue
        name = d.get('name') or d.get('ObjectIdentifier', 'Unnamed GPO')
        props = d.get('props') or {}
        lower_props = {k.lower(): v for k, v in props.items()}
        found_keys = [k for k in exploitable_keys if k.lower() in lower_props and lower_props[k.lower()]]
        if found_keys:
            sec.mark()
            found = True
            console.print(f"[yellow]Exploitable GPO content detected[/yellow]: [bold cyan]{name}[/bold cyan]")
            for key in exploitable_keys:
                if key.lower() in lower_props:
                    value = props.get(key) or lower_props.get(key.lower())
                    console.print(f"  → [cyan]{key}[/cyan]: {value}")
            detail = f"GPO '{name}' has exploitable content: {', '.join(found_keys)}"
            add_finding("GPO Content", detail)
    if found:
        print_abuse_panel("GPO Abuse")
    else:
        sec.empty("No exploitable GPO content found")
        
def print_gpo_content_analysis(G, gpo_content_dir: str, domain_filter=None):
    sec = DeferredSection("GPO Content Analysis – Scheduled Tasks / Scripts / cPassword (AD)")
    if not gpo_content_dir or not Path(gpo_content_dir).is_dir():
        if not _QUIET_EMPTY_SECTIONS:
            sec.mark()
            console.print("[yellow]--gpo-content-dir not provided or invalid. Skipping XML analysis.[/yellow]")
        return
    found_exploitable = False
    sec.mark()
    gpo_name_to_oid = {}
    for nid, ndata in G.nodes(data=True):
        if ndata.get('type', '').lower() == 'gpo':
            name = (ndata['name'].split('@')[0] or '').strip().upper()
            gpo_name_to_oid[name] = nid
    xml_files = list(Path(gpo_content_dir).rglob("*.xml"))
    console.print(f"[cyan]Found {len(xml_files)} GPO XML report(s) to analyze[/cyan]")
    for xml_path in tqdm(xml_files, desc="Parsing GPO XMLs"):
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            # Element truthiness is always True (and a DeprecationWarning), so
            # `find(...) or find(...)` picked the first node found even when it
            # was a task name rather than the GPO name.
            gpo_name_elem = root.find(".//GPO/Name")
            if gpo_name_elem is None and (root.tag or "").lower() == "gpo":
                gpo_name_elem = root.find("Name")
            if gpo_name_elem is None:
                gpo_name_elem = root.find(".//Name")
            gpo_name = (
                (gpo_name_elem.text or Path(xml_path).stem).strip().upper()
                if gpo_name_elem is not None
                else Path(xml_path).stem.upper()
            )
            # Accept both <GPO><ScheduledTasks> and a bare <ScheduledTasks> root
            if (root.tag or "").lower() == "scheduledtasks":
                tasks = root.findall("Task")
            else:
                tasks = root.findall(".//ScheduledTasks/Task")
            for task in tasks:
                name = task.findtext("Name") or "UnnamedTask"
                command = task.findtext("Command") or ""
                arguments = task.findtext("Arguments") or ""
                # Trigger context matters: logon/boot triggers run for every user
                triggers = [
                    (t.get("type") or t.tag or t.findtext("Type") or "").strip()
                    for t in task.findall(".//Triggers/*")
                ]
                triggers = [t for t in triggers if t]
                # Trigger names are data; bracket-escape so Rich cannot eat [logon]
                if triggers:
                    trigger_note = " [\\[" + ", ".join(triggers[:3]) + "]"
                else:
                    trigger_note = ""
                if command or arguments:
                    found_exploitable = True
                    console.print(f"[yellow]Exploitable Scheduled Task[/yellow] in [bold cyan]{gpo_name}[/bold cyan]: {name}{trigger_note}")
                    console.print(f"   → Command: [green]{command} {arguments}[/green]")
                    add_finding("GPO Content", f"Scheduled Task '{name}' in {gpo_name}{trigger_note}", score=8)
            for script in root.findall(".//Scripts/Script"):
                cmd = script.findtext("Command") or ""
                if cmd:
                    found_exploitable = True
                    console.print(f"[yellow]Exploitable Script[/yellow] in [bold cyan]{gpo_name}[/bold cyan]: {cmd}")
                    add_finding("GPO Content", f"Script '{cmd}' in {gpo_name}", score=8)
            for cpass in root.findall(".//Properties[@cpassword]"):
                found_exploitable = True
                console.print(f"[red]GPP cPassword found![/red] in [bold cyan]{gpo_name}[/bold cyan] → decrypt with gpp-decrypt")
                add_finding("GPO Content", f"GPP cPassword in {gpo_name}", score=10)
            # Local group membership changes planted through Preferences/Groups
            groups = (
                root.findall("Group")
                if (root.tag or "").lower() == "groups"
                else root.findall(".//Groups/Group")
            )
            for group in groups:
                gname = (group.findtext("Properties/groupName") or group.get("name") or "").strip()
                if not gname:
                    continue
                members = [
                    (m.get("name") or m.text or "").strip()
                    for m in group.findall(".//Members/Member")
                ]
                members = [m for m in members if m]
                if not members:
                    continue
                found_exploitable = True
                console.print(
                    f"[yellow]GPO local group change[/yellow] in [bold cyan]{gpo_name}[/bold cyan]: "
                    f"{gname} ← {', '.join(members[:5])}"
                )
                add_finding(
                    "GPO Content",
                    f"GPO adds {', '.join(members[:5])} to local group {gname} in {gpo_name}",
                    score=8,
                )
        except ET.ParseError as e:
            console.print(f"[yellow]Warning: Could not parse {xml_path}: {e}[/yellow]")
        except Exception as e:
            console.print(f"[yellow]Error processing {xml_path}: {e}[/yellow]")
    if found_exploitable:
        print_abuse_panel("GPO Abuse")
    else:
        sec.empty("No exploitable scheduled tasks, scripts, or cPasswords found in GPO XMLs")

def print_constrained_delegation(G, domain_filter=None):
    sec = DeferredSection("Constrained Delegation Detection (AD)")
    found = False
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        typ = str(d.get('type', '')).lower()
        if typ not in ('computer', 'user'):
            continue
        props = dict(d.get('props') or {})
        # Top-level SharpHound AllowedToDelegate may not be under Properties
        for key in (
            'AllowedToDelegate', 'allowedtodelegate', 'allowedtodelegateto',
            'msds-allowedtodelegateto', 'TrustedToAuthForDelegation', 'trustedtoauth',
        ):
            if key in d and key not in props:
                props[key] = d[key]
        trusted_to_auth = get_bool_prop_ci(
            props,
            [
                'trustedtoauthfordelegation',
                'TrustedToAuthForDelegation',
                'trustedtoauth',
            ],
        )
        if not trusted_to_auth:
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            try:
                # TRUSTED_TO_AUTH_FOR_DELEGATION
                trusted_to_auth = bool(int(uac_raw) & 0x1000000)
            except (TypeError, ValueError):
                pass
        allowed_to_delegate_to = (
            props.get('msds-allowedtodelegateto')
            or props.get('allowedtodelegateto')
            or props.get('allowedtodelegate')
            or props.get('AllowedToDelegate')
            or []
        )
        if not isinstance(allowed_to_delegate_to, list):
            allowed_to_delegate_to = [allowed_to_delegate_to] if allowed_to_delegate_to else []
        if not trusted_to_auth and not allowed_to_delegate_to:
            continue
        found = True
        sec.mark()
        kind = "User" if typ == "user" else "Computer"
        console.print(
            f"[yellow]Constrained Delegation enabled[/yellow]: "
            f"[bold cyan]{d['name']}[/bold cyan] ({kind})"
        )
        if allowed_to_delegate_to:
            console.print(
                f"  → Allowed to delegate to: {', '.join(str(x) for x in allowed_to_delegate_to)}"
            )
        if trusted_to_auth:
            console.print("  → Protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION) enabled")
        add_finding(
            "Constrained Delegation",
            f"{kind} {d['name']} has Constrained Delegation",
        )
    if found:
        print_abuse_panel("Constrained Delegation")
    else:
        sec.empty("No Constrained Delegation found")

def _has_laps_enabled(props):
    """SharpHound CE uses haslaps; password attrs are rarely collected and vary in case."""
    if not isinstance(props, dict):
        return False
    if get_bool_prop_ci(props, ['haslaps', 'HasLAPS']):
        return True
    # Legacy / rare: non-empty LAPS password attribute (case-insensitive key match)
    password_keys = {
        'ms-mcs-admpwd',
        'msmcsadmpwd',
        'ms-mcs-admpwdexpirationtime',
        'msmcsadmpwdexpirationtime',
    }
    for p_key, p_val in props.items():
        if p_val is None or p_val is False or p_val == '':
            continue
        if p_key.lower() in password_keys or 'admpwd' in p_key.lower():
            return True
    return False

def print_laps_status(G, domain_filter=None):
    sec = DeferredSection("LAPS (Local Administrator Password Solution) Status (AD)")
    computers = [
        d for _, d in G.nodes(data=True)
        if d['type'].lower() == 'computer'
        and _domain_matches(d, domain_filter)
        and not d.get('is_azure', False)
    ]
    if not computers:
        sec.empty("No computers found")
        return
    enabled = []
    disabled = []
    for d in computers:
        props = d.get('props') or {}
        if _has_laps_enabled(props):
            enabled.append(d.get('name') or '')
        else:
            disabled.append(d.get('name') or '')
    total = len(computers)
    # Quiet mode: only show LAPS section when there is a coverage gap (or all enabled is worth a note)
    if _QUIET_EMPTY_SECTIONS and not disabled:
        return
    sec.mark()
    console.print(
        f"  LAPS enabled: [green]{len(enabled)}[/green] / {total}  ·  "
        f"not enabled: [yellow]{len(disabled)}[/yellow] / {total}"
    )
    max_samples = 10
    if enabled:
        for name in enabled[:max_samples]:
            console.print(f"  [green]LAPS enabled[/green]: [bold cyan]{name}[/bold cyan]")
        if len(enabled) > max_samples:
            console.print(f"  [dim]... and {len(enabled) - max_samples} more with LAPS[/dim]")
    if disabled:
        for name in disabled[:max_samples]:
            console.print(f"  [yellow]LAPS not enabled[/yellow]: [bold cyan]{name}[/bold cyan]")
        if len(disabled) > max_samples:
            console.print(f"  [dim]... and {len(disabled) - max_samples} more without LAPS[/dim]")
        add_finding(
            "LAPS",
            f"{len(disabled)}/{total} computers do not have LAPS enabled",
            score=6,
        )
    if enabled and not disabled:
        console.print(Panel(
            "[bold green]Impact:[/bold green] LAPS secures local admin passwords.\n"
            "[bold]Mitigation:[/bold] Ensure LAPS stays enabled on all computers.",
            title="LAPS Fully Enabled",
            border_style="green",
        ))
    elif disabled:
        console.print(Panel(
            "[bold yellow]Impact:[/bold yellow] Local admin passwords may be weak or shared → easy compromise.\n"
            "[bold]Mitigation:[/bold] Enable LAPS to randomize and secure passwords.",
            title="LAPS Coverage Gap",
            border_style="yellow",
        ))


READLAPS_LABELS = frozenset({
    "readlapspassword",
    "read laps password",
    "ms-mcs-admpwd",
})


def collect_laps_readers(G, domain_filter=None, exclude_default_priv: bool = True) -> List[dict]:
    """Principals with ReadLAPSPassword (or equivalent) on computers."""
    rows: List[dict] = []
    seen = set()
    for u, v, ed in G.edges(data=True):
        label = (ed.get("label") or "").lower()
        if label not in READLAPS_LABELS:
            continue
        ud = G.nodes.get(u) or {}
        vd = G.nodes.get(v) or {}
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if not _domain_matches(ud, domain_filter) and not _domain_matches(vd, domain_filter):
            # keep if either side matches filter when set
            if domain_filter:
                continue
        # Prefer computer as target
        reader_d, computer_d = ud, vd
        if str(vd.get("type", "")).lower() != "computer" and str(ud.get("type", "")).lower() == "computer":
            reader_d, computer_d = vd, ud
        reader = reader_d.get("name") or str(u)
        computer = computer_d.get("name") or str(v)
        if exclude_default_priv and _is_default_high_priv_name(reader):
            continue
        key = (reader, computer, label)
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "reader": reader,
                "computer": computer,
                "label": ed.get("label") or "ReadLAPSPassword",
                "reader_oid": u if reader_d is ud else v,
                "computer_oid": v if computer_d is vd else u,
            }
        )
    rows.sort(key=lambda r: (r["reader"], r["computer"]))
    return rows


def print_laps_readers(G, domain_filter=None):
    sec = DeferredSection("LAPS Password Readers (ReadLAPSPassword) (AD)")
    rows = collect_laps_readers(G, domain_filter)
    # Aggregate by reader — per-computer rows explode on enterprise graphs
    by_reader: Dict[str, List[str]] = defaultdict(list)
    labels_by_reader: Dict[str, set] = defaultdict(set)
    for r in rows:
        by_reader[r["reader"]].append(r["computer"])
        labels_by_reader[r["reader"]].add(r.get("label") or "ReadLAPSPassword")
    summary = sorted(by_reader.items(), key=lambda kv: len(kv[1]), reverse=True)
    max_display = 40
    max_findings = 50
    for i, (reader, computers) in enumerate(summary):
        n = len(computers)
        samples = ", ".join(computers[:3])
        extra = f" … +{n - 3} more" if n > 3 else ""
        rights = ", ".join(sorted(labels_by_reader[reader]))
        sec.mark()
        if i < max_display:
            console.print(
                f"  • [green]{reader}[/green] can read LAPS on "
                f"[red]{n}[/red] computer(s) [dim]({rights})[/dim] "
                f"e.g. [cyan]{samples}{extra}[/cyan]"
            )
        if i < max_findings:
            add_finding(
                "LAPS Readers",
                f"{reader} can ReadLAPSPassword on {n} computer(s) "
                f"(e.g. {samples}{extra})",
                score=8,
            )
    if len(summary) > max_display:
        console.print(f"  [dim]... and {len(summary) - max_display} more readers[/dim]")
    if len(summary) > max_findings:
        add_finding(
            "LAPS Readers",
            f"{len(summary) - max_findings} additional LAPS password readers (truncated)",
            score=8,
        )
    if rows:
        console.print(
            f"[dim]{len(rows)} computer grant(s) across {len(summary)} reader principal(s)[/dim]"
        )
        console.print(
            Panel(
                "[bold red]Impact:[/bold red] Read LAPS password → local admin on target host → lateral movement.\n"
                "[bold]Abuse:[/bold] Get-LapsADPassword / netexec / bloodyAD once ACL allows read.\n"
                "[bold]Mitigation:[/bold] Restrict ReadLAPSPassword to helpdesk/tiered admin groups; "
                "remove broad Authenticated Users / Domain Users grants.",
                title="Abuse Suggestions: LAPS Readers",
                border_style="red",
            )
        )
    else:
        sec.empty("No non-default LAPS password readers found")


def is_domain_controller(G, oid: str, max_depth: int = 10) -> bool:
    """Detect DC via props, UAC SERVER_TRUST_ACCOUNT, or Domain Controllers membership."""
    if oid not in G:
        return False
    d = G.nodes[oid]
    props = d.get("props") or {}
    if get_bool_prop_ci(props, ["isdc", "IsDC", "IsDomainController", "isDomainController"]):
        return True
    uac_raw = _prop_raw_ci(props, ["useraccountcontrol", "UserAccountControl"])
    try:
        if bool(int(uac_raw) & 0x2000):  # SERVER_TRUST_ACCOUNT
            return True
    except (TypeError, ValueError):
        pass
    # Nested MemberOf Domain Controllers / Enterprise Domain Controllers
    seen = set()
    stack = [(oid, 0)]
    while stack:
        cur, depth = stack.pop()
        if cur in seen or depth > max_depth:
            continue
        seen.add(cur)
        for _, dst, ed in G.out_edges(cur, data=True):
            label = (ed.get("label") or "").lower()
            if label not in ("memberof", "member_of", "member"):
                continue
            dname = ((G.nodes.get(dst) or {}).get("name") or "").lower()
            if "domain controllers" in dname or "enterprise domain controllers" in dname:
                return True
            if depth + 1 <= max_depth:
                stack.append((dst, depth + 1))
    return False


def print_unconstrained_delegation(G, domain_filter=None):
    sec = DeferredSection("Unconstrained Delegation Detection (AD)")
    dcs: List[dict] = []
    non_dcs: List[dict] = []
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() not in ('computer', 'user'):
            continue
        props = d.get('props') or {}
        # SharpHound CE uses unconstraineddelegation
        trusted_for_delegation = get_bool_prop_ci(
            props,
            ['trustedfordelegation', 'TrustedForDelegation', 'unconstraineddelegation'],
        )
        if not trusted_for_delegation:
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            try:
                trusted_for_delegation = bool(int(uac_raw) & 0x80000)
            except (TypeError, ValueError):
                pass
        if not trusted_for_delegation:
            continue
        # Disabled users/computers are not live abuse candidates
        if not _account_is_enabled(props, default=True):
            continue
        os_name = _prop_raw_ci(props, ['operatingsystem', 'OperatingSystem']) or ""
        entry = {"oid": n, "name": d.get("name") or "", "os": os_name, "type": d.get("type")}
        if is_domain_controller(G, n):
            dcs.append(entry)
        else:
            non_dcs.append(entry)

    if non_dcs:
        sec.mark()
        if dcs:
            console.print("[bold]Domain Controllers (expected unconstrained)[/bold]")
            for e in dcs:
                os_s = f" [{e['os']}]" if e["os"] else ""
                console.print(
                    f"  [dim]•[/dim] [cyan]{e['name']}[/cyan]{os_s}"
                )
        console.print("[bold yellow]Non-DC unconstrained delegation (abuse candidates)[/bold yellow]")
        for e in non_dcs:
            os_s = f" [{e['os']}]" if e["os"] else ""
            typ = str(e.get("type") or "Computer")
            console.print(
                f"  [yellow]•[/yellow] [bold cyan]{e['name']}[/bold cyan] ({typ}){os_s}"
            )
            add_finding(
                "Unconstrained Delegation",
                f"{typ} {e['name']} allows unconstrained delegation (non-DC)",
                score=8,
            )
        print_abuse_panel("Unconstrained Delegation")
    elif dcs:
        # DC-only is expected noise under quiet --all
        if not _QUIET_EMPTY_SECTIONS:
            sec.mark()
            console.print("[bold]Domain Controllers (expected unconstrained)[/bold]")
            for e in dcs:
                os_s = f" [{e['os']}]" if e["os"] else ""
                console.print(
                    f"  [dim]•[/dim] [cyan]{e['name']}[/cyan]{os_s}"
                )
            console.print(
                f"[dim]Only DC unconstrained delegation found ({len(dcs)}); "
                f"no non-DC abuse candidates.[/dim]"
            )
    else:
        sec.empty("No unconstrained delegation found")

def print_sid_history_abuse(G, domain_filter=None):
    sec = DeferredSection("SID History Abuse (AD)")
    found = False
    high_priv_groups = {'domain admins', 'enterprise admins', 'administrators', 'schema admins'}
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() not in ('user', 'computer'):
            continue
        # Graph edges (HasSIDHistory)
        for u, v, edge_data in G.out_edges(n, data=True):
            if (edge_data.get('label') or '').lower() != 'hassidhistory':
                continue
            hist_name = G.nodes[v]['name']
            group_name = hist_name.lower()
            if any(hp in group_name for hp in high_priv_groups) or _is_default_high_priv_name(hist_name):
                found = True
                sec.mark()
                console.print(
                    f"[yellow]SID History potential[/yellow]: [green]{d['name']}[/green] "
                    f"has SID history from [cyan]{hist_name}[/cyan]"
                )
                add_finding("SID History Abuse", f"{d['name']} has SID history from {hist_name}")
            else:
                # Still surface non-empty history (informational)
                sec.mark()
                console.print(
                    f"[dim]SID History present[/dim]: [green]{d['name']}[/green] → [cyan]{hist_name}[/cyan]"
                )
        # Property-only list if edges were not built
        props = d.get('props') or {}
        raw = props.get('sidhistory') or props.get('SidHistory') or props.get('sidHistory')
        if raw and not any(
            (ed.get('label') or '').lower() == 'hassidhistory'
            for _, _, ed in G.out_edges(n, data=True)
        ):
            if not isinstance(raw, list):
                raw = [raw]
            for sh in raw:
                sid_val = sh.get('ObjectIdentifier') if isinstance(sh, dict) else sh
                if not sid_val:
                    continue
                found = True
                sec.mark()
                console.print(
                    f"[yellow]SID History present[/yellow]: [green]{d['name']}[/green] "
                    f"history SID [cyan]{sid_val}[/cyan]"
                )
                add_finding("SID History Abuse", f"{d['name']} has SID history entry {sid_val}", score=5)
    if found:
        print_abuse_panel("SID History Abuse")
    else:
        sec.empty("No obvious SID history abuse detected")

def print_adcs_vulnerabilities(G, domain_filter=None):
    """Detect AD CS misconfigs (SpecterOps ESC1–ESC14 where JSON signals allow).

    ESC1–ESC8 follow Certified Pre-Owned / BloodHound CE semantics.
    ESC9+ use template flags when present (NO_SECURITY_EXTENSION, etc.).
    ESC6/ESC8/ESC10–12 need CA registry or HTTP role data SharpHound may omit.
    """
    sec = DeferredSection("ADCS ESC Vulnerabilities (ESC1–ESC14) (AD)")
    found = False
    adcs_types = {
        'certificate template', 'enterprise ca', 'root ca', 'ntauth store', 'aia ca',
    }
    adcs_object_count = sum(
        1
        for _, d in G.nodes(data=True)
        if not d.get('is_azure', False)
        and _domain_matches(d, domain_filter)
        and (
            str(d.get('type') or '').lower() in adcs_types
            or str(d.get('type') or '').lower().endswith(' ca')
        )
    )
    # Open section when we will print anything (objects missing is itself a message)
    if adcs_object_count == 0 and _QUIET_EMPTY_SECTIONS:
        return
    sec.mark()
    if adcs_object_count == 0:
        console.print(
            "[yellow]No ADCS objects in this collection[/yellow] "
            "[dim](no certificate templates / enterprise CAs / NTauth). "
            "Re-collect with SharpHound ADCS / Certify modules — "
            "absence of data is not a clean bill of health.[/dim]"
        )
        return
    # Common EKUs
    EKU_CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
    EKU_SMART_CARD = '1.3.6.1.4.1.311.20.2.2'
    EKU_ANY_PURPOSE = '2.5.29.37.0'
    EKU_CERT_REQUEST_AGENT = '1.3.6.1.4.1.311.20.2.1'  # Enrollment Agent
    DANGEROUS_TEMPLATE_RIGHTS = {
        'GenericAll', 'WriteDacl', 'WriteOwner', 'GenericWrite', 'WriteProperty',
    }
    # CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000 in msPKI-Enrollment-Flag
    NO_SECURITY_EXT_BIT = 0x00080000
    # CT_FLAG_PEND_ALL_REQUESTS = 0x00000002 (manager approval)
    PEND_ALL_REQUESTS_BIT = 0x00000002

    def _enrollment_flag_text(props):
        raw = _prop_raw_ci(props, ['enrollmentflag', 'EnrollmentFlag', 'mspki-enrollment-flag'])
        if raw is None:
            return ''
        return str(raw)

    def _enrollment_flag_int(props):
        """Numeric msPKI-Enrollment-Flag, or None when absent/undefined."""
        raw = _prop_raw_ci(props, ['enrollmentflag', 'EnrollmentFlag', 'mspki-enrollment-flag'])
        if raw is None or isinstance(raw, bool):
            return None
        try:
            return int(str(raw).strip(), 0)
        except (TypeError, ValueError):
            return None

    def _has_no_security_extension(props):
        if get_bool_prop_ci(
            props,
            ['nosecurityextension', 'NoSecurityExtension', 'no_security_extension'],
        ):
            return True
        text = _enrollment_flag_text(props).upper()
        if 'NO_SECURITY_EXTENSION' in text or 'NOSECURITYEXTENSION' in text.replace('_', ''):
            return True
        flags = _enrollment_flag_int(props)
        return bool(flags is not None and flags & NO_SECURITY_EXT_BIT)

    def _nondefault_holders(incoming, right_set):
        holders = []
        for u, _, edge in incoming:
            lab = edge.get('label')
            if lab not in right_set and (lab or '').lower() not in {r.lower() for r in right_set}:
                continue
            uname = G.nodes[u]['name']
            if not _is_default_high_priv_name(uname):
                holders.append((u, lab or edge.get('label')))
        return holders

    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        obj_type = d.get('type', 'Unknown').lower()
        if obj_type not in ['certificate template', 'enterprise ca', 'root ca', 'ntauth store']:
            continue
        name = d.get('name') or d.get('props', {}).get('name', n)
        props = dict(d.get('props') or {})
        # Lift common top-level SharpHound flags into props for detection
        for key in (
            'EnrolleeSuppliesSubject', 'enrolleesuppliessubject',
            'RequiresManagerApproval', 'requiresmanagerapproval',
            'EDITF_ATTRIBUTESUBJECTALTNAME2', 'editf_attributesubjectaltname2',
            'IsUserSpecifiesSanEnabled', 'isuserspecifiessanenabled',
            'IsUserSpecifiesSanEnabledCollected', 'isuserspecifiessanenabledcollected',
            'EnrollmentFlag', 'enrollmentflag',
            'HasWebEnrollment', 'haswebenrollment',
        ):
            if key in d and key not in props:
                props[key] = d[key]
        incoming = list(G.in_edges(n, data=True))
        rights = {edge_data.get('label') for _, _, edge_data in incoming if edge_data.get('label')}
        rights_ci = {r.lower() for r in rights if r}
        can_enroll = 'enroll' in rights_ci or 'autoenroll' in rights_ci
        enrollee_supplies = get_bool_prop_ci(
            props, ['enrolleesuppliessubject', 'EnrolleeSuppliesSubject']
        )
        requires_mgr_approval = get_bool_prop_ci(
            props, ['requiresmanagerapproval', 'RequiresManagerApproval'], default=False
        )
        # Pending all requests / manager approval via enrollment flags.
        # Numeric msPKI-Enrollment-Flag must be decoded: string matching alone
        # missed PEND_ALL_REQUESTS, which produced false ESC1 findings.
        enroll_flag_text = _enrollment_flag_text(props).upper()
        if 'PEND_ALL_REQUESTS' in enroll_flag_text or 'PENDALLREQUESTS' in enroll_flag_text.replace('_', ''):
            requires_mgr_approval = True
        enroll_flags = _enrollment_flag_int(props)
        if enroll_flags is not None and enroll_flags & PEND_ALL_REQUESTS_BIT:
            requires_mgr_approval = True
        no_approval = not requires_mgr_approval
        # ESC6: CA allows user-specified SAN (value may be missing if only *Collected)
        editf_san2 = get_bool_prop_ci(
            props,
            [
                'editf_attributesubjectaltname2',
                'EDITF_ATTRIBUTESUBJECTALTNAME2',
                'isuserspecifiessanenabled',
                'IsUserSpecifiesSanEnabled',
                'userspecifiedsan',
                'UserSpecifiedSAN',
            ],
        )
        san_collected = get_bool_prop_ci(
            props,
            ['isuserspecifiessanenabledcollected', 'IsUserSpecifiesSanEnabledCollected'],
        )
        ekus = (
            props.get('ekus')
            or props.get('effectiveekus')
            or props.get('EffectiveEKUs')
            or props.get('mspki-certificate-application-policy')
            or []
        )
        if not isinstance(ekus, list):
            ekus = [ekus] if ekus else []
        eku_set = set(str(e) for e in ekus)
        auth_enabled = get_bool_prop_ci(props, ['authenticationenabled', 'AuthenticationEnabled'])
        has_client_auth = (
            auth_enabled
            or EKU_CLIENT_AUTH in eku_set
            or EKU_SMART_CARD in eku_set
            or EKU_ANY_PURPOSE in eku_set
        )
        # Empty EKU set is missing collection, not "Any Purpose"
        has_any_purpose = EKU_ANY_PURPOSE in eku_set
        has_cert_request_agent = EKU_CERT_REQUEST_AGENT in eku_set
        dangerous_on_object = {r for r in rights if r in DANGEROUS_TEMPLATE_RIGHTS}
        no_sec_ext = _has_no_security_extension(props)
        # Issuance / application policies (ESC13 signal)
        issuance = (
            props.get('applicationpolicies')
            or props.get('ApplicationPolicies')
            or props.get('issuancepolicies')
            or props.get('IssuancePolicies')
            or props.get('certificatepolicies')
            or props.get('CertificatePolicies')
            or []
        )
        if not isinstance(issuance, list):
            issuance = [issuance] if issuance else []

        def _print_enrollers():
            for u, _, edge in incoming:
                if edge.get('label', '').lower() in ('enroll', 'autoenroll'):
                    console.print(f"  → [green]{G.nodes[u]['name']}[/green] can Enroll")

        def _print_right_holders(right_set, nondefault_only=False):
            for u, _, edge in incoming:
                lab = edge.get('label')
                if lab not in right_set and (lab or '').lower() not in {r.lower() for r in right_set}:
                    continue
                uname = G.nodes[u]['name']
                if nondefault_only and _is_default_high_priv_name(uname):
                    continue
                console.print(f"  → [green]{uname}[/green] --[{lab}]-->")

        # ── ESC1: ESS + client auth path + enroll + no manager approval ──
        # Empty EKU with ESS still treated as auth-capable (common incomplete export).
        if obj_type == 'certificate template' and can_enroll and enrollee_supplies and no_approval:
            if has_client_auth or not eku_set:
                found = True
                console.print(
                    f"[red]ESC1[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(Enroll + EnrolleeSuppliesSubject + no manager approval)"
                )
                _print_enrollers()
                add_finding("ESC1-ESC8", f"ESC1 on {name}")

        # ── ESC2: Any Purpose EKU + enroll + no approval (without ESS) ──
        if (
            obj_type == 'certificate template'
            and can_enroll
            and no_approval
            and not enrollee_supplies
            and has_any_purpose
            and not has_cert_request_agent  # avoid double-counting pure enrollment-agent templates
        ):
            found = True
            console.print(
                f"[red]ESC2[/red]: [bold cyan]{name}[/bold cyan] "
                f"(Enroll + Any Purpose EKU + no manager approval)"
            )
            _print_enrollers()
            add_finding("ESC1-ESC8", f"ESC2 on {name}")

        # ── ESC3: Enrollment Agent (CRA EKU) with enroll + no manager approval ──
        if (
            obj_type == 'certificate template'
            and has_cert_request_agent
            and can_enroll
            and no_approval
        ):
            found = True
            console.print(
                f"[red]ESC3[/red]: [bold cyan]{name}[/bold cyan] "
                f"(Certificate Request Agent / Enrollment Agent EKU + Enroll)"
            )
            _print_enrollers()
            add_finding("ESC1-ESC8", f"ESC3 on {name}")

        # ── ESC4: Dangerous ACLs on template from non-default principals ──
        if obj_type == 'certificate template' and dangerous_on_object:
            nd_holders = _nondefault_holders(incoming, dangerous_on_object)
            if nd_holders:
                found = True
                console.print(
                    f"[red]ESC4[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(dangerous rights on certificate template — non-default principals)"
                )
                for u, lab in nd_holders[:10]:
                    console.print(f"  → [green]{G.nodes[u]['name']}[/green] --[{lab}]-->")
                add_finding("ESC1-ESC8", f"ESC4 on {name}")
            # else: only DA/EA hold the rights — skip to cut noise

        # ── ESC5: Dangerous ACLs on PKI objects from non-default principals ──
        if obj_type in ['enterprise ca', 'root ca', 'ntauth store']:
            esc5_rights = dangerous_on_object
            nd_holders = _nondefault_holders(incoming, esc5_rights) if esc5_rights else []
            if nd_holders:
                found = True
                console.print(
                    f"[red]ESC5[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(dangerous rights on PKI object — non-default principals)"
                )
                for u, lab in nd_holders[:10]:
                    console.print(f"  → [green]{G.nodes[u]['name']}[/green] --[{lab}]-->")
                add_finding("ESC1-ESC8", f"ESC5 on {name}")

        # ── ESC6: CA allows requester-specified SAN ──
        if obj_type == 'enterprise ca':
            if editf_san2:
                found = True
                console.print(
                    f"[red]ESC6[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(CA allows user-specified SAN / EDITF_ATTRIBUTESUBJECTALTNAME2)"
                )
                add_finding("ESC1-ESC8", f"ESC6 on {name}")
            elif san_collected and _prop_raw_ci(
                props, ['isuserspecifiessanenabled', 'IsUserSpecifiesSanEnabled']
            ) is None:
                # SharpHound marked collection attempted but value absent — note only
                console.print(
                    f"[dim]ESC6 data incomplete for {name}: "
                    f"IsUserSpecifiesSanEnabledCollected but value not present[/dim]"
                )

        # ── ESC7: ManageCA / ManageCertificates on CA (non-default) ──
        if obj_type in ['enterprise ca', 'root ca']:
            manage_rights = {r for r in rights if r in ('ManageCA', 'ManageCertificates')}
            nd_holders = _nondefault_holders(incoming, manage_rights) if manage_rights else []
            if nd_holders:
                found = True
                console.print(
                    f"[red]ESC7[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(ManageCA/ManageCertificates on CA — non-default principals)"
                )
                for u, lab in nd_holders[:10]:
                    console.print(f"  → [green]{G.nodes[u]['name']}[/green] --[{lab}]-->")
                add_finding("ESC1-ESC8", f"ESC7 on {name}")
            elif manage_rights:
                # Still report if any ManageCA exists (including DA) — high impact, keep dim note
                # Prefer reporting when collected: default priv often expected; skip pure DA-only
                pass

        # ── ESC8: Web enrollment / HTTP AD CS ──
        if obj_type == 'enterprise ca':
            web_enroll = get_bool_prop_ci(
                props,
                [
                    'webenrollment',
                    'WebEnrollment',
                    'httpenrollment',
                    'HttpEnrollment',
                    'haswebenrollment',
                    'HasWebEnrollment',
                    'httpenabled',
                    'HttpEnabled',
                ],
            )
            # Some exports encode endpoints as strings
            if not web_enroll:
                for pk, pv in props.items():
                    if isinstance(pv, str) and 'certsrv' in pv.lower():
                        web_enroll = True
                        break
                    if pk.lower() in ('webenrollmentendpoints', 'httpenrollmentendpoints') and pv:
                        web_enroll = True
                        break
            if web_enroll:
                found = True
                console.print(
                    f"[red]ESC8[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(web/HTTP enrollment enabled — NTLM relay risk)"
                )
                add_finding("ESC1-ESC8", f"ESC8 on {name}")

        # ── ESC9: No security extension on auth-capable template ──
        if (
            obj_type == 'certificate template'
            and no_sec_ext
            and has_client_auth
            and can_enroll
            and no_approval
        ):
            found = True
            console.print(
                f"[red]ESC9[/red]: [bold cyan]{name}[/bold cyan] "
                f"(NO_SECURITY_EXTENSION + client auth + enroll — weak cert mapping)"
            )
            _print_enrollers()
            add_finding("ESC1-ESC8", f"ESC9 on {name}", score=9)

        # ── ESC13: Issuance policy / application policy present on enrollable auth template ──
        # Full ESC13 needs OID→group link; we surface when policies + enroll + auth exist.
        if (
            obj_type == 'certificate template'
            and issuance
            and has_client_auth
            and can_enroll
            and no_approval
        ):
            found = True
            console.print(
                f"[yellow]ESC13 (candidate)[/yellow]: [bold cyan]{name}[/bold cyan] "
                f"(issuance/application policies present — verify OID group links)"
            )
            add_finding(
                "ESC1-ESC8",
                f"ESC13 candidate on {name} (policies: {', '.join(str(x) for x in issuance[:5])})",
                score=7,
            )

        # ── ESC10/ESC11/ESC12: require CA/registry data when the collector has it ──
        # ESC10: weak certificate mapping fallback on the CA
        if obj_type == 'enterprise ca':
            weak_mapping = get_bool_prop_ci(
                props,
                [
                    'certificatemappingmethod', 'CertificateMappingMethod',
                    'strongcertificatebindingenforcement', 'StrongCertificateBindingEnforcement',
                ],
            )
            mapping_text = str(
                _prop_raw_ci(props, [
                    'certificatemappingmethod', 'CertificateMappingMethod',
                    'strongcertificatebindingenforcement', 'StrongCertificateBindingEnforcement',
                ]) or ''
            ).lower()
            if 'weak' in mapping_text:
                found = True
                console.print(
                    f"[red]ESC10[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(weak certificate mapping / KB5014754 compatibility mode)"
                )
                add_finding("ESC1-ESC8", f"ESC10 on {name}", score=9)
            # ESC11: CA RPC interface without encryption
            ifd = _prop_raw_ci(
                props,
                ['interfaceflagnoencryption', 'InterfaceFlagNoEncryption',
                 'ifencryptionrequired', 'IfEncryptionRequired'],
            )
            if ifd is not None:
                if isinstance(ifd, str):
                    no_encryption = 'no_encryption' in ifd.lower().replace(' ', '_')
                else:
                    no_encryption = not bool(ifd) if isinstance(ifd, bool) else bool(int(ifd) & 0x1)
                # IfEncryptionRequired=false is the exposure
                raw_bool = get_bool_prop_ci(
                    props, ['ifencryptionrequired', 'IfEncryptionRequired'], default=True
                )
                if no_encryption or raw_bool is False:
                    found = True
                    console.print(
                        f"[red]ESC11[/red]: [bold cyan]{name}[/bold cyan] "
                        f"(CA ICPR RPC allows unencrypted requests)"
                    )
                    add_finding("ESC1-ESC8", f"ESC11 on {name}", score=9)
            # ESC12: CA private key exportable on a software-backed CA
            exportable = get_bool_prop_ci(
                props, ['capexportablekey', 'CAExportableKey', 'exportablekey']
            )
            if exportable:
                found = True
                console.print(
                    f"[red]ESC12[/red]: [bold cyan]{name}[/bold cyan] "
                    f"(CA private key exportable; software KSP)"
                )
                add_finding("ESC1-ESC8", f"ESC12 on {name}", score=9)

        # ── ESC14 hint: NO_SECURITY_EXTENSION + UPN/DNS SAN without strong mapping data ──
        if (
            obj_type == 'certificate template'
            and no_sec_ext
            and has_client_auth
            and can_enroll
        ):
            san_upn = get_bool_prop_ci(props, ['subjectaltrequireupn', 'SubjectAltRequireUPN'])
            san_dns = get_bool_prop_ci(props, ['subjectaltrequiredns', 'SubjectAltRequireDNS'])
            if san_upn or san_dns:
                # Distinct from ESC9 only when we already reported ESC9; still useful as note
                if not (no_approval and can_enroll and has_client_auth and no_sec_ext and False):
                    pass  # ESC9 covers primary case; skip duplicate ESC14 spam

    if found:
        print_abuse_panel("ESC1-ESC8 (AD CS)")
        console.print(
            "[dim]Note: ESC6/ESC8/ESC10–12 require CA registry or HTTP role data. "
            "BloodBash reports them only when the collection carries those properties. "
            "ESC9 uses NO_SECURITY_EXTENSION.[/dim]"
        )
    else:
        if not _QUIET_EMPTY_SECTIONS:
            console.print("[green]No obvious ESC1–ESC14 misconfigurations detected[/green]")

def _is_broad_principal_name(name: str) -> bool:
    """Everyone / Authenticated Users / Domain Users — domain-wide ACL holders."""
    if not name:
        return False
    nl = str(name).lower()
    sam = _principal_sam(name)
    if sam in ("everyone", "authenticated users", "domain users", "users"):
        return True
    if "authenticated users" in nl or nl.startswith("everyone@"):
        return True
    if nl.startswith("domain users@"):
        return True
    return False


def print_gpo_abuse(G, domain_filter=None):
    sec = DeferredSection("GPO Abuse Risks (AD)")
    found = False
    high_value_keywords = [
        'domain controllers', 'domain admins', 'enterprise admins',
    ]
    dangerous = {'genericall', 'writedacl', 'writeowner', 'genericwrite'}
    hits: List[dict] = []
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() != 'gpo':
            continue
        name = d['name']
        incoming = list(G.in_edges(n, data=True))
        # Non-default writers only (DA/EA GenericWrite on GPOs is expected noise)
        writers = []
        for u, _, edge in incoming:
            label_lower = (edge.get('label') or '').lower()
            if label_lower not in dangerous:
                continue
            principal_name = resolve_principal_display_name(G, u)
            if _is_default_high_priv_name(principal_name):
                continue
            if is_expected_admin_principal(G, u):
                continue
            writers.append((principal_name, edge.get('label') or label_lower, u))
        if not writers:
            continue
        is_high_risk = False
        linked_ous = []
        # BloodHound GPLink is container (OU/domain) → GPO (in-edges on the GPO).
        for src, _, edge_data in incoming:
            if (edge_data.get('label') or '').lower() in ('gplink', 'linkedto'):
                ou_name = (G.nodes[src].get('name') or '').lower()
                linked_ous.append(G.nodes[src].get('name') or str(src))
                if any(kw in ou_name for kw in high_value_keywords):
                    is_high_risk = True
                if _is_builtin_administrators_name(G.nodes[src].get('name') or ''):
                    is_high_risk = True
        if any(_is_broad_principal_name(p) for p, _, _ in writers):
            is_high_risk = True
        if linked_ous:
            risk_tag = "High-risk" if is_high_risk else "Linked"
            scope_note = f" ({risk_tag}: Linked to {', '.join(linked_ous[:3])})"
        else:
            scope_note = " (No links detected - low risk)"
        writers.sort(key=lambda w: (0 if _is_broad_principal_name(w[0]) else 1, w[0]))
        hits.append({
            "name": name,
            "scope_note": scope_note,
            "high_risk": is_high_risk,
            "writers": writers,
        })
    # High-risk first; cap console + findings on enterprise collections
    hits.sort(key=lambda h: (0 if h["high_risk"] else 1, h["name"]))
    max_display = 40
    max_findings = 50
    for i, h in enumerate(hits):
        found = True
        sec.mark()
        risk_color = "[red]" if h["high_risk"] else "[yellow]"
        if i < max_display:
            console.print(
                f"{risk_color}Weak GPO{risk_color}: "
                f"[bold cyan]{h['name']}[/bold cyan]{h['scope_note']}"
            )
            for principal_name, label, _ in h["writers"][:8]:
                style = "red" if _is_broad_principal_name(principal_name) else "green"
                console.print(f"  → [{style}]{principal_name}[/{style}] --[{label}]-->")
            if len(h["writers"]) > 8:
                console.print(f"  [dim]… +{len(h['writers']) - 8} more writers[/dim]")
        if i < max_findings:
            add_finding(
                "GPO Abuse",
                f"Weak GPO: {h['name']}{h['scope_note']}",
                score=9 if h["high_risk"] else 7,
            )
    if len(hits) > max_display:
        console.print(f"  [dim]... and {len(hits) - max_display} more weak GPOs[/dim]")
    if len(hits) > max_findings:
        add_finding(
            "GPO Abuse",
            f"{len(hits) - max_findings} additional weak GPOs (truncated in findings)",
            score=7,
        )
    if hits:
        console.print(f"[dim]Found {len(hits)} GPO(s) with non-default write rights[/dim]")
    if found:
        print_abuse_panel("GPO Abuse")
    else:
        sec.empty("No dangerous GPO rights found from non-default principals")

# Multi-word / unambiguous DCSync holder phrases (substring-safe).
EXPECTED_DCSYNC_NAME_NEEDLES = (
    "domain admins",
    "enterprise admins",
    "schema admins",
    "enterprise domain controllers",
    "enterprise read-only domain controllers",
    "read-only domain controllers",
)


def _is_expected_dcsync_name(name: str) -> bool:
    """True if display name is a built-in DCSync holder (not 'System Administrators')."""
    if not name:
        return False
    nl = str(name).lower().strip()
    sam = _principal_sam(name)
    if _is_builtin_administrators_name(name):
        return True
    if any(k in nl for k in EXPECTED_DCSYNC_NAME_NEEDLES):
        return True
    if sam in (
        "domain admins",
        "enterprise admins",
        "schema admins",
        "domain controllers",
        "enterprise domain controllers",
        "enterprise read-only domain controllers",
        "read-only domain controllers",
        "administrators",
    ):
        return True
    if nl.startswith("domain controllers@"):
        return True
    return False


def _sid_trailing_rid(value: str) -> Optional[str]:
    """Extract trailing RID from a SID or FOREIGN (… RID-N) display label."""
    s = str(value or "").strip()
    if not s:
        return None
    m = re.search(r"RID-(\d+)\s*\)?\s*$", s, re.IGNORECASE)
    if m:
        return m.group(1)
    # Plain SID or DOMAIN-S-1-5-21-…-RID (legacy PrincipalSID style)
    sid = s
    idx = s.upper().find("-S-1-")
    if idx > 0:
        sid = s[idx + 1 :]  # drop domain prefix before S-1-…
    if sid.upper().startswith("S-1-") or s.upper().startswith("S-1-"):
        parts = (sid if sid.upper().startswith("S-1-") else s).split("-")
        for part in reversed(parts):
            if part.isdigit():
                return part
    return None


def _is_expected_dcsync_sid(oid: str, name: str = "") -> bool:
    """Well-known domain/builtin RIDs that hold expected DCSync (incl. foreign EA)."""
    for val in (oid, name):
        s = str(val or "")
        su = s.upper()
        if "S-1-5-32-544" in su or su.endswith("S-1-5-32-544"):
            return True
        rid = _sid_trailing_rid(s)
        if rid in EXPECTED_DCSYNC_RIDS:
            return True
    return False


def is_expected_dcsync_principal(G, oid: str, max_depth: int = 25) -> bool:
    """True if principal is a built-in DCSync holder or nested into one."""
    name = ""
    if oid in G:
        nd = G.nodes[oid]
        name = nd.get("name") or ""
        if _is_expected_dcsync_name(name):
            return True
    # Unresolved / foreign forest well-known RIDs (EA 519, DA 512, …)
    if _is_expected_dcsync_sid(str(oid), name):
        return True
    if oid not in G:
        return False
    # Nested MemberOf into an expected group
    seen = set()
    stack = [(oid, 0)]
    while stack:
        cur, depth = stack.pop()
        if cur in seen or depth > max_depth:
            continue
        seen.add(cur)
        for _, dst, ed in G.out_edges(cur, data=True):
            label = (ed.get("label") or "").lower()
            if label not in ("memberof", "member_of", "member"):
                continue
            dnd = G.nodes.get(dst) or {}
            dname = dnd.get("name") or ""
            if _is_expected_dcsync_name(dname) or _is_expected_dcsync_sid(str(dst), dname):
                return True
            if depth + 1 <= max_depth:
                stack.append((dst, depth + 1))
    return False


def print_dcsync_rights(G, domain_filter=None):
    console.rule("[bold magenta]DCSync / Replication Rights (AD)[/bold magenta]")
    # Classic DCSync requires GetChanges + GetChangesAll together.
    # GetChangesInFilteredSet alone is RODC-related, not full DCSync.
    # Unexpected (non-default / non-nested-DA) full DCSync is the critical finding.
    found = False
    unexpected = 0
    domain_oids = [
        n for n, d in G.nodes(data=True)
        if d.get('type', '').lower() == 'domain'
        and _domain_matches(d, domain_filter)
        and not d.get('is_azure', False)
    ]
    if not domain_oids:
        console.print("[yellow]No domain objects found[/yellow]")
        return
    get_changes_labels = {
        'getchanges',
        'replicating directory changes',
        'ds-replication-get-changes',
    }
    get_changes_all_labels = {
        'getchangesall',
        'replicating directory changes all',
        'ds-replication-get-changes-all',
    }
    filtered_set_labels = {
        'getchangesinfilteredset',
        'replicating directory changes in filtered set',
        'ds-replication-get-changes-in-filtered-set',
    }

    expected_full: List[Tuple[str, str]] = []  # (principal, domain)
    expected_partial = 0
    filtered_n = 0
    for domain_oid in domain_oids:
        domain_name = G.nodes[domain_oid]['name']
        # Collect rights per principal
        by_principal = defaultdict(set)
        for u, _, d in G.in_edges(domain_oid, data=True):
            label_lower = (d.get('label') or '').lower()
            by_principal[u].add(label_lower)
        for u, labels in by_principal.items():
            principal_name = resolve_principal_display_name(G, u)
            has_gc = bool(labels & get_changes_labels)
            has_gca = bool(labels & get_changes_all_labels)
            has_filtered = bool(labels & filtered_set_labels)
            # SharpHound often emits AllExtendedRights / GenericAll on the domain
            # instead of the pair of replication rights; both imply full DCSync.
            full_control = bool(labels & {
                'allextendedrights',
                'all extended rights',
                'genericall',
                'owns',
            })
            if full_control:
                has_gc = True
                has_gca = True
            if has_gc and has_gca:
                found = True
                if is_expected_dcsync_principal(G, u):
                    expected_full.append((principal_name, domain_name))
                else:
                    unexpected += 1
                    console.print(
                        f"[red]DCSync possible[/red]: [green]{principal_name}[/green] "
                        f"has GetChanges + GetChangesAll on [cyan]{domain_name}[/cyan] "
                        f"[Unexpected / non-default]"
                    )
                    add_finding(
                        "DCSync",
                        f"{principal_name} can DCSync on {domain_name} (unexpected)",
                    )
            elif has_gca and not has_gc:
                # Incomplete — note but do not call full DCSync.
                # Domain Controllers / other expected holders often show this layout; demote noise.
                if is_expected_dcsync_principal(G, u) or _is_expected_dcsync_name(principal_name):
                    expected_partial += 1
                else:
                    console.print(
                        f"[yellow]Partial replication rights[/yellow]: [green]{principal_name}[/green] "
                        f"has GetChangesAll without GetChanges on [cyan]{domain_name}[/cyan]"
                    )
                    add_finding(
                        "DCSync",
                        f"{principal_name} has GetChangesAll only on {domain_name}",
                        score=4,
                    )
                    found = True
            elif has_filtered and not (has_gc and has_gca):
                filtered_n += 1
    if expected_full:
        # Collapse built-in holders into one dim line (still searchable as "Expected DCSync")
        by_dom: Dict[str, List[str]] = defaultdict(list)
        for pname, dname in expected_full:
            by_dom[dname].append(pname)
        for dname, names in by_dom.items():
            uniq = sorted(set(names))
            if len(uniq) <= 6:
                shown = ", ".join(uniq)
            else:
                shown = ", ".join(uniq[:6]) + f" … +{len(uniq) - 6} more"
            console.print(
                f"[dim]Expected DCSync holders on {dname}[/dim]: [cyan]{shown}[/cyan] "
                f"[dim](built-in / nested high privilege)[/dim]"
            )
    if expected_partial:
        console.print(
            f"[dim]Partial replication (expected layout): {expected_partial} "
            f"principal(s) with GetChangesAll only[/dim]"
        )
    if filtered_n:
        console.print(
            f"[dim]Filtered-set replication: {filtered_n} principal(s) "
            f"(RODC-related, not full DCSync)[/dim]"
        )
    if unexpected:
        console.print(
            f"[bold red]Unexpected DCSync principals: {unexpected}[/bold red] "
            f"(excluding DA/EA/DC nested membership)"
        )
    if unexpected:
        print_abuse_panel("DCSync")
    elif not found and not expected_full and not expected_partial and not filtered_n:
        if not _QUIET_EMPTY_SECTIONS:
            console.print("[green]No DCSync rights detected[/green]")
    elif not unexpected and (expected_full or expected_partial or filtered_n):
        # expected-only: no abuse panel
        pass

def print_rbcd(G, domain_filter=None):
    sec = DeferredSection("Resource-Based Constrained Delegation (RBCD) (AD)")
    # RBCD is msDS-AllowedToActOnBehalfOfOtherIdentity / AllowedToAct edges
    # (principal → AllowedToAct → resource). msDS-AllowedToDelegateTo is KCD,
    # handled by print_constrained_delegation — do not treat it as RBCD.
    found = False
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d.get('type', '').lower() != 'computer':
            continue
        principals = []
        # Graph edges (preferred after AllowedToAct direction fix)
        for u, _, edata in G.in_edges(n, data=True):
            if edata.get('label', '').lower() == 'allowedtoact':
                principals.append(G.nodes[u]['name'])
        # Property fallback for raw SharpHound fields if edges were not built
        if not principals:
            props = d.get('props') or {}
            raw = (
                props.get('allowedtoact')
                or props.get('AllowedToAct')
                or props.get('msds-allowedtoactonbehalfofotheridentity')
                or props.get('msDS-AllowedToActOnBehalfOfOtherIdentity')
            )
            if raw:
                if not isinstance(raw, list):
                    raw = [raw]
                for item in raw:
                    if isinstance(item, dict):
                        principals.append(
                            item.get('ObjectIdentifier')
                            or item.get('name')
                            or str(item)
                        )
                    else:
                        principals.append(str(item))
        principals = [p for p in principals if p]
        if principals:
            found = True
            sec.mark()
            console.print(
                f"[yellow]RBCD configured[/yellow]: [bold cyan]{d['name']}[/bold cyan] "
                f"allows delegation from:"
            )
            for pname in principals:
                console.print(f"  → [green]{pname}[/green]")
            add_finding("RBCD", f"RBCD on {d['name']}")
    if found:
        print_abuse_panel("RBCD")
    else:
        sec.empty("No RBCD configured computers found")


# Rights that let a principal set msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD).
# Omit bare WriteProperty: SharpHound emits many property writes; only
# WriteAccountRestrictions / AddAllowedToAct (and full control) reliably mean RBCD.
RBCD_CONFIGURE_RIGHTS = frozenset({
    "genericall",
    "genericwrite",
    "writeowner",
    "writedacl",
    "owns",
    "allextendedrights",
    "writeaccountrestrictions",
    "addallowedtoact",
})
# Prefer specific / strongest configure rights when multiple edges exist.
RBCD_RIGHT_RANK = {
    "addallowedtoact": 100,
    "writeaccountrestrictions": 90,
    "genericall": 80,
    "genericwrite": 70,
    "writedacl": 60,
    "writeowner": 50,
    "owns": 40,
    "allextendedrights": 30,
}


def _looks_like_sid(value: str) -> bool:
    s = str(value or "")
    return s.upper().startswith("S-1-") or "-S-1-" in s.upper()


def collect_known_domain_sids(G) -> Dict[str, str]:
    """Map domain SID (S-1-5-21-…) → domain DNS/NetBIOS name for foreign SID labels.

    Cached on G.graph to avoid O(nodes) rescans from resolve_principal_display_name
    during multi-million-edge ACL walks (can-configure RBCD, etc.).
    """
    if G is None:
        return {}
    cached = G.graph.get("_bb_domain_sids")
    if isinstance(cached, dict):
        return cached
    mapping: Dict[str, str] = {}
    for n, d in G.nodes(data=True):
        if str(d.get("type") or "").lower() != "domain":
            continue
        props = d.get("props") or {}
        dname = d.get("name") or props.get("name") or props.get("Name") or ""
        candidates = [
            props.get("domainsid"),
            props.get("domainSid"),
            props.get("objectid"),
            props.get("ObjectIdentifier"),
            n if _looks_like_sid(str(n)) else None,
        ]
        for sid in candidates:
            if sid and _looks_like_sid(str(sid)) and dname and not _looks_like_sid(str(dname)):
                mapping[str(sid)] = str(dname)
    G.graph["_bb_domain_sids"] = mapping
    return mapping


def format_sid_with_domain_context(sid: str, domain_sids: Dict[str, str]) -> str:
    """Label a raw SID using known domain SID prefixes (foreign / unresolved)."""
    s = str(sid or "")
    if not _looks_like_sid(s):
        return s
    # Longest domain SID prefix match
    best = None
    best_len = -1
    for dsid, dname in (domain_sids or {}).items():
        if s == dsid or s.startswith(dsid + "-"):
            if len(dsid) > best_len:
                best = (dsid, dname)
                best_len = len(dsid)
    if best:
        dsid, dname = best
        if s == dsid:
            return f"{dname} ({s})"
        rid = s[len(dsid) + 1 :]
        return f"FOREIGN ({dname} RID-{rid})"
    return f"UNRESOLVED ({s})"


def resolve_principal_display_name(G, oid) -> str:
    """Best display name for a principal node (prefer non-SID labels)."""
    if oid not in G:
        domain_sids = collect_known_domain_sids(G) if G is not None else {}
        return format_sid_with_domain_context(str(oid), domain_sids)
    d = G.nodes[oid] or {}
    name = d.get("name") or str(oid)
    if not _looks_like_sid(name):
        return name
    props = d.get("props") or {}
    for key in ("name", "Name", "displayname", "displayName", "samaccountname", "samAccountName"):
        cand = props.get(key)
        if cand and not _looks_like_sid(str(cand)):
            return str(cand)
    domain_sids = collect_known_domain_sids(G)
    return format_sid_with_domain_context(name, domain_sids)


def _is_admin_tier_principal_name(name: str) -> bool:
    """Admin-tier groups for ACL noise (excludes Domain Controllers / operators)."""
    if not name:
        return False
    if _is_builtin_administrators_name(name):
        return True
    nl = str(name).lower()
    sam = _principal_sam(name)
    if any(
        p in nl
        for p in (
            "domain admins",
            "enterprise admins",
            "schema admins",
            "enterprise key admins",
        )
    ):
        return True
    if sam in (
        "domain admins",
        "enterprise admins",
        "schema admins",
        "enterprise key admins",
        "key admins",
        "krbtgt",
    ):
        return True
    if nl.startswith("key admins@") or nl.startswith("krbtgt@"):
        return True
    return False


# Admin-tier domain RIDs (excludes Domain Controllers 516 for computer ACL noise filters)
EXPECTED_ADMIN_RIDS = frozenset({
    "512",  # Domain Admins
    "518",  # Schema Admins
    "519",  # Enterprise Admins
    "526",  # Key Admins
    "527",  # Enterprise Key Admins
})


def _is_expected_admin_sid(oid: str, name: str = "") -> bool:
    """Builtin Administrators + domain admin-tier RIDs (incl. foreign forest EA)."""
    for val in (oid, name):
        s = str(val or "")
        su = s.upper()
        if "S-1-5-32-544" in su or su.endswith("S-1-5-32-544"):
            return True
        rid = _sid_trailing_rid(s)
        if rid in EXPECTED_ADMIN_RIDS:
            return True
    return False


def is_expected_admin_principal(G, oid: str, max_depth: int = 25) -> bool:
    """True if principal is a built-in admin (or nested into one) for ACL noise filters.

    Unlike is_expected_dcsync_principal, this does **not** treat Domain Controllers /
    RODC / Account Operators as expected computer-ACL holders — only admin tier groups.
    """
    name = ""
    if oid in G:
        name = (G.nodes[oid].get("name") or "")
        if _is_admin_tier_principal_name(name):
            return True
    if _is_expected_admin_sid(str(oid), name):
        return True
    if oid not in G:
        return False
    seen = set()
    stack = [(oid, 0)]
    while stack:
        cur, depth = stack.pop()
        if cur in seen or depth > max_depth:
            continue
        seen.add(cur)
        for _, dst, ed in G.out_edges(cur, data=True):
            label = (ed.get("label") or "").lower()
            if label not in ("memberof", "member_of", "member"):
                continue
            dname = (G.nodes.get(dst) or {}).get("name") or ""
            if _is_admin_tier_principal_name(dname) or _is_expected_admin_sid(str(dst), dname):
                return True
            if depth + 1 <= max_depth:
                stack.append((dst, depth + 1))
    return False


def collect_can_configure_rbcd(G, domain_filter=None, exclude_default_priv: bool = True) -> List[dict]:
    """Non-default principals who can configure RBCD on a computer resource.

    Scans computer in-edges only (not the full edge set) and memoizes nested
    high-priv membership checks so large SharpHound graphs stay responsive.
    Keeps a single best right per (principal, target).
    """
    best: Dict[Tuple[Any, Any], dict] = {}
    expected_cache: Dict[Any, bool] = {}

    def _is_expected(oid) -> bool:
        cached = expected_cache.get(oid)
        if cached is not None:
            return cached
        result = is_expected_admin_principal(G, oid)
        expected_cache[oid] = result
        return result

    for v, vd in G.nodes(data=True):
        if vd.get("is_azure"):
            continue
        if str(vd.get("type") or "").lower() != "computer":
            continue
        if domain_filter and not _domain_matches(vd, domain_filter):
            continue
        target = vd.get("name") or str(v)
        for u, _, ed in G.in_edges(v, data=True):
            label = ed.get("label") or ""
            label_l = label.lower()
            if label_l not in RBCD_CONFIGURE_RIGHTS:
                continue
            ud = G.nodes.get(u) or {}
            if ud.get("is_azure"):
                continue
            principal = resolve_principal_display_name(G, u)
            if exclude_default_priv and (
                _is_default_high_priv_name(principal) or _is_expected(u)
            ):
                continue
            key = (u, v)
            rank = RBCD_RIGHT_RANK.get(label_l, 0)
            prev = best.get(key)
            if prev is None or rank > prev.get("_rank", -1):
                best[key] = {
                    "principal": principal,
                    "target": target,
                    "right": label,
                    "principal_oid": u,
                    "target_oid": v,
                    "_rank": rank,
                }
    rows = [{k: v for k, v in r.items() if k != "_rank"} for r in best.values()]
    rows.sort(key=lambda r: (r["principal"], r["target"], r["right"]))
    return rows


def summarize_can_configure_rbcd(rows: List[dict]) -> List[dict]:
    """Roll up can-configure-RBCD rows by principal (count + sample targets/rights)."""
    by_prin: Dict[str, dict] = {}
    for r in rows:
        p = r.get("principal") or ""
        bucket = by_prin.get(p)
        if bucket is None:
            bucket = {
                "principal": p,
                "principal_oid": r.get("principal_oid"),
                "count": 0,
                "targets": [],
                "rights": set(),
            }
            by_prin[p] = bucket
        bucket["count"] += 1
        bucket["rights"].add(r.get("right") or "")
        if len(bucket["targets"]) < 3:
            t = r.get("target") or ""
            if t and t not in bucket["targets"]:
                bucket["targets"].append(t)
    summary = []
    for bucket in by_prin.values():
        summary.append(
            {
                "principal": bucket["principal"],
                "principal_oid": bucket["principal_oid"],
                "count": bucket["count"],
                "targets": bucket["targets"],
                "rights": sorted(bucket["rights"]),
            }
        )
    summary.sort(key=lambda s: (-s["count"], s["principal"]))
    return summary


def _rbcd_configure_severity(G, summary_row: dict, rows: List[dict]) -> Tuple[int, str]:
    """Tier can-configure-RBCD: DC target critical; bulk domain-join lower severity."""
    count = int(summary_row.get("count") or 0)
    principal = (summary_row.get("principal") or "").lower()
    rights = {str(r).lower() for r in (summary_row.get("rights") or [])}
    # Any grant on a domain controller → critical
    hits_dc = False
    for r in rows:
        if r.get("principal") != summary_row.get("principal"):
            continue
        tid = r.get("target_oid")
        tname = (r.get("target") or "").lower()
        if tid and tid in G:
            props = (G.nodes[tid].get("props") or {})
            if get_bool_prop_ci(props, ["isdc", "IsDC"]) or "domain controllers" in (
                (props.get("distinguishedname") or props.get("distinguishedName") or "")
            ).lower():
                hits_dc = True
                break
        if "dc." in tname or tname.startswith("dc") or ".dc." in tname:
            # weak name heuristic only when props missing
            if "domaincontrol" in tname or tname.startswith("dc") or "-dc." in tname:
                hits_dc = True
                break
        if tid and tid in G:
            nd = G.nodes[tid]
            # MemberOf Domain Controllers group
            for _, dst, ed in G.out_edges(tid, data=True):
                if (ed.get("label") or "").lower() not in ("memberof", "member_of", "member"):
                    continue
                gname = ((G.nodes.get(dst) or {}).get("name") or "").lower()
                if "domain controllers@" in gname or gname.startswith("domain controllers"):
                    hits_dc = True
                    break
            if hits_dc:
                break
    if hits_dc:
        return 9, "includes domain controller"
    # Common domain-join / SCCM style bulk WAR
    joinish = any(
        x in principal
        for x in ("domainjoin", "domain-join", "sccm", "mdm", "intune", "join")
    )
    war_only = rights and rights <= {"writeaccountrestrictions", "owns", "allextendedrights"}
    if count >= 20 and (joinish or war_only):
        return 7, "bulk domain-join style ACL (verify scope)"
    if count >= 50:
        return 7, "very broad computer control"
    if "genericall" in rights or "genericwrite" in rights:
        return 9, "strong write on computer object(s)"
    return 8, "can configure RBCD"


def print_can_configure_rbcd(G, domain_filter=None):
    console.rule(
        "[bold magenta]Can Configure RBCD (write AllowedToAct on resource) (AD)[/bold magenta]"
    )
    rows = collect_can_configure_rbcd(G, domain_filter)
    summary = summarize_can_configure_rbcd(rows)
    max_display = 40
    max_findings = 50
    console.print(
        f"  [dim]{len(rows)} computer grant(s) across {len(summary)} principal(s)[/dim]"
    )
    for i, s in enumerate(summary):
        samples = ", ".join(s["targets"])
        if s["count"] > len(s["targets"]):
            samples += f", … (+{s['count'] - len(s['targets'])} more)"
        rights = ", ".join(s["rights"][:4])
        score, tier_note = _rbcd_configure_severity(G, s, rows)
        if i < max_display:
            console.print(
                f"  • [green]{s['principal']}[/green] "
                f"[red]×{s['count']}[/red] computers "
                f"[dim]({rights}; {tier_note})[/dim] e.g. [cyan]{samples}[/cyan]"
            )
        if i < max_findings:
            add_finding(
                "Can Configure RBCD",
                f"{s['principal']} can configure RBCD on {s['count']} computer(s) "
                f"via {rights} [{tier_note}]",
                score=score,
            )
    if len(summary) > max_display:
        console.print(f"  [dim]... and {len(summary) - max_display} more principals[/dim]")
    if len(summary) > max_findings:
        add_finding(
            "Can Configure RBCD",
            f"{len(summary) - max_findings} additional principals with can-configure-RBCD grants",
            score=8,
        )
    if rows:
        console.print(
            Panel(
                "[bold red]Impact:[/bold red] Write msDS-AllowedToActOnBehalfOfOtherIdentity → "
                "impersonate any user to the resource (RBCD).\n"
                "[bold]Abuse:[/bold] Add attacker computer as AllowedToAct, then S4U2Self/S4U2Proxy.\n"
                "[bold]Mitigation:[/bold] Remove broad GenericAll/WriteDacl/WriteAccountRestrictions "
                "on computers from non-admin principals.",
                title="Abuse Suggestions: Can Configure RBCD",
                border_style="red",
            )
        )
    else:
        if not _QUIET_EMPTY_SECTIONS:
            console.print("[green]No non-default principals can configure RBCD[/green]")


# Edge costs for weighted pathfinding (lower = preferred). Pure MemberOf is
# expensive so multi-hop abuse chains surface over nested-group "straight to DA".
_PATH_EDGE_COSTS = {
    "forcechangepassword": 1,
    "genericall": 1,
    "genericwrite": 1,
    "writedacl": 1,
    "writeowner": 1,
    "owns": 1,
    "addkeycredentiallink": 1,
    "allowedtoact": 1,
    "addallowedtoact": 1,
    "writeaccountrestrictions": 1,
    "allextendedrights": 1,
    "getchanges": 1,
    "getchangesall": 1,
    "addmember": 2,
    "addself": 2,
    "adminto": 2,
    "localadmin": 2,
    "canrdp": 2,
    "candra": 2,
    "canpsremote": 2,
    "executeDCOM": 2,
    "executedcom": 2,
    "hassession": 2,
    "hasSIDHistory": 2,
    "hassidhistory": 2,
    "memberof": 10,
    "member": 10,
    "contains": 9,
    "gplink": 6,
}
_PATH_ABUSE_EDGE_SET = frozenset(
    k for k, c in _PATH_EDGE_COSTS.items() if c <= 3 and k not in ("memberof", "member", "contains")
)


def _norm_edge_label(label: Optional[str]) -> str:
    return (label or "").strip().lower().replace(" ", "").replace("_", "")


def edge_traversal_cost(label: Optional[str], mode: str = "short") -> float:
    """Hop cost for Dijkstra; abuse/deep modes discount control edges."""
    if (mode or "short").lower() == "short":
        return 1.0
    lab = _norm_edge_label(label)
    if lab in _PATH_EDGE_COSTS:
        return float(_PATH_EDGE_COSTS[lab])
    # Unknown edges: mild cost (not free membership spam)
    return 4.0


def path_abuse_score(G, path) -> int:
    """Higher = more high-signal abuse edges (control / session / admin)."""
    score = 0
    for i in range(len(path) - 1):
        lab = _norm_edge_label(_edge_label(G, path[i], path[i + 1]))
        cost = _PATH_EDGE_COSTS.get(lab, 4)
        if cost <= 1:
            score += 4
        elif cost <= 2:
            score += 3
        elif cost <= 3:
            score += 2
        elif lab in ("memberof", "member", "contains"):
            score += 0
        else:
            score += 1
    return score


def path_has_abuse_edge(G, path) -> bool:
    for i in range(len(path) - 1):
        lab = _norm_edge_label(_edge_label(G, path[i], path[i + 1]))
        if lab in _PATH_ABUSE_EDGE_SET or _PATH_EDGE_COSTS.get(lab, 99) <= 2:
            return True
    return False


def _dijkstra_path_weighted(G, source, target, mode: str = "abuse"):
    """Shortest path under abuse edge costs (MultiDiGraph-safe)."""

    def _weight(u, v, d):
        # MultiDiGraph: d is attribute dict for one edge key
        if isinstance(d, dict):
            return edge_traversal_cost(d.get("label"), mode)
        return edge_traversal_cost(None, mode)

    return nx.shortest_path(G, source, target, weight=_weight)


def _bounded_abuse_dfs_paths(
    G,
    source,
    target,
    *,
    cutoff: int = 8,
    max_paths: int = 8,
    max_expansions: int = 4000,
) -> List[list]:
    """
    Bounded DFS that expands abuse/control edges before pure MemberOf.

    Avoids nx.all_simple_paths explosion on dense MemberOf graphs while still
    finding multi-hop lateral chains (user→user→host→DA).
    """
    if source not in G or target not in G or source == target:
        return []
    results: List[list] = []
    seen_paths = set()
    expansions = [0]

    def _edge_priority(u, v) -> int:
        lab = _norm_edge_label(_edge_label(G, u, v))
        cost = _PATH_EDGE_COSTS.get(lab, 4)
        return cost  # lower first

    def _dfs(node, path, visited):
        if len(results) >= max_paths or expansions[0] >= max_expansions:
            return
        if len(path) - 1 > cutoff:
            return
        if node == target and len(path) > 1:
            key = tuple(path)
            if key not in seen_paths:
                seen_paths.add(key)
                results.append(list(path))
            return
        # Neighbors sorted: abuse edges first
        nbrs = []
        try:
            for nbr in G.successors(node):
                if nbr in visited:
                    continue
                nbrs.append((_edge_priority(node, nbr), nbr))
        except (nx.NetworkXError, KeyError):
            return
        nbrs.sort(key=lambda x: x[0])
        # Limit branching on pure membership fan-out
        abuse_n = [n for c, n in nbrs if c <= 3]
        member_n = [n for c, n in nbrs if c > 3]
        ordered = abuse_n + member_n[:12]
        for nbr in ordered:
            if len(results) >= max_paths or expansions[0] >= max_expansions:
                return
            expansions[0] += 1
            visited.add(nbr)
            path.append(nbr)
            _dfs(nbr, path, visited)
            path.pop()
            visited.remove(nbr)

    _dfs(source, [source], {source})
    return results


def discover_paths_between(
    G,
    source,
    target,
    *,
    mode: str = "short",
    cutoff: int = 12,
    max_paths: int = 5,
    pool_cap: int = 40,
) -> List[list]:
    """
    Discover hop-shortest and (optionally) abuse-weighted / alternate paths.

    mode:
      short — hop-shortest only (+ abuse-weighted if different)
      abuse — hop + weighted + attack-first + bounded DFS
      deep  — higher budgets for multi-hop lateral chains
    """
    mode = (mode or "short").lower()
    if mode not in ("short", "abuse", "deep"):
        mode = "short"
    found: List[list] = []
    seen = set()

    def _add(path) -> None:
        if not path or len(path) < 2:
            return
        if len(path) - 1 > cutoff:
            return
        key = tuple(path)
        if key in seen:
            return
        seen.add(key)
        found.append(list(path))

    # 1) Hop-count shortest (classic)
    try:
        p = nx.shortest_path(G, source, target)
        _add(p)
    except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError):
        pass

    # 2) Abuse-weighted shortest
    if mode in ("abuse", "deep", "short"):
        try:
            p = _dijkstra_path_weighted(G, source, target, mode="abuse")
            _add(p)
        except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError, ValueError, TypeError):
            pass

    # 2b) Attack-edge-first path (MemberOf only when landing on groups)
    if mode in ("abuse", "deep"):
        try:
            H = nx.MultiDiGraph()
            H.add_nodes_from(G.nodes(data=True))
            for u, v, k, d in G.edges(keys=True, data=True):
                lab = _norm_edge_label((d or {}).get("label"))
                vtype = str((G.nodes.get(v) or {}).get("type") or "").lower()
                if lab in ("memberof", "member") and vtype not in ("group", "azure group"):
                    continue
                if lab in ("contains",):
                    continue
                H.add_edge(u, v, key=k, **(d or {}))
            p = _dijkstra_path_weighted(H, source, target, mode="abuse")
            _add(p)
        except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError, ValueError, TypeError):
            pass

    # 3) Bounded abuse-preferring DFS (NOT all_simple_paths — that explodes on MemberOf)
    if mode in ("abuse", "deep") or (mode == "short" and len(found) < 2):
        dfs_cut = min(cutoff, 10 if mode == "deep" else 8)
        dfs_max = min(pool_cap, 12 if mode == "deep" else 6)
        expansions = 8000 if mode == "deep" else 3000
        for p in _bounded_abuse_dfs_paths(
            G,
            source,
            target,
            cutoff=dfs_cut,
            max_paths=dfs_max,
            max_expansions=expansions,
        ):
            _add(p)

    def _rank(path):
        abuse = path_abuse_score(G, path)
        length = len(path) - 1
        has_abuse = 1 if path_has_abuse_edge(G, path) else 0
        if mode in ("deep", "abuse"):
            return (-has_abuse, -abuse, length)
        return (-has_abuse, length, -abuse)

    found.sort(key=_rank)
    return found[:max_paths]


def collect_stepping_stones(
    G,
    paths: Sequence[dict],
    *,
    top: int = 15,
) -> List[dict]:
    """
    Rank intermediate principals that bridge multi-hop paths to high-value.

    These are the 'user → user → … → DA' choke points DEF CON feedback asked for.
    """
    counts: Counter = Counter()
    targets_hit: Dict[Any, set] = defaultdict(set)
    abuse_roles: Dict[Any, Counter] = defaultdict(Counter)
    for p in paths:
        path = p.get("path") or []
        if len(path) < 3:
            continue
        tname = p.get("target") or ""
        for j in range(1, len(path) - 1):
            nid = path[j]
            counts[nid] += 1
            if tname:
                targets_hit[nid].add(tname)
            lab_in = _norm_edge_label(_edge_label(G, path[j - 1], path[j]))
            if lab_in:
                abuse_roles[nid][lab_in] += 1
            lab_out = _norm_edge_label(_edge_label(G, path[j], path[j + 1]))
            if lab_out:
                abuse_roles[nid][f"out:{lab_out}"] += 1

    ranked = []
    for nid, cnt in counts.most_common():
        d = G.nodes.get(nid) or {}
        name = d.get("name") or str(nid)
        if _is_default_high_priv_name(name) or _is_classic_high_value_name(name):
            # Skip pure DA/EA group objects as "stones"
            if str(d.get("type") or "").lower() in ("group",):
                continue
        roles = abuse_roles.get(nid) or Counter()
        top_roles = [r for r, _ in roles.most_common(4) if not r.startswith("out:")]
        top_out = [r[4:] for r, _ in roles.most_common(6) if r.startswith("out:")][:3]
        ranked.append({
            "id": nid,
            "name": name,
            "type": d.get("type") or "?",
            "path_count": cnt,
            "targets": sorted(targets_hit.get(nid) or []),
            "inbound_edges": top_roles,
            "outbound_edges": top_out,
            "depth_hint": "multi-hop bridge",
        })
        if len(ranked) >= top:
            break
    return ranked


def print_stepping_stones(stones: Sequence[dict], *, top: int = 15) -> None:
    if not stones:
        return
    console.rule("[bold magenta]Stepping stones (multi-hop bridges)[/bold magenta]")
    console.print(
        "[dim]Intermediates on paths to high-value — force-change, local admin, "
        "sessions, ACLs that enable user→user→…→DA chains.[/dim]"
    )
    table = Table(
        title=f"Top {min(top, len(stones))} stepping stones",
        show_header=True,
        header_style="bold red",
    )
    table.add_column("#", justify="right", style="dim")
    table.add_column("Principal", style="cyan")
    table.add_column("Type")
    table.add_column("On paths", justify="right", style="red")
    table.add_column("Inbound", style="yellow")
    table.add_column("Outbound", style="green")
    table.add_column("HV targets", style="magenta")
    for i, row in enumerate(list(stones)[:top], 1):
        table.add_row(
            str(i),
            str(row.get("name") or ""),
            str(row.get("type") or ""),
            str(row.get("path_count") or 0),
            ", ".join(row.get("inbound_edges") or [])[:40] or "—",
            ", ".join(row.get("outbound_edges") or [])[:40] or "—",
            ", ".join((row.get("targets") or [])[:2])[:50],
        )
    console.print(table)
    top1 = stones[0]
    add_finding(
        "Stepping Stones",
        f"{top1.get('name')} bridges {top1.get('path_count')} path(s) toward high-value",
        score=8,
    )


def print_shortest_paths(
    G,
    fast=False,
    max_paths=10,
    target_filter=None,
    domain_filter=None,
    indirect=False,
    path_mode: str = "short",
    path_depth: Optional[int] = None,
    path_sources: Optional[int] = None,
    show_stepping_stones: bool = True,
):
    """
    Paths from non-admin users to high-value targets.

    path_mode:
      short — hop-shortest (default); still surfaces abuse-weighted variants
      abuse — prefer control/session chains over pure MemberOf
      deep  — deeper hop budget + more alternate multi-hop paths
    """
    mode = (path_mode or "short").lower()
    if mode not in ("short", "abuse", "deep"):
        mode = "short"
    title = {
        "short": "Paths to High-Value Targets",
        "abuse": "Abuse-weighted Paths to High-Value Targets",
        "deep": "Deep multi-hop Paths to High-Value Targets",
    }.get(mode, "Paths to High-Value Targets")
    console.rule(f"[bold magenta]{title}[/bold magenta]")
    if mode != "short":
        console.print(
            f"[dim]Path mode=[/dim][cyan]{mode}[/cyan][dim] — "
            "prefer lateral abuse edges (FCP/AdminTo/session/ACL) over nested MemberOf[/dim]"
        )

    users = [
        n for n, d in G.nodes(data=True)
        if str(d.get('type') or '').lower() in ['user', 'azure user'] and _domain_matches(d, domain_filter)
    ]
    targets = get_high_value_targets(G, domain_filter)
    if target_filter:
        targets = [t for t in targets if target_filter.lower() in t[1].lower()]
    if not targets:
        console.print("[yellow]No high-value targets found (or none match filter)[/yellow]")
        return
    if not users:
        console.print("[yellow]No user objects found for path calculation[/yellow]")
        return

    def _is_noisy_source(oid: str) -> bool:
        name = (G.nodes[oid].get("name") or "")
        return _is_default_high_priv_name(name)

    interesting_users = [u for u in users if not _is_noisy_source(u)]
    if not interesting_users:
        interesting_users = users

    priority_kw = (
        'domain admins', 'enterprise admins', 'schema admins', 'administrators', 'krbtgt',
        'global admin', 'privileged role admin',
    )
    prioritized = [t for t in targets if any(k in t[1].lower() for k in priority_kw)]

    # Budgets: deep/abuse get more room; fast still caps for enterprise graphs
    if path_depth is None:
        if mode == "deep":
            cutoff = 8 if fast else 16
        elif mode == "abuse":
            cutoff = 8 if fast else 14
        else:
            cutoff = 8 if fast else 12
    else:
        cutoff = max(2, int(path_depth))
        # --fast still caps expensive deep searches even if user set path-depth high
        if fast:
            cutoff = min(cutoff, 10 if mode == "deep" else 8)

    if path_sources is None:
        if mode == "deep":
            src_cap = 100 if fast else 400
        elif mode == "abuse":
            src_cap = 80 if fast else 300
        else:
            src_cap = 80 if fast else 250
    else:
        src_cap = max(10, int(path_sources))

    if fast:
        targets_run = (prioritized or targets)[:3]
        max_paths = min(max_paths, 5 if mode == "deep" else 3)
        console.print(
            f"[yellow]Fast mode: limited pathfinding "
            f"({len(targets_run)} high-value targets, max {max_paths} paths each, "
            f"depth≤{cutoff})[/yellow]"
        )
    else:
        targets_run = list(prioritized)
        seen_t = {t[0] for t in targets_run}
        t_limit = 10 if mode == "deep" else (8 if mode == "abuse" else 8)
        for t in targets:
            if t[0] not in seen_t:
                targets_run.append(t)
                seen_t.add(t[0])
            if len(targets_run) >= t_limit:
                break

    console.print(
        f"[dim]Searching up to {src_cap} sources · hop depth ≤ {cutoff} · "
        f"mode={mode} · max {max_paths} path(s)/target[/dim]"
    )

    all_path_records: List[dict] = []
    total_shown = 0

    for tid, tname, ttype in targets_run:
        console.print(f"\n[bold]Target:[/bold] [bold cyan]{tname}[/bold cyan] ({ttype})")
        try:
            lengths = nx.single_source_shortest_path_length(
                G.reverse(copy=False), tid, cutoff=cutoff
            )
        except Exception:
            lengths = {}
        candidates = []
        for source in interesting_users:
            if source == tid:
                continue
            if source in lengths:
                candidates.append((lengths[source], source))
        candidates.sort(key=lambda x: x[0])

        # Prefer sources that are "farther" in hop count slightly for deep mode
        # so we do not only sample length-1 MemberOf noise — still walk near first.
        pool = candidates[:src_cap]
        if mode == "deep" and len(candidates) > src_cap:
            # Mix nearest + mid-distance footholds for lateral chains
            near = candidates[: src_cap // 2]
            mid = candidates[src_cap // 2 : src_cap * 2]
            step = max(1, len(mid) // max(1, src_cap // 2))
            far_sample = mid[::step][: src_cap // 2]
            seen_s = set()
            pool = []
            for item in near + far_sample:
                if item[1] not in seen_s:
                    seen_s.add(item[1])
                    pool.append(item)
            pool = pool[:src_cap]

        scored_paths = []
        per_source_alts = 3 if mode == "deep" else (2 if mode == "abuse" else 1)
        # Cap work: deep mode still evaluates many sources × DFS
        for _, source in pool:
            paths = discover_paths_between(
                G,
                source,
                tid,
                mode=mode,
                cutoff=min(cutoff, 12 if mode == "deep" else cutoff),
                max_paths=per_source_alts,
                pool_cap=16 if mode == "deep" else 8,
            )
            for path in paths:
                scored_paths.append(
                    (
                        -path_abuse_score(G, path),
                        0 if path_has_abuse_edge(G, path) else 1,
                        len(path),
                        path,
                        source,
                    )
                )
        scored_paths.sort()
        # Deduplicate by node sequence
        shown_keys = set()
        count = 0
        for _neg_ab, _ha, _ln, path, source in scored_paths:
            key = tuple(path)
            if key in shown_keys:
                continue
            shown_keys.add(key)
            path_length = len(path) - 1
            abuse = path_abuse_score(G, path)
            tag = ""
            if path_has_abuse_edge(G, path):
                tag = " [abuse]"
            elif path_length >= 4:
                tag = " [deep]"
            formatted_path = format_path(G, path)
            console.print(
                f"  [dim]→[/dim] (hops: {path_length}, interest: {abuse}){tag} {formatted_path}"
            )
            all_path_records.append({
                "source_id": source,
                "source": G.nodes[source].get("name", source),
                "target_id": tid,
                "target": tname,
                "target_type": ttype,
                "length": path_length,
                "path": path,
                "abuse_score": abuse,
            })
            count += 1
            total_shown += 1
            if count >= max_paths:
                break

        if indirect and not fast:
            console.print(f"  [dim]Indirect paths (via groups, cutoff 5):[/dim]")
            indirect_count = 0
            for source in users[: min(len(users), 100)]:
                paths = get_indirect_paths(G, source, tid, max_depth=min(5, cutoff))
                for path in paths:
                    formatted_path = format_path(G, path)
                    console.print(f"    [dim]→[/dim] {formatted_path}")
                    indirect_count += 1
                    if indirect_count >= max_paths:
                        break
                if indirect_count >= max_paths:
                    break
        if count == 0:
            console.print("    [dim]No paths found within limit[/dim]")
        else:
            cat = "Deep Paths" if mode == "deep" else "Shortest Paths"
            add_finding(cat, f"{count} path(s) to {tname} (mode={mode})", score=7 if mode != "short" else 6)

    if show_stepping_stones and all_path_records:
        stones = collect_stepping_stones(G, all_path_records, top=15)
        if stones:
            print_stepping_stones(stones, top=12 if not fast else 6)
        elif mode in ("abuse", "deep"):
            console.print(
                "[dim]No multi-hop stepping stones (paths may be direct MemberOf only — "
                "collection may lack sessions/ACLs/AdminTo).[/dim]"
            )
    return all_path_records

def print_dangerous_permissions(G, domain_filter=None, indirect=False, fast=False):
    sec = DeferredSection("Dangerous Permissions on High-Value Objects")
    dangerous_rights = {'genericall', 'owns', 'writedacl', 'writeowner', 'allextendedrights', 'genericwrite', 'addmember', 'resetpassword', 'forcechangepassword', 'manageca', 'managecertificates', 'enroll', 'certificateenroll', 'writeproperty'}
    azure_dangerous = {'genericall', 'owns', 'writedacl', 'writeowner', 'addsecret', 'addcertificate', 'addowner', 'execute', 'canread', 'canwrite', 'candelete'}
    targets = get_high_value_targets(G, domain_filter)
    found = False
    if not targets:
        sec.empty("No high-value targets found")
        return
    # Enterprise: prefer classic DA/EA/Administrators/krbtgt when HV set is huge
    max_targets = 40 if fast else 80
    limited_note = None
    if len(targets) > max_targets:
        priority = _priority_high_value_targets(G, domain_filter, limit=max_targets)
        if priority:
            limited_note = (
                f"Limiting dangerous-ACL scan to {len(priority)} priority high-value "
                f"targets (of {len(targets)} total; use without --fast for more)"
            )
            targets = priority
        else:
            targets = targets[:max_targets]
    max_display = 40
    max_findings = 50
    shown = 0
    findings_n = 0
    for tid, tname, ttype in targets:
        incoming = G.in_edges(tid, data=True)
        is_azure = G.nodes[tid].get('is_azure', False)
        rights_set = azure_dangerous if is_azure else dangerous_rights
        dangerous_edges = []
        for u, v, d in incoming:
            if u not in G.nodes or 'label' not in d:
                continue
            if d['label'].lower() not in rights_set:
                continue
            uname = G.nodes[u].get('name') or str(u)
            # Expected high-priv holders on HV objects are noise, not findings
            if _is_default_high_priv_name(uname):
                continue
            if not is_azure and is_expected_admin_principal(G, u):
                continue
            dangerous_edges.append((u, d['label']))
        if dangerous_edges:
            found = True
            sec.mark()
            if limited_note:
                console.print(f"[yellow]{limited_note}[/yellow]")
                limited_note = None
            if shown == 0:
                console.print(
                    "[dim]Showing non-default principals only "
                    "(Domain Admins / EA / Builtin Admins filtered)[/dim]"
                )
            if shown < max_display:
                console.print(f"\n[bold cyan]{tname} ({ttype}):[/bold cyan]")
                rights_by_type = defaultdict(list)
                for principal_oid, right in dangerous_edges:
                    rights_by_type[right].append(principal_oid)
                for right, principals in rights_by_type.items():
                    principal_names = [
                        resolve_principal_display_name(G, p) for p in principals[:5]
                    ]
                    count = len(principals)
                    extra = f" ... and {count - 5} more" if count > 5 else ""
                    console.print(
                        f"  • [yellow]{right}[/yellow]: "
                        f"[green]{', '.join(principal_names)}{extra}[/green]"
                    )
                console.print(
                    "    [dim](Note: Only direct non-default rights; "
                    "indirect via groups not included)[/dim]"
                )
                shown += 1
            if findings_n < max_findings:
                add_finding(
                    "Dangerous Permissions",
                    f"Non-default dangerous rights on {tname}",
                    score=9,
                )
                findings_n += 1
    if found and shown < findings_n:
        console.print(
            f"[dim]... displayed {shown} of {findings_n} dangerous-ACL targets[/dim]"
        )
    if findings_n >= max_findings:
        add_finding(
            "Dangerous Permissions",
            f"Additional high-value objects with non-default dangerous ACLs "
            f"(capped at {max_findings} findings)",
            score=9,
        )
    if indirect:
        console.print(f"\n[dim]Checking indirect dangerous permissions via groups...[/dim]")
        # Only walk edges into scanned targets (not full graph edge set)
        for tid, tname, ttype in targets[:max_targets]:
            for u, _, d in G.in_edges(tid, data=True):
                if 'label' not in d:
                    continue
                rights_set = (
                    azure_dangerous
                    if G.nodes[tid].get('is_azure', False)
                    else dangerous_rights
                )
                if d['label'].lower() not in rights_set:
                    continue
                group_name = G.nodes[u]['name']
                if _is_default_high_priv_name(group_name):
                    continue
                if G.nodes[u]['type'].lower() in ['group', 'azure group']:
                    members = [
                        m for m in G.predecessors(u)
                        if any(
                            edge_data.get('label') == 'MemberOf'
                            for edge_data in (G.get_edge_data(m, u) or {}).values()
                        )
                    ]
                    if members:
                        console.print(
                            f"  [yellow]Indirect via group {group_name}[/yellow]: "
                            f"{', '.join([G.nodes[m]['name'] for m in members[:3]])}"
                        )
    if found:
        print_abuse_panel("Dangerous Permissions")
    else:
        sec.empty("No non-default dangerous ACLs found on high-value objects")


# Non-HV ACL abuse: ForceChangePassword, GenericAll/Write on users/groups/computers
# that HV scan misses. Bulk computer GenericWrite (connector noise) is suppressed.
INTERESTING_ACL_RIGHTS = frozenset({
    "forcechangepassword",
    "resetpassword",
    "genericall",
    "genericwrite",
    "writedacl",
    "writeowner",
    "owns",
    "addmember",
    "addkeycredentiallink",
    "allextendedrights",
})
INTERESTING_ACL_TARGET_TYPES = frozenset({"user", "computer", "group"})
# Per principal+right: more computer targets than this = connector inventory noise
INTERESTING_ACL_MAX_COMPUTER_TARGETS = 25
INTERESTING_ACL_MAX_USER_TARGETS = 40
INTERESTING_ACL_MAX_GROUP_TARGETS = 40
INTERESTING_ACL_MAX_DISPLAY = 50
INTERESTING_ACL_MAX_FINDINGS = 60


def _interesting_acl_score(right_l: str, target_type_l: str) -> int:
    if right_l in ("forcechangepassword", "resetpassword", "addkeycredentiallink"):
        return 8
    if right_l in ("genericall", "writedacl", "writeowner", "owns", "allextendedrights"):
        return 8
    if right_l == "addmember":
        return 7
    if right_l == "genericwrite":
        return 7 if target_type_l in ("user", "computer", "group") else 6
    return 6


def collect_interesting_acl_abuse(G, domain_filter=None) -> List[dict]:
    """Non-default dangerous ACLs on user/computer/group targets (including non-HV).

    Complements print_dangerous_permissions (HV-only). Suppresses broad principals,
    expected admins, and bulk computer GenericWrite/GenericAll (connector noise).
    """
    hv_oids = {tid for tid, _, _ in get_high_value_targets(G, domain_filter)}
    # (principal_name, right, target_type_l) -> list of target names
    buckets: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    right_display: Dict[Tuple[str, str, str], str] = {}

    for u, v, ed in G.edges(data=True):
        label = ed.get("label") or ""
        ll = label.lower()
        if ll not in INTERESTING_ACL_RIGHTS:
            continue
        ud = G.nodes.get(u) or {}
        vd = G.nodes.get(v) or {}
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        ttype = str(vd.get("type") or "").lower()
        if ttype not in INTERESTING_ACL_TARGET_TYPES:
            continue
        # HV targets already covered by print_dangerous_permissions
        if v in hv_oids:
            continue
        uname = ud.get("name") or str(u)
        if _is_default_high_priv_name(uname) or _is_broad_principal_name(uname):
            continue
        if is_expected_admin_principal(G, u):
            continue
        tname = vd.get("name") or str(v)
        key = (uname, ll, ttype)
        buckets[key].append(tname)
        right_display[key] = label

    rows: List[dict] = []
    for key, tnames in buckets.items():
        uname, ll, ttype = key
        uniq = sorted(set(tnames))
        n = len(uniq)
        if ttype == "computer" and n > INTERESTING_ACL_MAX_COMPUTER_TARGETS:
            continue
        if ttype == "user" and n > INTERESTING_ACL_MAX_USER_TARGETS:
            continue
        if ttype == "group" and n > INTERESTING_ACL_MAX_GROUP_TARGETS:
            continue
        rows.append(
            {
                "principal": uname,
                "right": right_display[key],
                "right_l": ll,
                "target_type": ttype,
                "targets": uniq,
                "count": n,
                "score": _interesting_acl_score(ll, ttype),
            }
        )
    # Highest score, then most targets, then name
    rows.sort(key=lambda r: (-r["score"], -r["count"], r["principal"], r["right_l"]))
    return rows


def print_interesting_acl_abuse(G, domain_filter=None):
    """Surface non-HV ACL abuse that HV-only dangerous-permissions scan misses."""
    rows = collect_interesting_acl_abuse(G, domain_filter)
    if not rows:
        sec = DeferredSection(
            "Interesting ACL Abuse (users / computers / groups, non-high-value)"
        )
        sec.empty(
            "No interesting non-high-value ACL abuse found "
            "(non-default ForceChangePassword / GenericAll / GenericWrite / …)"
        )
        return
    console.rule(
        "[bold magenta]Interesting ACL Abuse "
        "(users / computers / groups, non-high-value)[/bold magenta]"
    )
    console.print(
        "[dim]Non-default principals only; bulk computer GenericWrite suppressed; "
        "high-value targets listed in the section above[/dim]"
    )
    shown = 0
    findings_n = 0
    for r in rows:
        examples = ", ".join(r["targets"][:3])
        extra = f" … +{r['count'] - 3} more" if r["count"] > 3 else ""
        tlabel = r["target_type"]
        if shown < INTERESTING_ACL_MAX_DISPLAY:
            if r["count"] == 1:
                console.print(
                    f"  • [green]{r['principal']}[/green] --[{r['right']}]--> "
                    f"[cyan]{r['targets'][0]}[/cyan] ({tlabel})"
                )
            else:
                console.print(
                    f"  • [green]{r['principal']}[/green] --[{r['right']}]--> "
                    f"[cyan]{r['count']}[/cyan] {tlabel}(s) "
                    f"[dim]({examples}{extra})[/dim]"
                )
            shown += 1
        if findings_n < INTERESTING_ACL_MAX_FINDINGS:
            if r["count"] == 1:
                detail = (
                    f"{r['principal']} has {r['right']} on "
                    f"{r['targets'][0]} ({tlabel})"
                )
            else:
                detail = (
                    f"{r['principal']} has {r['right']} on {r['count']} {tlabel}(s) "
                    f"(e.g. {examples}{extra})"
                )
            add_finding("Dangerous Permissions", detail, score=r["score"])
            findings_n += 1
    if len(rows) > INTERESTING_ACL_MAX_DISPLAY:
        console.print(
            f"[dim]… displayed {INTERESTING_ACL_MAX_DISPLAY} of {len(rows)} ACL abuse rows[/dim]"
        )
    print_abuse_panel("Dangerous Permissions")


def graph_has_azure(G) -> bool:
    """True if the graph contains any AzureHound / Entra node."""
    for _, d in G.nodes(data=True):
        if d.get("is_azure"):
            return True
        typ = str(d.get("type") or "").lower()
        if typ.startswith("azure") or "tenant" in typ:
            return True
    return False


def collect_broad_principal_acls(G, domain_filter=None) -> List[dict]:
    """Dangerous ACLs held by Everyone / Authenticated Users / Domain Users."""
    dangerous = {
        "genericall", "genericwrite", "writedacl", "writeowner", "owns",
        "forcechangepassword", "resetpassword", "allextendedrights",
        "addmember", "addkeycredentiallink",
    }
    interesting_types = {
        "user", "computer", "gpo", "group", "domain", "ou",
        "certificate template", "enterprise ca",
    }
    rows: List[dict] = []
    for u, v, ed in G.edges(data=True):
        label = (ed.get("label") or "")
        label_l = label.lower()
        if label_l not in dangerous:
            continue
        ud = G.nodes.get(u) or {}
        vd = G.nodes.get(v) or {}
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        principal = ud.get("name") or str(u)
        if not _is_broad_principal_name(principal):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        vtype = str(vd.get("type") or "").lower()
        if vtype not in interesting_types:
            continue
        rows.append(
            {
                "principal": principal,
                "target": vd.get("name") or str(v),
                "target_type": vd.get("type") or "?",
                "right": label,
            }
        )
    rows.sort(key=lambda r: (r["principal"], r["target_type"], r["target"], r["right"]))
    return rows


def print_broad_principal_acls(G, domain_filter=None):
    sec = DeferredSection(
        "Broad Principal ACLs (Everyone / Auth Users / Domain Users) (AD)"
    )
    rows = collect_broad_principal_acls(G, domain_filter)
    max_display = 40
    max_findings = 50
    for i, r in enumerate(rows):
        sec.mark()
        if i < max_display:
            console.print(
                f"  • [red]{r['principal']}[/red] --[{r['right']}]--> "
                f"[cyan]{r['target']}[/cyan] ({r['target_type']})"
            )
        if i < max_findings:
            add_finding(
                "Broad Principal ACL",
                f"{r['principal']} has {r['right']} on {r['target']} ({r['target_type']})",
                score=9,
            )
    if len(rows) > max_display:
        console.print(f"  [dim]... and {len(rows) - max_display} more[/dim]")
    if rows:
        console.print(
            Panel(
                "[bold red]Impact:[/bold red] Domain-wide principals with write/reset rights → "
                "any authenticated user can abuse the target.\n"
                "[bold]Mitigation:[/bold] Remove Everyone/Authenticated Users/Domain Users from "
                "dangerous ACLs; prefer tiered admin groups.",
                title="Abuse Suggestions: Broad Principal ACLs",
                border_style="red",
            )
        )
    else:
        sec.empty("No dangerous ACLs held by Everyone/Auth Users/Domain Users")


def _user_has_spn(props) -> bool:
    """True if the user is Kerberoastable via hasspn flag or non-empty SPN list.

    Some collections set ``serviceprincipalnames`` without a reliable ``hasspn``
    bool (partial ObjectProps, older exporters, hand-merged JSON). Counting
    ``"hasspn": true`` in raw JSON can also miss accounts that only have the list.
    """
    if get_bool_prop_ci(props, ['hasspn', 'hasSPN', 'has_spn']):
        return True
    spns = _prop_raw_ci(
        props,
        ['serviceprincipalnames', 'servicePrincipalNames', 'serviceprincipalname', 'ServicePrincipalNames'],
    )
    if isinstance(spns, list):
        return any(bool(s) for s in spns)
    if isinstance(spns, str):
        return bool(spns.strip())
    return False


def print_kerberoastable(G, domain_filter=None):
    sec = DeferredSection("Kerberoastable Accounts (AD)")
    hits = []
    max_display = 50
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() != 'user':
            continue
        props = d.get('props') or {}
        hasspn = _user_has_spn(props)
        # Note: SharpHound "sensitive" = NOT_DELEGATED (cannot be delegated), NOT
        # "immune to Kerberoast". Still roastable offline — do not filter it out.
        enabled = _account_is_enabled(props, default=True)
        # krbtgt always has an SPN but is not a practical Kerberoast target here
        name = d.get('name') or ''
        if name.upper().startswith('KRBTGT@') or name.upper() == 'KRBTGT':
            continue
        if hasspn and enabled:
            hits.append((n, d))
    if not hits:
        sec.empty("None found")
        return
    sec.mark()
    console.print(f"[dim]Found {len(hits)} kerberoastable account(s)[/dim]")
    for i, (oid, d) in enumerate(hits):
        props = d.get('props') or {}
        uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
        uac_str = f" | UAC: {decode_uac(uac_raw)}" if uac_raw is not None else ""
        ctx = format_privilege_context_tags(d)
        is_priv, _ = is_member_of_privileged_group(G, oid)
        priv_tag = " [red][PRIV][/red]" if is_priv else ""
        if i < max_display:
            console.print(f"  • [cyan]{d['name']}[/cyan]{uac_str}{ctx}{priv_tag}")
        # One findings-table row per account (not a single aggregated count)
        add_finding("Kerberoastable", f"{d['name']} has SPN (Kerberoastable){ctx}", score=5)
    if len(hits) > max_display:
        console.print(
            f"  [dim]... and {len(hits) - max_display} more "
            f"(total {len(hits)}; use --export json for full list)[/dim]"
        )
    print_abuse_panel("Kerberoastable")

def print_as_rep_roastable(G, domain_filter=None):
    sec = DeferredSection("AS-REP Roastable Accounts (DONT_REQ_PREAUTH) (AD)")
    hits = []
    max_display = 50
    for n, d in G.nodes(data=True):
        if d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get('type', '')).lower() != 'user':
            continue
        props = d.get('props') or {}
        dontreqpreauth = get_bool_prop_ci(
            props, ['dontreqpreauth', 'dontReqPreauth', 'dont_req_preauth']
        )
        if not dontreqpreauth:
            uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
            try:
                # DONT_REQ_PREAUTH
                dontreqpreauth = bool(int(uac_raw) & 0x400000)
            except (TypeError, ValueError):
                pass
        # "sensitive" (NOT_DELEGATED) does not block AS-REP roasting
        enabled = _account_is_enabled(props, default=True)
        if dontreqpreauth and enabled:
            hits.append((n, d))
    if not hits:
        sec.empty("None found")
        return
    sec.mark()
    console.print(f"[dim]Found {len(hits)} AS-REP roastable account(s)[/dim]")
    for i, (oid, d) in enumerate(hits):
        props = d.get('props') or {}
        uac_raw = _prop_raw_ci(props, ['useraccountcontrol', 'UserAccountControl'])
        uac_str = f" | UAC: {decode_uac(uac_raw)}" if uac_raw is not None else ""
        ctx = format_privilege_context_tags(d)
        is_priv, _ = is_member_of_privileged_group(G, oid)
        priv_tag = " [red][PRIV][/red]" if is_priv else ""
        if i < max_display:
            console.print(f"  • [cyan]{d['name']}[/cyan]{uac_str}{ctx}{priv_tag}")
        add_finding(
            "AS-REP Roastable",
            f"{d['name']} has DONT_REQ_PREAUTH (AS-REP roastable){ctx}",
            score=5,
        )
    if len(hits) > max_display:
        console.print(
            f"  [dim]... and {len(hits) - max_display} more "
            f"(total {len(hits)}; use --export json for full list)[/dim]"
        )
    print_abuse_panel("AS-REP Roastable")


PRIVILEGED_GROUP_MATCHERS = (
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators@",
    "builtin\\administrators",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "dnsadmins",
    "group policy creator owners",
    "enterprise key admins",
    "key admins@",
)


def _group_name_is_privileged(name: str) -> bool:
    if not name:
        return False
    if _is_builtin_administrators_name(name):
        return True
    nl = str(name).lower()
    if any(m in nl for m in PRIVILEGED_GROUP_MATCHERS):
        return True
    sam = _principal_sam(name)
    return sam in (
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "dnsadmins",
        "account operators",
        "backup operators",
        "server operators",
        "print operators",
        "group policy creator owners",
        "enterprise key admins",
        "key admins",
    )


def is_member_of_privileged_group(G, oid: str, max_depth: int = 25) -> Tuple[bool, List[str]]:
    """True if principal is nested MemberOf a privileged group (DA/EA/Administrators/…).

    Returns (is_priv, list of privileged group names on the path).
    """
    if oid not in G:
        return False, []
    priv_groups: List[str] = []
    seen = set()
    stack = [(oid, 0)]
    while stack:
        cur, depth = stack.pop()
        if cur in seen or depth > max_depth:
            continue
        seen.add(cur)
        # Outbound MemberOf (user → group)
        for _, dst, ed in G.out_edges(cur, data=True):
            label = (ed.get("label") or "").lower()
            if label not in ("memberof", "member_of", "member"):
                continue
            nd = G.nodes.get(dst) or {}
            name = nd.get("name") or ""
            if _group_name_is_privileged(name):
                if name not in priv_groups:
                    priv_groups.append(name)
            if depth + 1 <= max_depth:
                stack.append((dst, depth + 1))
    return bool(priv_groups), priv_groups


def collect_privileged_roast_targets(G, domain_filter=None) -> List[dict]:
    """Users that are Kerberoastable and/or AS-REP roastable and nested into priv groups.

    Also treats AdminCount=1 + roastable as privileged when group walk finds nothing
    (partial collections / missing MemberOf edges).
    """
    rows: List[dict] = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure", False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get("type", "")).lower() != "user":
            continue
        props = d.get("props") or {}
        name = d.get("name") or ""
        if name.upper().startswith("KRBTGT@") or name.upper() == "KRBTGT":
            continue
        # Do not filter SharpHound "sensitive" (NOT_DELEGATED) — still roastable.
        enabled = _account_is_enabled(props, default=True)
        if not enabled:
            continue
        kerb = _user_has_spn(props)
        asrep = get_bool_prop_ci(
            props, ["dontreqpreauth", "dontReqPreauth", "dont_req_preauth"]
        )
        if not asrep:
            uac_raw = _prop_raw_ci(props, ["useraccountcontrol", "UserAccountControl"])
            try:
                asrep = bool(int(uac_raw) & 0x400000)
            except (TypeError, ValueError):
                pass
        if not kerb and not asrep:
            continue
        is_priv, groups = is_member_of_privileged_group(G, n)
        if not is_priv and get_bool_prop_ci(props, ["admincount", "adminCount"], default=False):
            is_priv = True
            groups = list(groups) + ["AdminCount=1"]
        if not is_priv:
            continue
        rows.append(
            {
                "oid": n,
                "name": name,
                "kerberoastable": kerb,
                "asrep": asrep,
                "groups": groups,
                "node": d,
            }
        )
    rows.sort(key=lambda r: (not r["kerberoastable"] or not r["asrep"], r["name"]))
    return rows


def print_privileged_roast_targets(G, domain_filter=None):
    sec = DeferredSection(
        "Privileged Kerberoast / AS-REP (nested into DA/EA/…) (AD)"
    )
    rows = collect_privileged_roast_targets(G, domain_filter)
    if not rows:
        sec.empty("No privileged Kerberoast / AS-REP targets found")
        return
    sec.mark()
    max_display = 30
    for i, r in enumerate(rows):
        kinds = []
        if r["kerberoastable"]:
            kinds.append("Kerberoast")
        if r["asrep"]:
            kinds.append("AS-REP")
        kind_str = "+".join(kinds)
        groups = ", ".join(r["groups"][:3])
        if len(r["groups"]) > 3:
            groups += f" (+{len(r['groups']) - 3})"
        ctx = format_privilege_context_tags(r["node"])
        if i < max_display:
            console.print(
                f"  • [red]{r['name']}[/red] [{kind_str}] via [cyan]{groups}[/cyan]{ctx}"
            )
        if r["kerberoastable"]:
            add_finding(
                "Privileged Kerberoastable",
                f"{r['name']} is Kerberoastable and member of {groups}{ctx}",
                score=9,
            )
        if r["asrep"]:
            add_finding(
                "Privileged AS-REP Roastable",
                f"{r['name']} is AS-REP roastable and member of {groups}{ctx}",
                score=9,
            )
    if len(rows) > max_display:
        console.print(f"  [dim]... and {len(rows) - max_display} more[/dim]")
    if rows:
        console.print(
            Panel(
                "[bold red]Impact:[/bold red] Roasting a privileged account can yield DA/EA credentials offline.\n"
                "[bold]Abuse:[/bold] Kerberoast SPN users / AS-REP roast DONT_REQ_PREAUTH, then crack.\n"
                "[bold]Mitigation:[/bold] Remove SPNs and preauth-disable from privileged accounts; "
                "use gMSAs; protect with Protected Users.",
                title="Abuse Suggestions: Privileged Roast",
                border_style="red",
            )
        )


def print_sessions_localadmin(G, domain_filter=None, fast=False):
    """Summarize LocalAdmin/RDP/DCOM breadth and HasSession inventory.

    Single O(E) edge pass — enterprise graphs have millions of edges; never
    re-scan the full edge set per principal (was quadratic and hung on large
    collections even under --fast / --quick-wins).
    """
    console.rule("[bold magenta]Session / LocalAdmin / RDP / DCOM Summary (AD)[/bold magenta]")
    computers = {
        n
        for n, d in G.nodes(data=True)
        if str(d.get("type") or "").lower() == "computer"
        and _domain_matches(d, domain_filter)
        and not d.get("is_azure", False)
    }
    if not computers:
        console.print("[yellow]No computers found[/yellow]")
        return
    table = Table(title="Top Local Admins / RDP / DCOM", show_header=True, header_style="bold magenta")
    table.add_column("Principal", style="cyan")
    table.add_column("Rights", justify="right")
    table.add_column("Count", justify="right")
    table.add_column("Examples", style="green")
    from collections import defaultdict, Counter
    # Local group edges only — GenericAll is an AD object ACL, not local admin.
    rights = frozenset({"LocalAdmin", "AdminTo", "CanRDP", "ExecuteDCOM"})
    counts = defaultdict(Counter)
    # right -> principal -> up to 3 example computer display names
    examples_map = defaultdict(lambda: defaultdict(list))
    max_examples = 3
    max_sess = 20 if fast else 40
    max_priv_check = 50 if fast else 200
    unique_sess = []
    seen_sess = set()

    for u, v, d in G.edges(data=True):
        label = d.get("label") or ""
        if label in rights and v in computers:
            counts[label][u] += 1
            ex = examples_map[label][u]
            if len(ex) < max_examples:
                ex.append(resolve_principal_display_name(G, v))
            continue
        if label != "HasSession":
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        if str(ud.get("type") or "").lower() == "computer":
            comp, user = u, v
        elif str(vd.get("type") or "").lower() == "computer":
            comp, user = v, u
        else:
            continue
        if domain_filter and not (
            _domain_matches(G.nodes.get(comp) or {}, domain_filter)
            or _domain_matches(G.nodes.get(user) or {}, domain_filter)
        ):
            continue
        key = (comp, user)
        if key in seen_sess:
            continue
        seen_sess.add(key)
        unique_sess.append((comp, user))

    for right, c in counts.items():
        for principal, count in c.most_common(5):
            table.add_row(
                resolve_principal_display_name(G, principal),
                right,
                str(count),
                ", ".join(examples_map[right][principal][:max_examples]),
            )
    console.print(table)

    sess_table = Table(
        title="HasSession (user sessions on computers)",
        show_header=True,
        header_style="bold yellow",
    )
    sess_table.add_column("Computer", style="cyan")
    sess_table.add_column("User", style="green")
    for i, (c, u) in enumerate(unique_sess):
        if i >= max_sess:
            break
        sess_table.add_row(
            resolve_principal_display_name(G, c),
            resolve_principal_display_name(G, u),
        )
    if unique_sess:
        console.print(sess_table)
        if len(unique_sess) > max_sess:
            console.print(f"  [dim]... and {len(unique_sess) - max_sess} more sessions[/dim]")
        # High-signal: one privileged session sample (cap BFS checks on large graphs)
        for c, u in unique_sess[:max_priv_check]:
            uname = resolve_principal_display_name(G, u)
            if is_member_of_privileged_group(G, u)[0] or _is_default_high_priv_name(uname):
                cname = resolve_principal_display_name(G, c)
                add_finding(
                    "HasSession",
                    f"Privileged session: {uname} on {cname}",
                    score=7,
                )
                break
    else:
        console.print("[dim]No HasSession edges in graph (sessions may not have been collected)[/dim]")
    console.print(
        f"[dim]Total computers: {len(computers)} · HasSession pairs: {len(unique_sess)}[/dim]"
    )

def parse_principal_list_file(path: str) -> List[str]:
    """
    Load a line-delimited list of principal names from a text file.

    Skips blank lines and ``#`` comments (full-line or trailing).
    Supports UTF-8 with optional BOM. Raises FileNotFoundError / OSError
    on I/O failure; ValueError if the file yields no names.
    """
    if not path:
        raise ValueError("principal list path is empty")
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"Principal list file not found: {path}")
    names: List[str] = []
    with open(p, "r", encoding="utf-8-sig") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # Strip trailing inline comments (name  # note)
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if not line:
                continue
            names.append(line)
    if not names:
        raise ValueError(f"No principal names found in {path}")
    return names


def merge_principal_csv_and_file(
    csv_value: Optional[str] = None,
    file_path: Optional[str] = None,
) -> Optional[str]:
    """
    Merge comma-separated CLI principals with a line-delimited file.

    Returns a comma-joined unique list (first-seen order) or None if empty.
    File names are appended after CLI names.
    """
    parts: List[str] = []
    seen = set()

    def _add(name: str) -> None:
        n = (name or "").strip()
        if not n:
            return
        key = n.upper()
        if key in seen:
            return
        seen.add(key)
        parts.append(n)

    if csv_value:
        for piece in str(csv_value).split(","):
            _add(piece)
    if file_path:
        for piece in parse_principal_list_file(file_path):
            _add(piece)
    if not parts:
        return None
    return ",".join(parts)


def apply_principal_list_files_to_args(args) -> None:
    """Resolve --owned-file / --from-user-file into args.owned / args.from_user."""
    owned_file = getattr(args, "owned_file", None)
    from_user_file = getattr(args, "from_user_file", None)
    if owned_file:
        try:
            args.owned = merge_principal_csv_and_file(
                getattr(args, "owned", None), owned_file
            )
        except (OSError, ValueError) as e:
            console.print(f"[red]--owned-file: {e}[/red]")
            sys.exit(2)
        n = len([x for x in (args.owned or "").split(",") if x.strip()])
        console.print(f"[dim]Loaded {n} owned principal(s) from {owned_file}[/dim]")
    if from_user_file:
        try:
            args.from_user = merge_principal_csv_and_file(
                getattr(args, "from_user", None), from_user_file
            )
        except (OSError, ValueError) as e:
            console.print(f"[red]--from-user-file: {e}[/red]")
            sys.exit(2)
        n = len([x for x in (args.from_user or "").split(",") if x.strip()])
        console.print(
            f"[dim]Loaded {n} compromise principal(s) from {from_user_file}[/dim]"
        )


def print_paths_to_owned(G, owned_str, domain_filter=None):
    if not owned_str:
        return
    console.rule("[bold magenta]Shortest Paths to Owned Principals[/bold magenta]")
    owned_list = [o.strip() for o in owned_str.split(',') if o.strip()]
    owned_oids = []
    for o in owned_list:
        oid, err = lookup_principal(G, o, domain_filter=domain_filter)
        if err:
            console.print(f"[yellow]{err}[/yellow]")
            continue
        d = G.nodes[oid]
        owned_oids.append((oid, d['name'], d['type']))
    if not owned_oids:
        return
    for tid, tname, ttype in owned_oids:
        console.print(f"\n[bold red]Owned target:[/bold red] [bold cyan]{tname}[/bold cyan] ({ttype})")
        count = 0
        for source_oid, sd in G.nodes(data=True):
            if sd['type'].lower() not in ['user', 'azure user']:
                continue
            if not nx.has_path(G, source_oid, tid):
                continue
            try:
                path = nx.shortest_path(G, source_oid, tid)
                formatted = format_path(G, path)
                console.print(f"  [dim]→ Length {len(path)-1}:[/dim] {formatted}")
                count += 1
                if count >= 10:
                    break
            except nx.NetworkXNoPath:
                continue
        add_finding("Owned Paths", f"Paths to owned {tname}", score=9)

def format_path_plain(G, path) -> str:
    """Plain-text path string (no Rich markup) for --golden-path."""
    if not path:
        return ""
    parts: List[str] = []
    for i in range(len(path) - 1):
        u, v = path[i], path[i + 1]
        uname = (G.nodes.get(u) or {}).get("name") or str(u)
        lab = _edge_label(G, u, v)
        parts.append(f"{uname} --[{lab}]-->")
    last = path[-1]
    lname = (G.nodes.get(last) or {}).get("name") or str(last)
    parts.append(str(lname))
    return " ".join(parts)


def resolve_domain_admin_targets(G, domain_filter=None) -> List[Tuple[Any, str, str]]:
    """Locate Domain Admins group node(s) (exact-ish name match)."""
    hits: List[Tuple[Any, str, str, int]] = []
    for oid, d in G.nodes(data=True):
        if not _domain_matches(d, domain_filter):
            continue
        name = d.get("name") or ""
        nl = name.lower()
        typ = str(d.get("type") or "").lower()
        if "domain admins" not in nl:
            continue
        # Prefer group objects named Domain Admins
        rank = 0
        if typ in ("group", "azure group"):
            rank -= 10
        if nl.startswith("domain admins@") or nl == "domain admins":
            rank -= 5
        if "enterprise" in nl:
            rank += 20  # not Domain Admins
            continue
        hits.append((oid, name, typ or "Group", rank))
    hits.sort(key=lambda x: (x[3], x[1].lower()))
    return [(oid, name, typ) for oid, name, typ, _ in hits]


def _resolve_named_sources(G, names_csv: Optional[str], domain_filter=None) -> List[Any]:
    if not names_csv:
        return []
    out = []
    for raw in str(names_csv).split(","):
        ident = raw.strip()
        if not ident:
            continue
        oid, err = lookup_principal(G, ident, domain_filter=domain_filter)
        if err:
            console.print(f"[yellow]{err}[/yellow]")
            continue
        out.append(oid)
    return out


def find_golden_path(
    G,
    domain_filter=None,
    *,
    from_principals: Optional[str] = None,
    path_depth: int = 16,
    prefer_abuse: bool = True,
) -> Optional[dict]:
    """
    Find a single best path to Domain Admins.

    Preference order:
      1. Optional --from-user / --path-from style sources if provided
      2. Abuse-heavy multi-hop chains over pure MemberOf
      3. Non-admin footholds over nested DA members as the start
    """
    targets = resolve_domain_admin_targets(G, domain_filter)
    if not targets:
        return None

    forced_sources = _resolve_named_sources(G, from_principals, domain_filter)
    cutoff = max(2, int(path_depth or 16))
    best: Optional[Tuple] = None  # (rank_tuple, path, tid, tname, source)

    def _is_noisy_start(oid: str) -> bool:
        name = (G.nodes.get(oid) or {}).get("name") or ""
        return _is_default_high_priv_name(name) or _is_classic_high_value_name(name)

    for tid, tname, ttype in targets:
        try:
            lengths = nx.single_source_shortest_path_length(
                G.reverse(copy=False), tid, cutoff=cutoff
            )
        except Exception:
            lengths = {}
        if not lengths:
            continue

        if forced_sources:
            candidates = [s for s in forced_sources if s in lengths and s != tid]
        else:
            # Users (prefer) that can reach DA within cutoff
            candidates = []
            for s, dist in lengths.items():
                if s == tid:
                    continue
                st = str((G.nodes.get(s) or {}).get("type") or "").lower()
                if st not in ("user", "azure user"):
                    continue
                if _is_noisy_start(s):
                    continue
                candidates.append(s)
            # Nearest non-admin users first (cheap hop-shortest often enough)
            candidates.sort(key=lambda s: (lengths.get(s, 999), s))
            # Keep golden-path snappy: evaluate a bounded set of footholds
            candidates = candidates[:80]

        mode = "abuse" if prefer_abuse else "short"
        for source in candidates:
            # Fast path first (hop-shortest), then abuse discoverer only if useful
            paths = []
            try:
                paths.append(nx.shortest_path(G, source, tid))
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
            if prefer_abuse:
                try:
                    for p in discover_paths_between(
                        G,
                        source,
                        tid,
                        mode=mode,
                        cutoff=min(cutoff, 10),
                        max_paths=2,
                        pool_cap=6,
                    ):
                        if p not in paths:
                            paths.append(p)
                except Exception:
                    pass
            for path in paths:
                if not path or path[-1] != tid:
                    continue
                abuse = path_abuse_score(G, path)
                has_ab = 1 if path_has_abuse_edge(G, path) else 0
                length = len(path) - 1
                noisy = 1 if _is_noisy_start(source) else 0
                # Best = abuse content, not noisy start, shorter among equals
                rank = (-has_ab, -abuse, noisy, length)
                if best is None or rank < best[0]:
                    best = (rank, path, tid, tname, source)
            # Early exit: already found an abuse multi-hop chain
            if best and best[0][0] == -1 and best[0][1] <= -4 and best[0][3] >= 2:
                break

    if not best:
        return None
    _rank, path, tid, tname, source = best
    return {
        "path": path,
        "target_id": tid,
        "target": tname,
        "source_id": source,
        "source": (G.nodes.get(source) or {}).get("name") or str(source),
        "length": len(path) - 1,
        "path_plain": format_path_plain(G, path),
        "abuse_score": path_abuse_score(G, path),
    }


def _format_path_jackpot(G, path) -> str:
    """
    Rich multi-line golden path.

    Foreground colors only — no reverse/highlight backgrounds. Windows Terminal
    themes often make ``black on white`` chips unreadable (light-on-light).
    """
    if not path:
        return ""
    lines = []
    for i, node in enumerate(path):
        name = (G.nodes.get(node) or {}).get("name") or str(node)
        ntype = str((G.nodes.get(node) or {}).get("type") or "")
        # Fixed-width bracket labels (no bg), then bright name
        if i == 0:
            tag = "[bold bright_yellow][FOOTHOLD][/]"
        elif i == len(path) - 1:
            tag = "[bold bright_yellow][JACKPOT ][/]"
        else:
            tag = "[bold bright_cyan][  hop   ][/]"
        lines.append(
            f"  {tag}  [bold bright_white]{name}[/] "
            f"[bright_cyan]({ntype})[/]"
        )
        if i < len(path) - 1:
            lab = _edge_label(G, path[i], path[i + 1])
            lines.append(f"             [bright_yellow]|[/]")
            lines.append(
                f"             [bright_yellow]v[/]  [bold bright_white]{lab}[/]"
            )
            lines.append(f"             [bright_yellow]|[/]")
    return "\n".join(lines)


def _golden_path_should_animate(force: Optional[bool] = None) -> bool:
    """Animate only on interactive TTY unless forced off/on."""
    if force is False:
        return False
    if force is True:
        return True
    if os.environ.get("BLOODBASH_NO_ANIMATE", "").strip().lower() in (
        "1", "true", "yes", "on",
    ):
        return False
    if os.environ.get("CI", "").strip():
        return False
    try:
        return bool(sys.stdout.isatty() and console.is_terminal)
    except Exception:
        return False


def _slot_reel_names(G, path, pool_size: int = 24) -> List[str]:
    """Names that flash on the reels (includes real path endpoints)."""
    names = []
    for n, d in G.nodes(data=True):
        nm = d.get("name")
        if not nm:
            continue
        t = str(d.get("type") or "").lower()
        if t in ("user", "group", "computer", "azure user", "azure group"):
            names.append(str(nm))
        if len(names) >= 80:
            break
    for n in path:
        nm = (G.nodes.get(n) or {}).get("name")
        if nm:
            names.append(str(nm))
    # Vegas filler symbols
    names.extend(
        [
            "777",
            "BAR",
            "CHERRY",
            "SEVEN",
            "$$ DOMAIN $$",
            "KRBTGT?",
            "HELP DESK",
            "svc_sql",
            "DA?",
        ]
    )
    # de-dupe preserve order
    seen = set()
    out = []
    for x in names:
        if x.upper() in seen:
            continue
        seen.add(x.upper())
        out.append(x)
    if not out:
        out = ["777", "BAR", "CHERRY"]
    return out


def _slot_fit_name(text: str, width: int = 18) -> str:
    """Truncate a reel label (no pad — Rich Table centers the cell)."""
    t = (text or "?").replace("\n", " ").strip()
    if len(t) > width:
        # ASCII ellipsis for Windows console safety
        t = t[: max(1, width - 3)] + "..."
    return t


def _render_slot_machine(
    reel_values: Sequence[str],
    *,
    locked: Sequence[bool],
    status: str,
    spin_frame: int = 0,
) -> Panel:
    """
    Three-reel Vegas machine frame.

    Uses Rich Table for column alignment (hand-drawn boxes + markup widths break
    on Windows terminals and long UPNs).
    """
    from rich import box as rich_box
    from rich.table import Table as RichTable
    from rich.text import Text
    from rich.align import Align
    from rich.console import Group

    reel_w = 18

    def _reel_text(text: str, locked_flag: bool) -> Text:
        """
        Reel labels: foreground-only styles (no bg highlights).

        Reverse-video chips are often unreadable in Windows Terminal themes.
        """
        label = _slot_fit_name(text, reel_w)
        if locked_flag:
            # Locked = bright green text + * marker (no background)
            mark = "* " + _slot_fit_name(text, reel_w - 2)
            style = "bold bright_green"
            body = mark
        else:
            # Spinning = bright white (blinks via alternate yellow frame)
            style = "bold bright_yellow" if (spin_frame % 2) else "bold bright_white"
            body = label
        return Text(body, style=style, justify="center")

    vals = [
        reel_values[0] if len(reel_values) > 0 else "?",
        reel_values[1] if len(reel_values) > 1 else "?",
        reel_values[2] if len(reel_values) > 2 else "?",
    ]
    locks = [
        bool(locked[0]) if locked else False,
        bool(locked[1]) if len(locked) > 1 else False,
        bool(locked[2]) if len(locked) > 2 else False,
    ]

    header = Text.assemble(
        ("BLOODBASH CASINO", "bold bright_yellow"),
        (" · ", "bright_white"),
        ("DOMAIN ADMIN SLOTS", "bold bright_white"),
    )

    n_lights = 6 + (spin_frame % 4)
    lights = Text("* " * n_lights, style="bold bright_yellow")

    reels = RichTable(
        show_header=True,
        show_edge=True,
        show_lines=True,
        box=rich_box.HEAVY,
        padding=(0, 1),
        expand=False,
        border_style="bright_yellow",
        header_style="bold bright_yellow",
    )
    reels.add_column("REEL 1", justify="center", min_width=reel_w, no_wrap=True)
    reels.add_column("REEL 2", justify="center", min_width=reel_w, no_wrap=True)
    reels.add_column("REEL 3", justify="center", min_width=reel_w, no_wrap=True)
    reels.add_row(
        _reel_text(vals[0], locks[0]),
        _reel_text(vals[1], locks[1]),
        _reel_text(vals[2], locks[2]),
    )

    def _lock_label(i: int) -> Text:
        if locks[i]:
            return Text("LOCKED", style="bold bright_green", justify="center")
        return Text("SPIN..", style="bold bright_yellow", justify="center")

    reels.add_row(_lock_label(0), _lock_label(1), _lock_label(2))

    st = (status or "")[:56]
    status_line = Text(st, style="bold bright_white")
    payline = Text(
        "PAYLINE -> Domain Admins   |  LEVER  |  7 . 7 . 7",
        style="bold bright_cyan",
    )

    body = Group(
        Align.center(header),
        Text(""),
        Align.center(lights),
        Text(""),
        Align.center(reels),
        Text(""),
        Align.center(status_line),
        Align.center(payline),
    )
    return Panel(
        body,
        border_style="bright_yellow",
        title="[bold bright_yellow]SPIN TO WIN[/bold bright_yellow]",
        subtitle="[bright_white]BloodBash golden path[/]",
        padding=(1, 2),
    )


def _animate_golden_slot_machine(G, path, *, tick: float = 0.045) -> None:
    """
    Vegas-style reel spin that lands on the golden path endpoints.

    Uses Rich Live when available; no-ops safely if Live fails.
    """
    import random
    try:
        from rich.live import Live
    except ImportError:
        return

    pool = _slot_reel_names(G, path)
    start_name = (G.nodes.get(path[0]) or {}).get("name") or str(path[0])
    end_name = (G.nodes.get(path[-1]) or {}).get("name") or str(path[-1])
    # Middle reel: a mid-path hop or random "BAR"
    mid_name = "BAR"
    if len(path) >= 3:
        mid = path[len(path) // 2]
        mid_name = (G.nodes.get(mid) or {}).get("name") or mid_name
    targets = [str(start_name), str(mid_name), str(end_name)]

    locked = [False, False, False]
    reels = [random.choice(pool), random.choice(pool), random.choice(pool)]
    status = "Pulling the lever..."

    def _frame(frame_i: int) -> Panel:
        return _render_slot_machine(reels, locked=locked, status=status, spin_frame=frame_i)

    try:
        with Live(_frame(0), console=console, refresh_per_second=24, transient=True) as live:
            # Phase 1: all reels spinning fast
            for i in range(28):
                for r in range(3):
                    if not locked[r]:
                        reels[r] = random.choice(pool)
                status = random.choice(
                    [
                        "Reels spinning...",
                        "Come on Domain Admins...",
                        "No cherry — go big...",
                        "Feeling lucky?",
                        "Almost...",
                    ]
                )
                live.update(_frame(i))
                time.sleep(tick)

            # Phase 2: lock reels left → right (slow down)
            for reel_i in range(3):
                for i in range(10 + reel_i * 4):
                    for r in range(3):
                        if not locked[r]:
                            # bias toward final symbol near the end
                            if i > 6 and random.random() < 0.35:
                                reels[r] = targets[r]
                            else:
                                reels[r] = random.choice(pool)
                    status = f"Locking reel {reel_i + 1}/3..."
                    live.update(_frame(20 + reel_i * 10 + i))
                    time.sleep(tick * (1.2 + reel_i * 0.35 + i * 0.02))
                reels[reel_i] = targets[reel_i]
                locked[reel_i] = True
                status = (
                    "FOOTHOLD locked!"
                    if reel_i == 0
                    else ("MID-CHAIN locked!" if reel_i == 1 else "DOMAIN ADMINS!!!")
                )
                live.update(_frame(100 + reel_i))
                time.sleep(0.28)

            # Phase 3: jackpot flash
            for i in range(8):
                status = "★ ★ ★  JACKPOT  ★ ★ ★" if i % 2 == 0 else "$$$ DOMAIN ADMINS $$$"
                live.update(_frame(200 + i))
                time.sleep(0.12)
    except Exception:
        # Animation is cosmetic — never break golden-path on Live/TTY quirks
        return

    # Brief pause so the final locked reels register before the path reveal
    time.sleep(0.35)


def _print_golden_path_jackpot_reveal(
    G,
    result: dict,
    *,
    animate: bool = True,
) -> None:
    """Shared jackpot UI (optional slot animation first)."""
    path = result["path"]
    hops = result["length"]
    abuse = result.get("abuse_score") or 0
    source = result.get("source") or "?"
    target = result.get("target") or "Domain Admins"
    plain = result.get("path_plain") or format_path_plain(G, path)

    if animate and _golden_path_should_animate():
        console.print()
        console.print(
            "[bold bright_yellow]🎰[/] [bright_white]Inserting SharpHound coin… "
            "pulling lever for Domain Admins…[/]"
        )
        console.print()
        _animate_golden_slot_machine(G, path)
        console.print()

    jackpot_body = _format_path_jackpot(G, path)
    confetti = "🎰  " * 8
    banner = f"""
[bold bright_yellow]{confetti}[/bold bright_yellow]
[bold bright_yellow]     ██████╗  ██████╗ ██╗     ██████╗ ███████╗███╗   ██╗[/bold bright_yellow]
[bold bright_yellow]    ██╔════╝ ██╔═══██╗██║     ██╔══██╗██╔════╝████╗  ██║[/bold bright_yellow]
[bold bright_yellow]    ██║  ███╗██║   ██║██║     ██║  ██║█████╗  ██╔██╗ ██║[/bold bright_yellow]
[bold bright_yellow]    ██║   ██║██║   ██║██║     ██║  ██║██╔══╝  ██║╚██╗██║[/bold bright_yellow]
[bold bright_yellow]    ╚██████╔╝╚██████╔╝███████╗██████╔╝███████╗██║ ╚████║[/bold bright_yellow]
[bold bright_yellow]     ╚═════╝  ╚═════╝ ╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═══╝[/bold bright_yellow]
[bold bright_yellow]{confetti}[/bold bright_yellow]

[bold bright_yellow]***  JACKPOT - PATH TO DOMAIN ADMINS  ***[/bold bright_yellow]

[bold bright_green]$$$ YOU HIT THE DOMAIN ADMINS $$$[/bold bright_green]
[bright_white]BloodBash golden path · {__org__} · authorized testing only[/bright_white]
"""
    console.print()
    console.print(Panel(banner.strip(), border_style="bright_yellow", padding=(0, 1)))
    console.print()
    console.print(
        Panel(
            jackpot_body,
            title="[bold bright_yellow]GOLDEN PATH[/bold bright_yellow]",
            subtitle=(
                f"[bright_white]{hops} hop(s) · interest {abuse} · "
                f"[bright_cyan]{source}[/] [bright_white]->[/] "
                f"[bold bright_yellow]{target}[/]"
            ),
            border_style="bright_yellow",
            padding=(1, 2),
        )
    )
    console.print()
    console.print(
        Panel(
            f"[bold bright_white]{plain}[/bold bright_white]",
            title="[bold bright_yellow]copy-paste[/bold bright_yellow]",
            border_style="bright_yellow",
            padding=(0, 1),
        )
    )
    console.print()
    console.print(
        f"[bold bright_yellow]*[/] [bold bright_green]WINNER[/bold bright_green] "
        f"[bold bright_yellow]*[/]  "
        f"[bright_white]Domain compromise path unlocked · cash out responsibly[/bright_white]"
    )
    console.print()


def run_golden_path(
    G,
    domain_filter=None,
    *,
    from_principals: Optional[str] = None,
    path_depth: int = 16,
    animate: Optional[bool] = None,
) -> int:
    """
    Print a jackpot-style Domain Admins path (and nothing else from the analyzer).
    Return process exit code.

    On an interactive TTY, plays a short Vegas slot-machine animation first
    (disable with --no-animate or BLOODBASH_NO_ANIMATE=1).
    """
    result = find_golden_path(
        G,
        domain_filter=domain_filter,
        from_principals=from_principals,
        path_depth=path_depth,
        prefer_abuse=True,
    )
    if not result:
        console.print()
        console.print(
            Panel(
                "[bold bright_red]NO PATH TO DOMAIN ADMINS[/bold bright_red]\n\n"
                "[bright_white]The reels came up empty — no attack path to Domain Admins "
                "in this collection (within hop budget).[/bright_white]\n"
                "[bright_cyan]Try a seed: --from-user / --path-from, or check collection coverage.[/bright_cyan]",
                title="[bold bright_red]HOUSE WINS[/bold bright_red]",
                border_style="bright_red",
                padding=(1, 2),
            )
        )
        console.print()
        return 1

    do_anim = _golden_path_should_animate(animate)
    _print_golden_path_jackpot_reveal(G, result, animate=do_anim)
    return 0



def print_arbitrary_paths(G, path_from=None, path_to=None, domain_filter=None, max_paths=10):
    if not path_from or not path_to:
        return
    console.rule("[bold magenta]Arbitrary Shortest Paths (source → target)[/bold magenta]")
    sources = [s.strip() for s in path_from.split(',')]
    targets = [t.strip() for t in path_to.split(',')]
    for sname in sources:
        s_oid, s_err = lookup_principal(G, sname, domain_filter=domain_filter)
        if s_err:
            console.print(f"[yellow]Source: {s_err}[/yellow]")
            continue
        for tname in targets:
            t_oid, t_err = lookup_principal(G, tname, domain_filter=domain_filter)
            if t_err:
                console.print(f"[yellow]Target: {t_err}[/yellow]")
                continue
            try:
                path = nx.shortest_path(G, s_oid, t_oid)
                console.print(f"[cyan]{G.nodes[s_oid]['name']}[/cyan] → [bold cyan]{G.nodes[t_oid]['name']}[/bold cyan] (Length: {len(path)-1})")
                console.print(f"  {format_path(G, path)}")
                add_finding("Arbitrary Paths", f"{G.nodes[s_oid]['name']} → {G.nodes[t_oid]['name']}", score=6)
            except nx.NetworkXNoPath:
                console.print(f"[dim]No path from {sname} to {tname}[/dim]")

def _trust_edge_abuse_score(label: str, sid_filtering) -> tuple:
    """
    Score trust edges for abuse findings.

    Parent/child with SID filtering on (or unknown) is inventory only (score 0).
    Notable: SID filtering disabled, forest/external, foreign admin/group edges.
    Returns (score, reason) with score 0 = print only, no finding.
    """
    ll = (label or "").lower()
    if sid_filtering is False:
        return 8, "SID filtering disabled"
    if "foreignadmin" in ll or "foreigngroup" in ll:
        return 8, "foreign privileged principal"
    if "tenantmember" in ll or "cross-tenant" in ll:
        return 7, "cross-tenant relationship"
    # TrustedDomain:direction:TrustType
    parts = [p for p in (label or "").split(":") if p]
    ttype = parts[-1].lower() if len(parts) >= 3 else ""
    if ttype in ("forest", "external", "treeroot", "crosslink"):
        return 7, f"trust type {ttype}"
    if ttype in ("parentchild", "parent", "child", "tree"):
        return 0, ""  # expected hierarchy inventory
    if ll.startswith("trusteddomain") or "trusteddomain" in ll:
        # Unknown type — inventory only unless SID filtering off (handled above)
        return 0, ""
    if "foreign" in ll:
        return 6, "foreign relationship"
    return 0, ""


def print_trust_abuse(G, domain_filter=None):
    console.rule("[bold magenta]Domain Trust / Cross-Domain Abuse (AD) or Tenant Abuse (Azure)[/bold magenta]")
    found = False
    abuse_n = 0
    trust_labels = {
        'trustedby', 'trusts', 'trusteddomain', 'foreignadmin', 'foreigngroup',
        'memberof (cross-domain)',
    }
    azure_labels = {'tenantmember', 'cross-tenant'}
    seen = set()
    for u, v, d in G.edges(data=True):
        label = d.get('label') or ''
        label_lower = label.lower()
        is_azure = G.nodes[u].get('is_azure', False) or G.nodes[v].get('is_azure', False)
        labels = azure_labels if is_azure else trust_labels
        if not (any(t in label_lower for t in labels) or 'foreign' in label_lower or label_lower.startswith('trusteddomain')):
            continue
        u_name = G.nodes[u]['name']
        v_name = G.nodes[v]['name']
        if domain_filter and domain_filter.lower() not in (u_name.lower() + v_name.lower()):
            continue
        key = (u_name, v_name, label)
        if key in seen:
            continue
        seen.add(key)
        found = True
        sid_filt = d.get('sid_filtering')
        score, reason = _trust_edge_abuse_score(label, sid_filt)
        extra = ""
        if sid_filt is False:
            extra = " [yellow](SID filtering disabled)[/yellow]"
        elif reason:
            extra = f" [yellow]({reason})[/yellow]"
        if score > 0:
            abuse_n += 1
            detail = f"{u_name} {label} {v_name}"
            if reason:
                detail = f"{detail} ({reason})"
            add_finding("Trust Abuse", detail, score=score)
            console.print(
                f"[red]Trust abuse[/red]: [green]{u_name}[/green] --[{label}]--> "
                f"[cyan]{v_name}[/cyan]{extra}"
            )
        else:
            console.print(
                f"[dim]Trust (inventory)[/dim]: [green]{u_name}[/green] --[{label}]--> "
                f"[cyan]{v_name}[/cyan]{extra}"
            )
    if not found:
        console.print("[green]No obvious cross-domain or cross-tenant abuse detected[/green]")
    elif abuse_n == 0:
        console.print(
            f"[dim]{len(seen)} trust edge(s) inventory only "
            f"(parent/child with SID filtering on are not scored)[/dim]"
        )

def inspect_node(G, identifier, domain_filter=None):
    console.rule(f"[bold magenta]Detailed Inspection: {identifier}[/bold magenta]")
    oid, err = lookup_principal(G, identifier, domain_filter=domain_filter)
    if err:
        console.print(f"[yellow]{err}[/yellow]")
        return
    d = G.nodes[oid]
    console.print(f"[cyan]OID:[/cyan] {oid}")
    console.print(f"[cyan]Name:[/cyan] {d['name']}")
    console.print(f"[cyan]Type:[/cyan] {d['type']}")
    console.print(f"[cyan]Is Azure:[/cyan] {d.get('is_azure', False)}")
    console.print("[dim]Properties:[/dim]")
    for k, v in sorted(d.get('props', {}).items()):
        if k.lower() == 'useraccountcontrol':
            console.print(f"  {k}: {decode_uac(v)}")
        else:
            console.print(f"  {k}: {v}")
    console.print("[dim]Outgoing edges:[/dim]")
    for _, tgt, edata in G.out_edges(oid, data=True):
        console.print(f"  → [green]{G.nodes[tgt]['name']}[/green] [{edata.get('label')}]")
    console.print("[dim]Incoming edges:[/dim]")
    for src, _, edata in G.in_edges(oid, data=True):
        console.print(f"  ← [green]{G.nodes[src]['name']}[/green] [{edata.get('label')}]")

def print_group_analysis(G, domain_filter=None, deep_analysis=False):
    console.rule("[bold magenta]Group Nesting Depth & Cycle Analysis (AD + Azure)[/bold magenta]")
    groups = [n for n, d in G.nodes(data=True) if d['type'].lower() in ['group', 'azure group'] and _domain_matches(d, domain_filter)]
    if not groups:
        console.print("[green]No groups found[/green]")
        return
    high_priv_keywords = ['admin', 'domain admins', 'enterprise admins', 'schema admins', 'administrators', 'domain users', 'authenticated users', 'global admin', 'user admin']
    important_groups = [g for g in groups if any(k in G.nodes[g]['name'].lower() for k in high_priv_keywords)]
    groups_to_check = important_groups[:50] if important_groups else groups[:100]
    console.print(f"[cyan]Analyzing {len(groups_to_check)} important groups for nesting depth...[/cyan]")
    depths = {}
    with tqdm(groups_to_check, desc="Depth calculation", leave=False) as pbar:
        for g in pbar:
            try:
                lengths = nx.single_source_shortest_path_length(G.to_undirected(), g, cutoff=20)
                depths[g] = max(lengths.values()) if lengths else 0
            except:
                depths[g] = 0
    deep = sorted(depths.items(), key=lambda x: x[1], reverse=True)[:15]
    console.print("[yellow]Top 15 deepest nested groups (limited depth):[/yellow]")
    for g, depth in deep:
        if depth > 3:
            console.print(f"  [red]Deep nesting ({depth} levels):[/red] {G.nodes[g]['name']}")
            add_finding("Deep Group Nesting", f"{G.nodes[g]['name']} has {depth} nesting levels", score=6)
    if deep_analysis and len(G) < 2000:
        console.print("[cyan]Running full cycle detection...[/cyan]")
        try:
            cycles = list(nx.simple_cycles(G.to_undirected(), length_bound=6))
            if cycles:
                console.print(f"[red]Found {len(cycles)} group membership cycles![/red]")
                for c in cycles[:3]:
                    names = [G.nodes[n]['name'] for n in c]
                    console.print(f"  Cycle: {' → '.join(names)}")
                add_finding("Deep Group Nesting", f"{len(cycles)} group cycles detected", score=8)
            else:
                console.print("[green]No group membership cycles detected[/green]")
        except:
            console.print("[yellow]Cycle detection skipped (graph too complex)[/yellow]")
    else:
        console.print("[dim]Cycle detection skipped for performance (use --deep-analysis to enable)[/dim]")

def collect_domain_stats(G, domain_filter=None, now: Optional[float] = None) -> dict:
    """Quickwin-style domain hygiene stats with counts and percentages."""
    now = time.time() if now is None else now
    users = []
    computers = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure", False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        t = str(d.get("type") or "").lower()
        if t == "user":
            users.append((n, d))
        elif t == "computer":
            computers.append((n, d))

    def _enabled(props):
        if _prop_raw_ci(props, ["enabled", "Enabled"]) is None:
            return True
        return get_bool_prop_ci(props, ["enabled", "Enabled"], default=True)

    all_users = len(users)
    enabled_users = sum(1 for _, d in users if _enabled(d.get("props") or {}))
    disabled_users = sum(1 for _, d in users if not _enabled(d.get("props") or {}))
    spn_users = sum(
        1
        for _, d in users
        if _enabled(d.get("props") or {}) and _user_has_spn(d.get("props") or {})
    )
    asrep_users = sum(
        1
        for _, d in users
        if _enabled(d.get("props") or {})
        and get_bool_prop_ci(
            d.get("props") or {},
            ["dontreqpreauth", "dontReqPreauth", "dont_req_preauth"],
        )
    )
    da_users = 0
    for n, d in users:
        if not _enabled(d.get("props") or {}):
            continue
        is_priv, _ = is_member_of_privileged_group(G, n)
        if is_priv:
            da_users += 1

    stale_6m = 0
    for _, d in users:
        props = d.get("props") or {}
        if not _enabled(props):
            continue
        raw = _prop_raw_ci(
            props,
            ["lastlogontimestamp", "lastLogonTimestamp", "lastlogon", "lastLogon"],
        )
        if raw is None:
            continue
        try:
            v = int(raw)
        except (TypeError, ValueError):
            continue
        if v in (0, -1):
            continue
        ts = parse_ad_timestamp(v)
        days = _days_since(ts, now=now)
        if days is not None and days >= 180:
            stale_6m += 1

    pwd_gt_1y = pwd_gt_2y = pwd_gt_5y = pwd_gt_10y = 0
    for _, d in users:
        props = d.get("props") or {}
        if not _enabled(props):
            continue
        raw = _prop_raw_ci(props, ["pwdlastset", "pwdLastSet", "PwdLastSet"])
        ts = parse_ad_timestamp(raw)
        days = _days_since(ts, now=now)
        if days is None:
            continue
        if days >= 365 * 10:
            pwd_gt_10y += 1
        if days >= 365 * 5:
            pwd_gt_5y += 1
        if days >= 365 * 2:
            pwd_gt_2y += 1
        if days >= 365:
            pwd_gt_1y += 1

    all_computers = len(computers)
    laps_computers = sum(
        1 for _, d in computers if _has_laps_enabled(d.get("props") or {})
    )

    def _pct(num, den):
        if not den:
            return 0.0
        return round(num * 100.0 / den, 2)

    return {
        "all_users": all_users,
        "enabled_users": enabled_users,
        "disabled_users": disabled_users,
        "enabled_pct": _pct(enabled_users, all_users),
        "disabled_pct": _pct(disabled_users, all_users),
        "da_users": da_users,
        "da_pct": _pct(da_users, enabled_users),
        "stale_6m": stale_6m,
        "stale_6m_pct": _pct(stale_6m, enabled_users),
        "pwd_gt_1y": pwd_gt_1y,
        "pwd_gt_1y_pct": _pct(pwd_gt_1y, enabled_users),
        "pwd_gt_2y": pwd_gt_2y,
        "pwd_gt_2y_pct": _pct(pwd_gt_2y, enabled_users),
        "pwd_gt_5y": pwd_gt_5y,
        "pwd_gt_5y_pct": _pct(pwd_gt_5y, enabled_users),
        "pwd_gt_10y": pwd_gt_10y,
        "pwd_gt_10y_pct": _pct(pwd_gt_10y, enabled_users),
        "spn_users": spn_users,
        "spn_pct": _pct(spn_users, enabled_users),
        "asrep_users": asrep_users,
        "asrep_pct": _pct(asrep_users, enabled_users),
        "all_computers": all_computers,
        "laps_computers": laps_computers,
        "laps_pct": _pct(laps_computers, all_computers),
    }


def print_stats_dashboard(G, domain_filter=None):
    console.rule("[bold magenta]AD & Azure Statistics Dashboard[/bold magenta]")
    filtered_nodes = [
        (n, d)
        for n, d in G.nodes(data=True)
        if not domain_filter
        or _domain_matches(d, domain_filter)
    ]
    total = len(filtered_nodes)
    by_type = defaultdict(int)
    azure_count = 0
    ad_count = 0
    for _, d in filtered_nodes:
        by_type[d.get('type') or 'Unknown'] += 1
        if d.get('is_azure', False):
            azure_count += 1
        else:
            ad_count += 1
    table = Table(title="Object Counts")
    table.add_column("Type", style="cyan")
    table.add_column("Count", justify="right")
    for t, c in sorted(by_type.items(), key=lambda x: x[1], reverse=True):
        table.add_row(t, str(c))
    console.print(table)

    stats = collect_domain_stats(G, domain_filter)
    pct_table = Table(title="Domain Hygiene Stats")
    pct_table.add_column("Description", style="cyan")
    pct_table.add_column("Percentage", justify="right")
    pct_table.add_column("Total", justify="right")
    pct_rows = [
        ("All users", "N/A", stats["all_users"]),
        ("All users (enabled)", f"{stats['enabled_pct']}%", stats["enabled_users"]),
        ("All users (disabled)", f"{stats['disabled_pct']}%", stats["disabled_users"]),
        ("Users with privileged-group rights", f"{stats['da_pct']}%", stats["da_users"]),
        ("Not logged (enabled) ≥ 6 months", f"{stats['stale_6m_pct']}%", stats["stale_6m"]),
        ("Password not changed > 1 y (enabled)", f"{stats['pwd_gt_1y_pct']}%", stats["pwd_gt_1y"]),
        ("Password not changed > 2 y (enabled)", f"{stats['pwd_gt_2y_pct']}%", stats["pwd_gt_2y"]),
        ("Password not changed > 5 y (enabled)", f"{stats['pwd_gt_5y_pct']}%", stats["pwd_gt_5y"]),
        ("Password not changed > 10 y (enabled)", f"{stats['pwd_gt_10y_pct']}%", stats["pwd_gt_10y"]),
        ("Users with SPN", f"{stats['spn_pct']}%", stats["spn_users"]),
        ("Users with AS-REP roast", f"{stats['asrep_pct']}%", stats["asrep_users"]),
        ("All Computers", "N/A", stats["all_computers"]),
        ("LAPS Computers", f"{stats['laps_pct']}%", stats["laps_computers"]),
    ]
    for desc, pct, tot in pct_rows:
        pct_table.add_row(desc, str(pct), str(tot))
    console.print(pct_table)

    computers = sum(
        1 for _, d in filtered_nodes
        if str(d.get('type') or '').lower() == 'computer'
    )
    local_admins = len({
        u
        for u, v, d in G.edges(data=True)
        if d.get('label') == 'LocalAdmin'
        and str((G.nodes.get(v) or {}).get('type') or '').lower() == 'computer'
    })
    console.print(f"[cyan]Computers with at least one LocalAdmin right: {local_admins}/{computers} ({local_admins/computers*100 if computers else 0:.1f}%)[/cyan]")
    hv = len(get_high_value_targets(G, domain_filter))
    console.print(f"[cyan]High-value targets: {hv}[/cyan]")
    console.print(f"[cyan]Total nodes: {total} | AD: {ad_count} | Azure: {azure_count} | Edges: {G.number_of_edges()}[/cyan]")

# New Azure-specific functions
def print_azure_privileged_roles(G, domain_filter=None):
    console.rule("[bold magenta]Azure Privileged Roles Detection[/bold magenta]")
    found = False
    privileged_roles = ['global admin', 'user admin', 'application admin', 'exchange admin', 'sharepoint admin', 'intune admin', 'security admin', 'conditional access admin', 'privileged role admin']
    for n, d in G.nodes(data=True):
        if not d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() == 'azure role':
            role_name = d['name'].lower()
            if not any(pr in role_name for pr in privileged_roles):
                continue
            holders = [
                u for u, _, edata in G.in_edges(n, data=True)
                if (edata.get('label') or '').lower() in ('hasrole', 'member', 'memberof')
            ]
            if not holders:
                continue
            found = True
            console.print(f"[red]Privileged Azure role[/red]: [bold cyan]{d['name']}[/bold cyan]")
            for u in holders:
                console.print(f"  → [green]{G.nodes[u]['name']}[/green] has this role")
            add_finding(
                "Azure Privileged Roles",
                f"Privileged role assigned: {d['name']} ({len(holders)} holder(s))",
            )
    if found:
        print_abuse_panel("Azure Privileged Roles")
    else:
        console.print("[green]No privileged Azure role assignments detected[/green]")
def _azure_expected_credential_holder(G, oid) -> bool:
    """Tenant roles that are expected to own/manage apps (noise filter)."""
    if oid not in G:
        return False
    d = G.nodes[oid]
    name = (d.get("name") or "").lower()
    typ = str(d.get("type") or "").lower()
    if typ != "azure role":
        return False
    return any(
        needle in name
        for needle in ("global administrator", "application administrator", "cloud application administrator")
    )


def print_azure_app_secrets(G, domain_filter=None):
    console.rule("[bold magenta]Azure Application Secrets/Certificates Exposure[/bold magenta]")
    found = False
    # Having keyCredentials/passwordCredentials is normal. Report abuse surface:
    # principals who can add secrets/certs/owners, or own the app.
    abuse_rights = {
        'owns', 'addsecret', 'addcertificate', 'addowner',
        'genericall', 'writeowner', 'writedacl', 'genericwrite',
    }
    for n, d in G.nodes(data=True):
        if not d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() not in ('azure application', 'azure service principal'):
            continue
        incoming = list(G.in_edges(n, data=True))
        abuse_edges = [
            (u, edata.get('label'))
            for u, _, edata in incoming
            if (edata.get('label') or '').lower() in abuse_rights
            # Global Admins / app admins owning apps is expected tenant design,
            # not an abuse path worth a finding.
            and not _is_default_high_priv_name(G.nodes[u].get('name') or '')
            and not _azure_expected_credential_holder(G, u)
        ]
        if not abuse_edges:
            continue
        found = True
        console.print(
            f"[red]Azure app/SP credential abuse path[/red]: "
            f"[bold cyan]{d['name']}[/bold cyan]"
        )
        for u, label in abuse_edges:
            console.print(f"  → [green]{G.nodes[u]['name']}[/green] --[{label}]-->")
        add_finding(
            "Azure App Secrets",
            f"Credential control path on {d['name']}: "
            + ", ".join(f"{G.nodes[u]['name']}:{lab}" for u, lab in abuse_edges[:5]),
        )
    if found:
        print_abuse_panel("Azure App Secrets")
    else:
        console.print(
            "[green]No Azure app/SP secret-control abuse paths detected "
            "(credential presence alone is not reported)[/green]"
        )
def print_azure_mfa_bypass(G, domain_filter=None):
    console.rule("[bold magenta]Azure MFA Bypass Risks[/bold magenta]")
    found = False
    unknown = 0
    for n, d in G.nodes(data=True):
        if not d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() != 'azure user':
            continue
        props = d.get('props') or {}
        # Only report when MFA is explicitly disabled / not enforced.
        # Missing fields are common in AzureHound exports and are NOT findings.
        mfa_state = None
        sar = props.get('strongAuthenticationRequirements')
        if isinstance(sar, dict):
            mfa_state = sar.get('state') or sar.get('State')
        elif isinstance(sar, list) and sar:
            # Some exports use a list of requirement objects
            for item in sar:
                if isinstance(item, dict) and item.get('state'):
                    mfa_state = item.get('state')
                    break
        enrolled = props.get('mfaEnrolled')
        if enrolled is None:
            enrolled = props.get('MfaEnrolled')
        has_explicit = mfa_state is not None or enrolled is not None
        if not has_explicit:
            unknown += 1
            continue
        mfa_enabled = (
            (isinstance(mfa_state, str) and mfa_state.lower() in ('enforced', 'enabled'))
            or enrolled is True
        )
        if not mfa_enabled:
            found = True
            console.print(f"[yellow]Azure user without MFA[/yellow]: [green]{d['name']}[/green]")
            add_finding("Azure MFA Bypass", f"User without MFA: {d['name']}")
    if found:
        print_abuse_panel("Azure MFA Bypass")
    elif unknown and not found:
        console.print(
            f"[dim]MFA state not present in data for {unknown} Azure user(s); "
            f"not flagging as bypass (unknown ≠ disabled)[/dim]"
        )
    else:
        console.print("[green]No explicitly MFA-disabled Azure users detected[/green]")
        
def print_azure_guest_access(G, domain_filter=None):
    console.rule("[bold magenta]Azure Guest User Access Risks[/bold magenta]")
    found = False
    elev_labels = {
        'hasrole', 'owns', 'genericall', 'genericwrite', 'writedacl', 'writeowner',
        'addsecret', 'addcertificate', 'addowner', 'addmembers', 'resetpassword',
    }
    for n, d in G.nodes(data=True):
        if not d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() == 'azure user':
            props = d.get('props', {}) or {}
            user_type = str(
                props.get('userType') or props.get('usertype') or props.get('UserType') or ''
            ).lower()
            if user_type != 'guest':
                continue
            elev = [
                (v, edata.get('label'))
                for _, v, edata in G.out_edges(n, data=True)
                if (edata.get('label') or '').lower() in elev_labels
            ]
            if not elev:
                continue
            found = True
            console.print(
                f"[yellow]Azure guest with elevated access[/yellow]: "
                f"[green]{d['name']}[/green]"
            )
            for v, lab in elev:
                console.print(
                    f"  → --[{lab}]--> [cyan]{G.nodes[v].get('name', v)}[/cyan]"
                )
            add_finding(
                "Azure Guest Access",
                f"Guest user with elevated access: {d['name']}",
            )
    if found:
        print_abuse_panel("Azure Guest Access")
    else:
        console.print("[green]No Azure guest users with elevated access detected[/green]")

def print_azure_consent_and_pim(G, domain_filter=None):
    """Entra consent grants, standing privileged assignments, and unmanaged devices.

    Uses only properties AzureHound exports; absence of data is reported as
    unknown rather than clean.
    """
    sec = DeferredSection("Azure / Entra Consent, PIM, and Device Posture")
    found = False
    privileged = (
        "global administrator", "privileged role administrator", "user administrator",
        "application administrator", "cloud application administrator",
        "exchange administrator", "sharepoint administrator", "security administrator",
    )
    standing = 0
    for n, d in G.nodes(data=True):
        if not d.get("is_azure") or not _domain_matches(d, domain_filter):
            continue
        typ = str(d.get("type") or "").lower()
        props = d.get("props") or {}
        # Standing (permanent) privileged role assignments vs PIM-eligible
        if typ == "azure role" and any(p in (d.get("name") or "").lower() for p in privileged):
            for u, _, ed in G.in_edges(n, data=True):
                label = (ed or {}).get("label") or ""
                if label.lower() not in ("hasrole", "memberof"):
                    continue
                assignment = str(
                    _prop_raw_ci(props, ["assignmenttype", "AssignmentType"]) or ""
                ).lower()
                if assignment in ("eligible", "pim"):
                    continue
                standing += 1
                found = True
                sec.mark()
                console.print(
                    f"  [red]Standing privileged role[/red]: "
                    f"[green]{G.nodes[u].get('name', u)}[/green] -> [cyan]{d.get('name')}[/cyan]"
                )
                add_finding(
                    "Azure Privileged Roles",
                    f"Standing assignment: {G.nodes[u].get('name', u)} holds {d.get('name')}",
                    score=9,
                )
        # OAuth permission grants to service principals
        grants = _prop_raw_ci(
            props, ["oauth2permissiongrants", "OAuth2PermissionGrants", "consentgrants"]
        )
        if typ == "azure service principal" and grants:
            entries = grants if isinstance(grants, list) else [grants]
            scopes = []
            for entry in entries:
                if isinstance(entry, dict):
                    scope = entry.get("scope") or entry.get("Scope") or ""
                    if scope:
                        scopes.extend(str(scope).split())
            risky = [s for s in scopes if "ReadWrite" in s or s in ("Directory.AccessAsUser.All", "Mail.ReadWrite")]
            if risky:
                found = True
                sec.mark()
                console.print(
                    f"  [yellow]Broad consent grant[/yellow]: [cyan]{d.get('name')}[/cyan] "
                    f"scopes {', '.join(sorted(set(risky))[:5])}"
                )
                add_finding(
                    "Azure Service Principal Abuse",
                    f"{d.get('name')} has write-capable consent scopes: "
                    f"{', '.join(sorted(set(risky))[:5])}",
                    score=8,
                )
        # Devices that are not Entra-joined / compliant (unmanaged)
        if typ == "azure device":
            managed = _prop_raw_ci(
                props, ["iscompliance", "isCompliant", "isManaged", "isManagedDevice"]
            )
            if managed is not None and not get_bool_prop_ci(
                props, ["iscompliance", "isCompliant", "isManaged", "isManagedDevice"], default=True
            ):
                found = True
                sec.mark()
                console.print(
                    f"  [yellow]Unmanaged device[/yellow]: [cyan]{d.get('name')}[/cyan]"
                )
                add_finding(
                    "Azure Guest Access",
                    f"Unmanaged/uncompliant device in tenant: {d.get('name')}",
                    score=6,
                )
    if found:
        console.print(
            f"[dim]{standing} standing privileged assignment(s); prefer PIM eligibility.[/dim]"
        )
    else:
        sec.empty(
            "No standing privileged assignments, broad consent grants, or "
            "unmanaged devices found (absence of properties is not a clean bill)"
        )


def print_azure_service_principal_abuse(G, domain_filter=None):
    console.rule("[bold magenta]Azure Service Principal Abuse Risks[/bold magenta]")
    found = False
    for n, d in G.nodes(data=True):
        if not d.get('is_azure', False):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if d['type'].lower() == 'azure service principal':
            incoming = list(G.in_edges(n, data=True))
            dangerous_rights = {'genericall', 'owns', 'writedacl', 'writeowner', 'addsecret', 'addcertificate', 'addowner', 'execute', 'canread', 'canwrite', 'candelete'}
            for u, _, edata in incoming:
                if edata.get('label', '').lower() in dangerous_rights:  # Fixed: added .lower() for case-insensitive comparison
                    found = True
                    console.print(f"[red]Azure SP with dangerous rights[/red]: [bold cyan]{d['name']}[/bold cyan]")
                    console.print(f"  → [green]{G.nodes[u]['name']}[/green] --[{edata['label']}]-->")
                    add_finding("Azure Service Principal Abuse", f"SP abuse: {d['name']}")
                    break
    if found:
        print_abuse_panel("Azure Service Principal Abuse")
    else:
        console.print("[green]No Azure service principals with abuse potential detected[/green]")

# ────────────────────────────────────────────────
# Logging / profiles / inventory / path remediation
# ────────────────────────────────────────────────
def setup_run_logging(log_file: Optional[str] = None) -> Optional[str]:
    """Attach a file handler for run auditability. Returns resolved log path."""
    if not log_file:
        return None
    path = os.path.abspath(log_file)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    root = logging.getLogger()
    # Avoid duplicate handlers when tests call setup repeatedly
    for h in list(root.handlers):
        if getattr(h, "_bloodbash_run_log", False):
            root.removeHandler(h)
            h.close()
    handler = logging.FileHandler(path, encoding="utf-8")
    handler._bloodbash_run_log = True  # type: ignore[attr-defined]
    handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    root.setLevel(logging.INFO)
    logger.setLevel(logging.INFO)
    root.addHandler(handler)
    logger.info("BloodBash v%s run log started", __version__)
    return path


def _builtin_profiles_dir() -> Path:
    try:
        base = Path(__file__).resolve().parent
    except NameError:
        # BloodBash is often exec()'d in tests without __file__
        base = Path.cwd()
    return base / "profiles"


def load_analysis_profile(profile_path: str) -> dict:
    """Load a YAML analysis profile (PlumHound TaskList analogue)."""
    path = Path(profile_path)
    if not path.is_file():
        # Allow short names that resolve under profiles/
        candidate = _builtin_profiles_dir() / profile_path
        if not candidate.suffix:
            candidate = candidate.with_suffix(".yaml")
        if candidate.is_file():
            path = candidate
        else:
            raise FileNotFoundError(f"Profile not found: {profile_path}")
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Profile must be a YAML mapping: {path}")
    logger.info("Loaded analysis profile: %s", path)
    return data


# High-signal checks for --quick-wins (engagement day-0 triage).
# Intentionally not --all: skips heavy inventory/Azure dumps and slow deep analysis.
QUICK_WINS_CHECKS = (
    "dcsync",
    "adcs",
    "dangerous_permissions",
    "rbcd",
    "kerberoastable",
    "as_rep_roastable",
    "privileged_roast",
    "unconstrained_delegation",
    "constrained_delegation",
    "shadow_credentials",
    "laps",
    "password_descriptions",
    "password_not_required",
    "sessions",
    "shortest_paths",
    "path_break",
    "trust",  # domain trusts / SID filtering
)


def apply_quick_wins_to_args(args):
    """Enable the curated quick-wins check set (does not set --all)."""
    for key in QUICK_WINS_CHECKS:
        if hasattr(args, key):
            setattr(args, key, True)
    # Fast pathfinding + readable summary by default for this mode
    if hasattr(args, "fast"):
        args.fast = True
    if hasattr(args, "verbose") and not getattr(args, "verbose", False):
        args.verbose = True
    if hasattr(args, "all_findings"):
        args.all_findings = True
    if hasattr(args, "busiest_paths") and not getattr(args, "busiest_paths", None):
        args.busiest_paths = "short"
    if hasattr(args, "all"):
        # Explicitly avoid pulling every module
        args.all = False
    return args


def cli_has_explicit_analysis_intent(args) -> bool:
    """True when the user already picked a mode/check (skip auto quick-wins)."""
    if getattr(args, "all", False) or getattr(args, "quick_wins", False):
        return True
    if getattr(args, "profile", None):
        return True
    if getattr(args, "tasks", None):
        return True
    if getattr(args, "tasks_list", False):
        return True
    if getattr(args, "list_domains", False):
        return True
    if getattr(args, "wizard", False):
        return True
    return any(
        [
            getattr(args, "shortest_paths", False),
            getattr(args, "deep_paths", False),
            getattr(args, "golden_path", False),
            getattr(args, "path_mode", None),
            getattr(args, "dangerous_permissions", False),
            getattr(args, "adcs", False),
            getattr(args, "gpo_abuse", False),
            getattr(args, "dcsync", False),
            getattr(args, "rbcd", False),
            getattr(args, "sessions", False),
            getattr(args, "kerberoastable", False),
            getattr(args, "as_rep_roastable", False),
            getattr(args, "privileged_roast", False),
            getattr(args, "sid_history", False),
            getattr(args, "unconstrained_delegation", False),
            getattr(args, "password_descriptions", False),
            getattr(args, "password_never_expires", False),
            getattr(args, "password_not_required", False),
            getattr(args, "shadow_credentials", False),
            getattr(args, "gpo_parsing", False),
            getattr(args, "constrained_delegation", False),
            getattr(args, "laps", False),
            getattr(args, "azure_privileged_roles", False),
            getattr(args, "azure_app_secrets", False),
            getattr(args, "azure_mfa_bypass", False),
            getattr(args, "azure_guest_access", False),
            getattr(args, "azure_sp_abuse", False),
            getattr(args, "owned", None),
            getattr(args, "owned_file", None),
            getattr(args, "path_from", None),
            getattr(args, "path_to", None),
            getattr(args, "inspect", None),
            getattr(args, "export_bh", False),
            getattr(args, "dot", None),
            getattr(args, "deep_analysis", False),
            getattr(args, "gpo_content_dir", None),
            getattr(args, "busiest_paths", None),
            getattr(args, "path_break", False),
            getattr(args, "trust", False),
            getattr(args, "password_age", False),
            getattr(args, "stale_accounts", False),
            getattr(args, "privilege_inventory", False),
            getattr(args, "owned_inventory", False),
            getattr(args, "inventory", False),
            getattr(args, "report_pack", None),
            getattr(args, "csv_pack", None),
            getattr(args, "export_zip", None),
            getattr(args, "from_user", None),
            getattr(args, "from_user_file", None),
            getattr(args, "from_user_export", None) is not None,
        ]
    )


def run_setup_wizard(args):
    """Interactive first-run picker; mutates args in place."""
    console.print(
        Panel(
            "[bold]BloodBash setup wizard[/bold]\n"
            "[dim]Pick a mode — same flags you would pass on the CLI.[/dim]",
            border_style="bright_blue",
            title="Wizard",
        )
    )
    try:
        raw_dir = input(f"Data directory or zip [{args.directory}]: ").strip()
    except EOFError:
        raw_dir = ""
    if raw_dir:
        args.directory = raw_dir

    console.print(
        "\n[bold]Mode[/bold]\n"
        "  [cyan]1[/cyan]  Quick wins — day-0 triage (recommended)\n"
        "  [cyan]2[/cyan]  Full analysis (--all --fast)\n"
        "  [cyan]3[/cyan]  Compromise dossier (--from-principal)\n"
        "  [cyan]4[/cyan]  Profile: hygiene\n"
        "  [cyan]5[/cyan]  Profile: adcs-heavy\n"
        "  [cyan]6[/cyan]  Profile: quick-wins\n"
    )
    try:
        choice = (input("Choice [1]: ").strip() or "1")
    except EOFError:
        choice = "1"

    if choice == "2":
        args.all = True
        args.fast = True
    elif choice == "3":
        try:
            user = input("Foothold username (sam or UPN): ").strip()
        except EOFError:
            user = ""
        if not user:
            console.print("[red]No username — falling back to quick-wins.[/red]")
            args.quick_wins = True
        else:
            args.from_user = user
            try:
                exp = (input("Export dossier pack? [Y/n]: ").strip() or "y").lower()
            except EOFError:
                exp = "y"
            if exp not in ("n", "no"):
                args.from_user_export = ""
    elif choice == "4":
        args.profile = "hygiene"
    elif choice == "5":
        args.profile = "adcs-heavy"
    elif choice == "6":
        args.profile = "quick-wins"
    else:
        args.quick_wins = True

    try:
        domain = input("Domain / tenant filter (blank = all): ").strip()
    except EOFError:
        domain = ""
    if domain:
        args.domain = domain

    console.print(
        f"\n[green]Wizard ready:[/green] directory=[cyan]{args.directory}[/cyan] "
        f"mode choice={choice}"
        + (f" domain={args.domain}" if args.domain else "")
        + "\n"
    )
    return args


def print_approachability_footer(*, auto_default: bool = False) -> None:
    """Short next-step tip after a run (new-user approachability)."""
    if auto_default:
        console.print(
            "[dim]Tip: default is quick-wins triage. "
            "Full scan: [cyan]--all[/cyan] · foothold: [cyan]--from-principal PRINCIPAL[/cyan] · "
            "all flags: [cyan]--help-advanced[/cyan][/dim]"
        )
    else:
        console.print(
            "[dim]Tip: foothold → [cyan]--from-principal PRINCIPAL[/cyan] · "
            "triage → [cyan]--quick-wins[/cyan] · "
            "all flags → [cyan]--help-advanced[/cyan][/dim]"
        )


def apply_profile_to_args(args, profile: dict):
    """Merge profile keys into argparse namespace (CLI flags win when already set)."""
    if not profile:
        return args
    check_flags = {
        "shortest_paths", "dangerous_permissions", "adcs", "gpo_abuse", "dcsync",
        "rbcd", "sessions", "kerberoastable", "as_rep_roastable", "privileged_roast",
        "sid_history",
        "unconstrained_delegation", "password_descriptions", "password_never_expires",
        "password_not_required", "shadow_credentials", "gpo_parsing",
        "constrained_delegation", "laps", "azure_privileged_roles", "azure_app_secrets",
        "azure_mfa_bypass", "azure_guest_access", "azure_sp_abuse", "deep_analysis",
        "password_age", "stale_accounts", "privilege_inventory", "owned_inventory",
        "inventory", "path_break", "busiest_paths", "trust",
    }
    checks = profile.get("checks") or profile.get("flags") or []
    if isinstance(checks, list):
        for raw in checks:
            key = str(raw).strip().lstrip("-").replace("-", "_")
            if key in check_flags and not getattr(args, key, False):
                # busiest_paths is a mode string, not a bare boolean
                if key == "busiest_paths":
                    setattr(args, key, "short")
                else:
                    setattr(args, key, True)
    for key in check_flags:
        if key in profile and not getattr(args, key, False):
            setattr(args, key, profile[key])
    # Scalar options: profile fills defaults only when CLI left them unset/default
    scalar_defaults = {
        "all": False,
        "fast": False,
        "verbose": False,
        "indirect": False,
        "domain": None,
        "owned": None,
        "export": None,
        "export_bh": False,
        "dot": None,
        "db": None,
        "path_from": None,
        "path_to": None,
        "inspect": None,
        "gpo_content_dir": None,
        "busiest_paths": None,
        "busiest_paths_top": 5,
        "path_break": False,
        "path_break_top": 15,
        "inventory": False,
        "password_age": False,
        "stale_accounts": False,
        "privilege_inventory": False,
        "owned_inventory": False,
        "report_pack": None,
        "export_zip": None,
        "log_file": None,
        "all_findings": False,
    }
    for key, default in scalar_defaults.items():
        if key not in profile:
            continue
        if not hasattr(args, key):
            continue
        current = getattr(args, key)
        if current == default or current is None or current is False:
            setattr(args, key, profile[key])
    # Profile-friendly aliases
    if profile.get("report_pack") and not getattr(args, "report_pack", None):
        args.report_pack = profile["report_pack"]
    if profile.get("export_dir") and not getattr(args, "report_pack", None):
        args.report_pack = profile["export_dir"]
    if profile.get("zip") and not getattr(args, "export_zip", None):
        args.export_zip = profile["zip"]
    return args


def parse_ad_timestamp(value) -> Optional[float]:
    """Parse SharpHound pwdlastset/lastlogon values.

    Supports unix seconds, unix milliseconds, and Windows FILETIME (100ns since 1601).
    """
    if value is None:
        return None
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    if v in (0, -1):
        return None
    # FILETIME is ~1e17 for modern dates; unix ms is ~1e12; unix seconds ~1e9
    if v >= 10_000_000_000_000:  # >= 1e13 → FILETIME (100-ns ticks)
        return (v / 10_000_000.0) - 11644473600.0
    if v >= 100_000_000_000:  # >= 1e11 → unix milliseconds
        return v / 1000.0
    return float(v)


def _days_since(ts: Optional[float], now: Optional[float] = None) -> Optional[float]:
    if ts is None:
        return None
    now = time.time() if now is None else now
    return max(0.0, (now - ts) / 86400.0)


def _domain_matches(d: dict, domain_filter: Optional[str]) -> bool:
    """Case-insensitive domain / tenant filter.

    SharpHound stores ``domain`` as the DNS name (often mixed/lower case in
    some collectors); CLI users commonly pass ``CORP.LOCAL``. Exact string
    equality previously zeroed every property-based check.
    """
    if not domain_filter:
        return True
    props = d.get("props") or {}
    df = str(domain_filter).strip().lower()
    if not df:
        return True
    for key in ("domain", "Domain", "tenantId", "tenantid", "TenantId"):
        val = props.get(key)
        if val is not None and str(val).strip().lower() == df:
            return True
    # Fallback: match UPN / name suffix (USER@CORP.LOCAL)
    name = d.get("name") or props.get("name") or props.get("Name") or ""
    if isinstance(name, str) and "@" in name:
        if name.rsplit("@", 1)[-1].strip().lower() == df:
            return True
    # Netbios prefix and DN domain: --domain TTIG covers TTIG.INTERNAL.
    return _domain_hint_matches(d, domain_filter)


def _priority_high_value_targets(G, domain_filter=None, limit=5):
    targets = get_high_value_targets(G, domain_filter)
    priority_kw = (
        "domain admins", "enterprise admins", "schema admins", "administrators",
        "krbtgt", "global admin", "privileged role admin",
    )
    prioritized = [t for t in targets if any(k in t[1].lower() for k in priority_kw)]
    # Prefer exact Builtin Administrators / DA / EA first
    def _rank(t):
        name = t[1].lower()
        if "domain admins" in name:
            return 0
        if "enterprise admins" in name:
            return 1
        if _is_builtin_administrators_name(t[1]) or name.startswith("administrators@"):
            return 2
        if "krbtgt" in name:
            return 3
        return 4
    prioritized = sorted(prioritized or targets, key=_rank)
    return prioritized[:limit]


def _edge_label(G, u, v) -> str:
    edges = G.get_edge_data(u, v)
    if not edges:
        return "???"
    return next(iter(edges.values())).get("label", "???")


def _path_edge_keys(G, path) -> List[Tuple[str, str, str]]:
    keys = []
    for i in range(len(path) - 1):
        u, v = path[i], path[i + 1]
        keys.append((u, v, _edge_label(G, u, v)))
    return keys


def collect_paths_to_high_value(
    G,
    domain_filter=None,
    mode: str = "short",
    max_targets: int = 3,
    max_sources: int = 200,
    cutoff: int = 10,
    now: Optional[float] = None,
    path_mode: Optional[str] = None,
) -> List[dict]:
    """Collect attack paths from users to priority high-value targets.

    ``mode`` is the legacy busiest-path mode: short|all.
    ``path_mode`` (short|abuse|deep) controls alternate/weighted discovery when set.
    """
    del now  # reserved for future time-aware scoring
    users = [
        n for n, d in G.nodes(data=True)
        if d.get("type", "").lower() in ("user", "azure user") and _domain_matches(d, domain_filter)
    ]
    targets = _priority_high_value_targets(G, domain_filter, limit=max_targets)
    results = []
    mode = (mode or "short").lower()
    # Map busiest "all" to deep-ish discovery; allow explicit path_mode override
    discover_mode = (path_mode or ("deep" if mode == "all" else "short")).lower()
    if discover_mode not in ("short", "abuse", "deep"):
        discover_mode = "short"
    for tid, tname, ttype in targets:
        try:
            lengths = nx.single_source_shortest_path_length(G.reverse(copy=False), tid, cutoff=cutoff)
        except Exception:
            lengths = {}
        candidates = sorted(
            ((lengths[s], s) for s in users if s in lengths and s != tid),
            key=lambda x: x[0],
        )[:max_sources]
        for _, source in candidates:
            try:
                # Always use bounded discoverer (all_simple_paths explodes on MemberOf)
                per = 4 if discover_mode == "deep" or mode == "all" else (
                    2 if discover_mode == "abuse" else 1
                )
                dm = discover_mode if mode != "all" else (
                    discover_mode if discover_mode != "short" else "deep"
                )
                paths_iter = discover_paths_between(
                    G,
                    source,
                    tid,
                    mode=dm,
                    cutoff=min(cutoff, 10 if dm == "deep" else 8),
                    max_paths=per,
                    pool_cap=20 if dm == "deep" else 10,
                )
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
            for path in paths_iter:
                results.append({
                    "source_id": source,
                    "source": G.nodes[source]["name"],
                    "target_id": tid,
                    "target": tname,
                    "target_type": ttype,
                    "length": len(path) - 1,
                    "path": path,
                    "abuse_score": path_abuse_score(G, path),
                    "path_str": " -> ".join(
                        f"{G.nodes[n]['name']}" + (
                            f" -[{_edge_label(G, path[i], path[i+1])}]>" if i < len(path) - 1 else ""
                        )
                        for i, n in enumerate(path)
                    ),
                })
    return results


def collect_busiest_paths(
    G,
    mode: str = "short",
    top: int = 5,
    domain_filter=None,
    fast: bool = False,
    path_mode: Optional[str] = None,
) -> List[dict]:
    """
    Rank intermediate principals by how many shortest (or all) paths to high-value
    targets pass through them (PlumHound/BlueHound-style busiest-path analysis).
    """
    if mode is True or not isinstance(mode, str) or mode.lower() not in ("short", "all"):
        mode = "short"
    else:
        mode = mode.lower()
    max_sources = 80 if fast else 200
    max_targets = 2 if fast else 3
    # Prefer abuse-aware discovery for busiest intermediate ranking
    pm = path_mode or ("abuse" if mode == "short" else None)
    paths = collect_paths_to_high_value(
        G,
        domain_filter=domain_filter,
        mode=mode,
        max_targets=max_targets,
        max_sources=max_sources,
        cutoff=8 if fast else 12,
        path_mode=pm,
    )
    node_counts = Counter()
    node_targets = defaultdict(set)
    target_ids = {p["target_id"] for p in paths}
    for p in paths:
        intermediates = p["path"][1:-1]  # exclude source and final target
        for nid in intermediates:
            if nid in target_ids:
                continue
            node_counts[nid] += 1
            node_targets[nid].add(p["target"])
    # Also rank source users by path count (enablers with many routes)
    source_counts = Counter(p["source_id"] for p in paths)
    ranked = []
    for nid, count in node_counts.most_common(top):
        ranked.append({
            "kind": "intermediate",
            "id": nid,
            "name": G.nodes[nid]["name"],
            "type": G.nodes[nid].get("type", "?"),
            "path_count": count,
            "targets": sorted(node_targets[nid]),
        })
    # Fill with top sources if fewer intermediates
    if len(ranked) < top:
        for sid, count in source_counts.most_common(top):
            if any(r["id"] == sid for r in ranked):
                continue
            ranked.append({
                "kind": "source",
                "id": sid,
                "name": G.nodes[sid]["name"],
                "type": G.nodes[sid].get("type", "?"),
                "path_count": count,
                "targets": sorted({p["target"] for p in paths if p["source_id"] == sid}),
            })
            if len(ranked) >= top:
                break
    return ranked[:top]


# Path-break: prefer actionable abuse edges over default group membership noise.
_PATH_BREAK_ACTIONABLE = frozenset({
    "forcechangepassword", "genericall", "genericwrite", "writedacl", "writeowner",
    "owns", "addkeycredentiallink", "writeaccountrestrictions", "addallowedtoact",
    "allowedtoact", "canrdp", "hassession", "adminto", "localadmin",
    "allextendedrights", "addmember", "addself",
})


def _path_break_edge_score(G, u, v, label: str, paths_broken: int) -> float:
    """Higher is better remediation candidate."""
    lab = (label or "").lower()
    score = float(paths_broken)
    if lab in _PATH_BREAK_ACTIONABLE or lab.replace("_", "") in _PATH_BREAK_ACTIONABLE:
        score += 1000.0
    if lab in ("memberof", "member_of", "member"):
        # Membership edges are rarely the best remediation vs ACL/session rights
        uname = (G.nodes.get(u) or {}).get("name") or ""
        vname = (G.nodes.get(v) or {}).get("name") or ""
        score -= 200.0
        if _is_default_high_priv_name(uname) or _is_default_high_priv_name(vname):
            # e.g. Administrator → Domain Admins — almost never the right "break"
            score -= 800.0
        if _is_classic_high_value_name(vname):
            score -= 100.0
    return score


def collect_path_breaks(
    G,
    domain_filter=None,
    top: int = 15,
    fast: bool = False,
) -> List[dict]:
    """
    Identify edges whose removal would break the most collected attack paths
    (PlumHound Analyze Path / path-destroyer style remediation hints).

    Prefers non-default ACL / session / RDP edges over MemberOf between built-in
    high-priv principals (e.g. do not recommend "remove Administrator from DA").
    """
    paths = collect_paths_to_high_value(
        G,
        domain_filter=domain_filter,
        mode="short",
        max_targets=2 if fast else 3,
        max_sources=60 if fast else 150,
        cutoff=8 if fast else 12,
        path_mode="abuse",
    )
    edge_paths = defaultdict(set)  # edge_key -> set of path instance ids
    edge_examples = {}
    for p in paths:
        path_id = (
            p.get("source_id"),
            p.get("target_id"),
            tuple(p.get("path") or ()),
        )
        for u, v, label in _path_edge_keys(G, p["path"]):
            key = (u, v, label)
            edge_paths[key].add(path_id)
            if key not in edge_examples:
                edge_examples[key] = p
    scored = []
    for (u, v, label), path_ids in edge_paths.items():
        broken = len(path_ids)
        scored.append(((u, v, label), broken, _path_break_edge_score(G, u, v, label, broken)))
    scored.sort(key=lambda x: (-x[2], -x[1]))
    ranked = []
    for (u, v, label), broken, _sc in scored:
        example = edge_examples[(u, v, label)]
        uname = resolve_principal_display_name(G, u)
        vname = resolve_principal_display_name(G, v)
        lab_l = (label or "").lower()
        non_actionable = (
            lab_l in ("memberof", "member_of", "member")
            and (
                _is_default_high_priv_name(uname)
                or _is_default_high_priv_name(vname)
            )
        )
        note = " [default membership — low actionability]" if non_actionable else ""
        ranked.append({
            "from_id": u,
            "to_id": v,
            "from": uname,
            "to": vname,
            "relationship": label,
            "paths_broken": broken,
            "example_source": example["source"],
            "example_target": example["target"],
            "non_actionable": non_actionable,
            "recommendation": (
                f"Remove relationship {label} between {uname} and "
                f"{vname} (breaks {broken} path(s) toward high-value){note}"
            ),
        })
        if len(ranked) >= top:
            break
    return ranked


def print_busiest_paths(G, mode="short", top=5, domain_filter=None, fast=False, path_mode=None):
    console.rule("[bold magenta]Busiest Paths to High-Value Targets[/bold magenta]")
    ranked = collect_busiest_paths(
        G, mode=mode, top=top, domain_filter=domain_filter, fast=fast, path_mode=path_mode
    )
    if not ranked:
        console.print("[yellow]No busiest paths found (no user paths to high-value targets)[/yellow]")
        return ranked
    table = Table(title=f"Top {top} busiest principals ({mode})", show_header=True, header_style="bold red")
    table.add_column("Rank", justify="right")
    table.add_column("Principal", style="cyan")
    table.add_column("Type")
    table.add_column("Kind")
    table.add_column("Path count", justify="right", style="red")
    table.add_column("Targets", style="green")
    for i, row in enumerate(ranked, 1):
        table.add_row(
            str(i),
            row["name"],
            str(row["type"]),
            row["kind"],
            str(row["path_count"]),
            ", ".join(row["targets"][:3]),
        )
    console.print(table)
    add_finding("Busiest Paths", f"Top principal {ranked[0]['name']} on {ranked[0]['path_count']} path(s)", score=7)
    return ranked


def print_path_breaks(G, domain_filter=None, top=15, fast=False):
    console.rule("[bold magenta]Path Break Remediation (edges to remove)[/bold magenta]")
    ranked = collect_path_breaks(G, domain_filter=domain_filter, top=top, fast=fast)
    if not ranked:
        console.print("[yellow]No path-break recommendations (no attack paths found)[/yellow]")
        return ranked
    for i, row in enumerate(ranked, 1):
        tag = " [dim](low actionability)[/dim]" if row.get("non_actionable") else ""
        console.print(
            f"  [bold]{i}.[/bold] Removing [yellow]{row['relationship']}[/yellow] between "
            f"[cyan]{row['from']}[/cyan] and [cyan]{row['to']}[/cyan] breaks "
            f"[red]{row['paths_broken']}[/red] path(s) "
            f"[dim](e.g. {row['example_source']} → {row['example_target']})[/dim]{tag}"
        )
    # Prefer first actionable edge for the findings table
    pick = next((r for r in ranked if not r.get("non_actionable")), ranked[0])
    add_finding(
        "Path Break",
        f"{pick['relationship']} {pick['from']} → {pick['to']} "
        f"breaks {pick['paths_broken']} path(s)",
        score=8 if not pick.get("non_actionable") else 5,
    )
    return ranked


def _assign_age_bucket(days: Optional[float], bucket_defs) -> str:
    if days is None:
        return "Never set / unknown"
    for label, lo, hi in bucket_defs:
        if label.startswith("<"):
            if hi is not None and lo <= days < hi:
                return label
        else:
            if days > lo and (hi is None or days <= hi):
                return label
    if days >= 30:
        return "30 days – 6 months"
    return "Other"


def collect_password_age_rows(G, domain_filter=None, now: Optional[float] = None) -> List[dict]:
    now = time.time() if now is None else now
    rows = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure", False) or d.get("type", "").lower() != "user":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        props = d.get("props") or {}
        ts = parse_ad_timestamp(_prop_raw_ci(props, ["pwdlastset", "pwdLastSet", "passwordlastset"]))
        days = _days_since(ts, now)
        bucket = _assign_age_bucket(days, PASSWORD_AGE_BUCKETS) if days is not None else "Never set / unknown"
        rows.append({
            "name": d["name"],
            # "false"/UAC-disabled must not read as enabled (string is truthy)
            "enabled": _account_is_enabled(props),
            "pwdlastset_unix": ts,
            "days_old": None if days is None else round(days, 1),
            "bucket": bucket,
        })
    return rows


def collect_stale_account_rows(G, domain_filter=None, now: Optional[float] = None) -> List[dict]:
    now = time.time() if now is None else now
    rows = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure", False) or d.get("type", "").lower() != "user":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        props = d.get("props") or {}
        ts = parse_ad_timestamp(
            _prop_raw_ci(props, ["lastlogontimestamp", "lastLogonTimestamp", "lastlogon", "lastLogon"])
        )
        days = _days_since(ts, now)
        if days is None:
            bucket = "Never active / unknown"
        elif days <= 180:
            bucket = "Active < 6 months"
        else:
            bucket = "Inactive > 6 months"
            for label, lo, hi in STALE_ACCOUNT_BUCKETS:
                if days > lo and (hi is None or days <= hi):
                    bucket = label
        rows.append({
            "name": d["name"],
            "enabled": _account_is_enabled(props),
            "lastlogon_unix": ts,
            "days_inactive": None if days is None else round(days, 1),
            "bucket": bucket,
        })
    return rows


def collect_privilege_inventory(G, domain_filter=None) -> List[dict]:
    rows = []
    for n, d in G.nodes(data=True):
        if d.get("type", "").lower() != "group":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        name = d.get("name", "")
        nl = name.lower()
        if not any(k in nl for k in PRIVILEGE_GROUP_KEYWORDS) and not get_bool_prop_ci(d.get("props") or {}, ["highvalue", "HighValue"]):
            continue
        members = []
        for pred in G.predecessors(n):
            edge_data = G.get_edge_data(pred, n) or {}
            if any((ed or {}).get("label") == "MemberOf" for ed in edge_data.values()):
                members.append(G.nodes[pred]["name"])
        rows.append({
            "group": name,
            "type": d.get("type"),
            "member_count": len(members),
            "members": sorted(members),
            "highvalue": get_bool_prop_ci(d.get("props") or {}, ["highvalue", "HighValue"]),
        })
    rows.sort(key=lambda r: (-r["member_count"], r["group"]))
    return rows


def collect_owned_inventory(G, owned_str: str, domain_filter=None) -> List[dict]:
    if not owned_str:
        return []
    owned_list = [o.strip() for o in owned_str.split(",") if o.strip()]
    owned_oids = []
    for o in owned_list:
        oid = resolve_principal_oid(G, o, domain_filter=domain_filter)
        if oid:
            owned_oids.append(oid)
    rows = []
    for oid in owned_oids:
        d = G.nodes[oid]
        admin_to = []
        member_of = []
        for _, v, ed in G.out_edges(oid, data=True):
            label = (ed or {}).get("label", "")
            if label in ("AdminTo", "LocalAdmin", "GenericAll"):
                admin_to.append(f"{G.nodes[v]['name']} [{label}]")
            if label == "MemberOf":
                member_of.append(G.nodes[v]["name"])
        rows.append({
            "name": d.get("name"),
            "type": d.get("type"),
            "admin_to": sorted(admin_to),
            "member_of": sorted(member_of),
            "admin_to_count": len(admin_to),
            "member_of_count": len(member_of),
        })
    return rows


def collect_structural_inventory(G, domain_filter=None) -> Dict[str, List[dict]]:
    domains, dcs, trusts, computers, users = [], [], [], [], []
    for n, d in G.nodes(data=True):
        if not _domain_matches(d, domain_filter):
            continue
        typ = d.get("type", "").lower()
        props = d.get("props") or {}
        row = {"name": d.get("name"), "type": d.get("type")}
        if typ == "domain":
            domains.append(row)
        elif typ == "computer":
            computers.append(row)
            name = (d.get("name") or "").lower()
            if "domain controller" in name or get_bool_prop_ci(props, ["isdc", "IsDC"]) or "dc=" in str(props.get("distinguishedname", "")).lower() and "ou=domain controllers" in str(props.get("distinguishedname", "")).lower():
                dcs.append(row)
            # Common DC naming / highvalue
            if get_bool_prop_ci(props, ["highvalue"]) and typ == "computer":
                if row not in dcs:
                    dcs.append(row)
        elif typ == "user":
            users.append(row)
    for u, v, ed in G.edges(data=True):
        label = (ed or {}).get("label", "")
        if label and "trust" in label.lower():
            if _domain_matches(G.nodes[u], domain_filter) or _domain_matches(G.nodes[v], domain_filter):
                trusts.append({
                    "from": G.nodes[u]["name"],
                    "to": G.nodes[v]["name"],
                    "type": label,
                })
    # Domain Trusts[] prop edges may already be graph edges from build_graph
    return {
        "domains": domains,
        "domain_controllers": dcs,
        "trusts": trusts,
        "users_count": [{"count": len(users)}],
        "computers_count": [{"count": len(computers)}],
    }


def print_password_age_inventory(G, domain_filter=None, now: Optional[float] = None):
    console.rule("[bold magenta]Password Age Inventory (AD)[/bold magenta]")
    rows = collect_password_age_rows(G, domain_filter=domain_filter, now=now)
    if not rows:
        console.print("[yellow]No user objects for password-age inventory[/yellow]")
        return rows
    counts = Counter(r["bucket"] for r in rows)
    table = Table(title="Password age buckets", show_header=True, header_style="bold magenta")
    table.add_column("Bucket", style="cyan")
    table.add_column("Count", justify="right")
    for label, _, _ in PASSWORD_AGE_BUCKETS:
        table.add_row(label, str(counts.get(label, 0)))
    table.add_row("Never set / unknown", str(counts.get("Never set / unknown", 0)))
    table.add_row("30 days – 6 months", str(counts.get("30 days – 6 months", 0)))
    console.print(table)
    interesting = sum(counts[b] for b in counts if b.startswith(">") or b == "Never set / unknown")
    if interesting:
        add_finding("Password Age", f"{interesting} users with old/unknown passwords", score=5)
        # show a few oldest
        old = [r for r in rows if r.get("days_old") is not None]
        old.sort(key=lambda r: r["days_old"], reverse=True)
        for r in old[:10]:
            console.print(f"  • [cyan]{r['name']}[/cyan] — {r['days_old']} days ({r['bucket']})")
    else:
        console.print("[green]No extreme password-age outliers in ladders[/green]")
    return rows


def print_stale_account_inventory(G, domain_filter=None, now: Optional[float] = None):
    console.rule("[bold magenta]Stale / Inactive Account Inventory (AD)[/bold magenta]")
    rows = collect_stale_account_rows(G, domain_filter=domain_filter, now=now)
    if not rows:
        console.print("[yellow]No user objects for stale-account inventory[/yellow]")
        return rows
    counts = Counter(r["bucket"] for r in rows)
    table = Table(title="Inactivity buckets", show_header=True, header_style="bold magenta")
    table.add_column("Bucket", style="cyan")
    table.add_column("Count", justify="right")
    for label in ["Active < 6 months", "Never active / unknown"] + [b[0] for b in STALE_ACCOUNT_BUCKETS]:
        table.add_row(label, str(counts.get(label, 0)))
    console.print(table)
    stale = sum(v for k, v in counts.items() if k.startswith("Inactive") or k.startswith("Never"))
    if stale:
        add_finding("Stale Accounts", f"{stale} inactive/never-active users", score=4)
        show = [r for r in rows if r["bucket"] != "Active < 6 months"][:15]
        for r in show:
            days = r["days_inactive"] if r["days_inactive"] is not None else "?"
            console.print(f"  • [cyan]{r['name']}[/cyan] — {days} days inactive ({r['bucket']})")
    else:
        console.print("[green]No stale accounts detected in ladders[/green]")
    return rows


def print_privilege_inventory(G, domain_filter=None):
    console.rule("[bold magenta]Privilege Group Inventory[/bold magenta]")
    rows = collect_privilege_inventory(G, domain_filter=domain_filter)
    if not rows:
        console.print("[yellow]No privilege groups matched[/yellow]")
        return rows
    for r in rows:
        console.print(
            f"  • [cyan]{r['group']}[/cyan] — [red]{r['member_count']}[/red] members"
            + (" [yellow](highvalue)[/yellow]" if r["highvalue"] else "")
        )
        for m in r["members"][:8]:
            console.print(f"      - [green]{m}[/green]")
        if r["member_count"] > 8:
            console.print(f"      [dim]... and {r['member_count'] - 8} more[/dim]")
    add_finding("Privilege Inventory", f"{len(rows)} privileged groups inventoried", score=6)
    return rows


def print_owned_inventory(G, owned_str, domain_filter=None):
    console.rule("[bold magenta]Owned Principal Inventory[/bold magenta]")
    for o in [x.strip() for x in (owned_str or "").split(",") if x.strip()]:
        _, err = lookup_principal(G, o, domain_filter=domain_filter)
        if err:
            console.print(f"[yellow]{err}[/yellow]")
    rows = collect_owned_inventory(G, owned_str, domain_filter=domain_filter)
    if not rows:
        console.print("[yellow]No owned principals resolved for inventory[/yellow]")
        return rows
    for r in rows:
        console.print(f"  [bold cyan]{r['name']}[/bold cyan] ({r['type']})")
        console.print(f"    AdminTo/control: {r['admin_to_count']}")
        for a in r["admin_to"][:10]:
            console.print(f"      - [yellow]{a}[/yellow]")
        console.print(f"    MemberOf: {r['member_of_count']}")
        for m in r["member_of"][:10]:
            console.print(f"      - [green]{m}[/green]")
    add_finding("Owned Inventory", f"Inventory for {len(rows)} owned principal(s)", score=7)
    return rows


def print_structural_inventory(G, domain_filter=None):
    console.rule("[bold magenta]Structural Inventory[/bold magenta]")
    data = collect_structural_inventory(G, domain_filter=domain_filter)
    console.print(f"  Domains: [cyan]{len(data['domains'])}[/cyan]")
    for d in data["domains"][:20]:
        console.print(f"    • {d['name']}")
    console.print(f"  Domain Controllers (heuristic): [cyan]{len(data['domain_controllers'])}[/cyan]")
    for d in data["domain_controllers"][:20]:
        console.print(f"    • {d['name']}")
    console.print(f"  Trust edges: [cyan]{len(data['trusts'])}[/cyan]")
    for t in data["trusts"][:20]:
        console.print(f"    • {t['from']} -[{t['type']}]-> {t['to']}")
    return data


# ────────────────────────────────────────────────
# Compromise dossier (--from-user / --compromise)
# ────────────────────────────────────────────────
# Outbound edge labels of interest for foothold capability analysis
COMPROMISE_RIGHT_LABELS = (
    "AdminTo", "LocalAdmin", "CanRDP", "ExecuteDCOM", "GenericAll", "GenericWrite",
    "WriteDacl", "WriteOwner", "Owns", "ForceChangePassword", "ResetPassword",
    "AddMember", "AddKeyCredentialLink", "AllowedToAct", "HasSession",
    "GetChanges", "GetChangesAll", "AllExtendedRights", "WriteProperty",
    "WriteAccountRestrictions", "AddAllowedToAct",
    "MemberOf",  # membership handled separately but kept for completeness
)
# Rights shown in the high-level summary counts (order preserved)
COMPROMISE_SUMMARY_RIGHTS = (
    "LocalAdmin", "AdminTo", "CanRDP", "ExecuteDCOM", "GenericAll", "GenericWrite",
    "WriteDacl", "WriteOwner", "ForceChangePassword", "ResetPassword", "AddMember",
    "HasSession", "AllowedToAct", "AddKeyCredentialLink", "GetChanges", "GetChangesAll",
    "AllExtendedRights", "WriteAccountRestrictions", "AddAllowedToAct",
)


def _principal_ident_parts(ident: str):
    """Split user@domain or DOMAIN\\user into (sam, domain_hint)."""
    raw = (ident or "").strip()
    if "\\" in raw and "@" not in raw:
        dom, sam = raw.split("\\", 1)
        return sam.strip(), dom.strip()
    if "@" in raw:
        sam, dom = raw.split("@", 1)
        return sam.strip(), dom.strip()
    return raw, ""


def _prop_str_ci(props: dict, *keys: str) -> str:
    if not isinstance(props, dict):
        return ""
    folded = {str(k).lower(): v for k, v in props.items()}
    for key in keys:
        val = folded.get(key.lower())
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _dn_domain(dn: str) -> str:
    parts = []
    for chunk in (dn or "").split(","):
        chunk = chunk.strip()
        if chunk.upper().startswith("DC="):
            parts.append(chunk.split("=", 1)[1].strip())
    return ".".join(parts).upper()


def _node_domain_labels(d: dict) -> set:
    """FQDN / netbios / UPN / DN labels a node can be addressed by."""
    labels = set()
    props = d.get("props") or {}
    dom = _prop_str_ci(props, "domain")
    if dom:
        labels.add(dom.upper())
    name = d.get("name") or ""
    if "@" in name:
        labels.add(name.split("@", 1)[1].upper())
    upn = _prop_str_ci(props, "userprincipalname")
    if "@" in upn:
        labels.add(upn.split("@", 1)[1].upper())
    dn_dom = _dn_domain(_prop_str_ci(props, "distinguishedname"))
    if dn_dom:
        labels.add(dn_dom)
    return {x for x in labels if x}


def _primary_domain(d: dict) -> str:
    props = d.get("props") or {}
    dom = _prop_str_ci(props, "domain")
    if dom:
        return dom.upper()
    name = d.get("name") or ""
    if "@" in name:
        return name.split("@", 1)[1].upper()
    return _dn_domain(_prop_str_ci(props, "distinguishedname"))


def _domain_hint_matches(d: dict, hint: str) -> bool:
    """True when hint is the node's domain, or its netbios / leftmost label."""
    hint_u = (hint or "").strip().upper().rstrip(".")
    if not hint_u:
        return True
    labels = _node_domain_labels(d)
    if hint_u in labels:
        return True
    for lab in labels:
        if lab.startswith(hint_u + ".") or hint_u.startswith(lab + "."):
            return True
    return False


def _passes_principal_domain_filter(d: dict, domain_filter) -> bool:
    if not domain_filter:
        return True
    if _domain_matches(d, domain_filter):
        return True
    return _domain_hint_matches(d, domain_filter)


_PRINCIPAL_TYPE_RANK = {
    "user": 0,
    "azure user": 0,
    "computer": 1,
    "group": 2,
    "azure group": 2,
}


def _principal_ambiguous(G, oids: Sequence[str]) -> bool:
    """Same SAM in more than one domain, or more than one user, is a tie."""
    if len(oids) <= 1:
        return False
    domains = {_primary_domain(G.nodes[o]) for o in oids}
    if len(domains) > 1:
        return True
    users = [
        o for o in oids
        if (G.nodes[o].get("type") or "").lower() in ("user", "azure user")
    ]
    if len(users) > 1:
        return True
    if not users and len(oids) > 1:
        return True
    return False


def resolve_principal_matches(G, identifier: str, domain_filter=None) -> List[str]:
    """Ranked node ids for a name, SAM, UPN, DOMAIN\\user, or object id.

    A qualified name never crosses domains. A bare SAM is not collapsed here.
    """
    if not identifier:
        return []
    ident = identifier.strip()
    if ident in G:
        return [ident]
    ident_u = ident.upper()
    sam, hint = _principal_ident_parts(ident)
    sam_u = sam.upper()
    hits = []
    for oid, d in G.nodes(data=True):
        if not _passes_principal_domain_filter(d, domain_filter):
            continue
        props = d.get("props") or {}
        name_u = (d.get("name") or "").upper()
        upn = _prop_str_ci(props, "userprincipalname").upper()
        sam_prop = _prop_str_ci(props, "samaccountname").upper()
        short = name_u.split("@")[0]
        exact = (
            name_u == ident_u
            or str(oid).upper() == ident_u
            or (upn and upn == ident_u)
        )
        sam_hit = bool(sam_u) and sam_u in (short, sam_prop, upn.split("@")[0] if upn else "")
        if hint:
            domain_ok = _domain_hint_matches(d, hint) or (
                upn.endswith("@" + hint.upper()) if upn else False
            )
            if exact or (sam_hit and domain_ok):
                hits.append(oid)
        elif exact or sam_hit:
            hits.append(oid)
    if not hits:
        return []

    def rank(oid):
        nd = G.nodes[oid]
        t = (nd.get("type") or "").lower()
        name_u = (nd.get("name") or "").upper()
        upn = _prop_str_ci(nd.get("props") or {}, "userprincipalname").upper()
        exact_name = 0 if ident_u in (name_u, upn, str(oid).upper()) else 1
        return (exact_name, _PRINCIPAL_TYPE_RANK.get(t, 9), nd.get("name") or "")

    hits = list(dict.fromkeys(hits))
    hits.sort(key=rank)
    return hits


def principal_resolve_error(G, identifier: str, domain_filter=None) -> Optional[str]:
    """Human message when a bare name hits more than one domain. None if unique or missing."""
    matches = resolve_principal_matches(G, identifier, domain_filter=domain_filter)
    if not _principal_ambiguous(G, matches):
        return None
    lines = [
        f"'{identifier}' matches {len(matches)} principals. Use user@domain or DOMAIN\\user:"
    ]
    for oid in matches:
        nd = G.nodes[oid]
        dom = _primary_domain(nd) or "?"
        lines.append(f"  {nd.get('name') or oid} ({nd.get('type') or '?'}) domain={dom}")
    return "\n".join(lines)


def resolve_principal_oid(G, identifier: str, domain_filter=None) -> Optional[str]:
    """Resolve one principal. Returns None if missing or ambiguous across domains."""
    matches = resolve_principal_matches(G, identifier, domain_filter=domain_filter)
    if not matches or _principal_ambiguous(G, matches):
        return None
    return matches[0]


def lookup_principal(G, identifier: str, domain_filter=None):
    """Return (oid, error). error is set for a miss or an ambiguous bare SAM."""
    if not identifier or not str(identifier).strip():
        return None, "No principal provided"
    err = principal_resolve_error(G, identifier, domain_filter=domain_filter)
    if err:
        return None, err
    oid = resolve_principal_oid(G, identifier, domain_filter=domain_filter)
    if not oid:
        return None, f"Principal not found: {identifier}"
    return oid, None


_MEMBERSHIP_EDGE_LABELS = frozenset({
    "memberof",
    "member_of",
    "member",
    "ismemberof",
    "hasmember",
})


def _is_groupish_type(gtype: str) -> bool:
    """Whether to continue MemberOf nesting through this node type."""
    t = (gtype or "").lower().strip()
    if not t or t in ("unknown", "base", "?"):
        return True
    if "group" in t:  # Group, Azure Group, Local Group, …
        return True
    # Foreign security principals often nest into domain groups
    if "foreign" in t or t in ("fsp", "foreignsecurityprincipal"):
        return True
    return False


def collect_nested_groups(G, start_oid: str, max_depth: int = 25) -> Dict[str, Any]:
    """
    Walk MemberOf (and alias) edges from start_oid to collect effective group membership.

    Sources:
      - Outbound MemberOf / Member edges (BloodHound direction: principal → group)
      - Inbound HasMember / Member edges (some exporters reverse the relationship)

    Continues nesting through group-like types (incl. Unknown placeholders used for
    well-known SIDs). Returns direct groups, effective groups (incl. nested), depth map.
    """
    if start_oid not in G:
        return {
            "direct": [],
            "effective": [],
            "direct_count": 0,
            "effective_count": 0,
            "depth_map": {},
        }
    direct: List[dict] = []
    effective: List[dict] = []
    depth_map = {start_oid: 0}
    seen = {start_oid}
    queue = [(start_oid, 0)]

    def _visit_group(v, depth: int) -> None:
        if v in seen or v not in G:
            return
        seen.add(v)
        depth_map[v] = depth
        nd = G.nodes[v] or {}
        gname = nd.get("name", v)
        gtype = nd.get("type", "?")
        entry = {"id": v, "name": gname, "type": gtype, "depth": depth}
        if depth == 1:
            direct.append(entry)
        effective.append(entry)
        if depth < max_depth and _is_groupish_type(str(gtype)):
            queue.append((v, depth))

    while queue:
        cur, depth = queue.pop(0)
        if depth >= max_depth:
            continue
        # Outbound: principal/group → MemberOf → parent group
        for _, v, ed in G.out_edges(cur, data=True):
            lab = ((ed or {}).get("label") or "").lower().replace(" ", "")
            # MemberOf / IsMemberOf = upward to parent group
            # Skip outbound HasMember (that is group → child member)
            if lab in ("memberof", "member_of", "ismemberof"):
                _visit_group(v, depth + 1)
            elif lab == "member" and _is_groupish_type(
                str((G.nodes.get(v) or {}).get("type") or "")
            ):
                # Ambiguous "Member" edge: treat as MemberOf when target is group-like
                _visit_group(v, depth + 1)
        # Inbound reverse edges: group -HasMember→ principal
        for u, _, ed in G.in_edges(cur, data=True):
            lab = ((ed or {}).get("label") or "").lower().replace(" ", "")
            if lab == "hasmember":
                _visit_group(u, depth + 1)

    direct.sort(key=lambda x: (x.get("name") or "").lower())
    effective.sort(key=lambda x: (x.get("depth", 0), (x.get("name") or "").lower()))
    return {
        "direct": direct,
        "effective": effective,
        "direct_count": len(direct),
        "effective_count": len(effective),
        "depth_map": depth_map,
    }


def collect_outbound_rights_for_principals(
    G,
    principal_oids: Sequence[str],
    include_labels: Optional[Sequence[str]] = None,
) -> Dict[str, List[dict]]:
    """
    Collect outbound edges of interest from a set of principals (user + nested groups).
    Returns mapping right_label -> list of {target, target_type, via, via_name}.
    """
    labels = set(include_labels or COMPROMISE_RIGHT_LABELS)
    labels.discard("MemberOf")  # membership handled separately
    by_right: Dict[str, List[dict]] = defaultdict(list)
    seen = set()  # (label, target, via)
    for src in principal_oids:
        if src not in G:
            continue
        src_name = G.nodes[src].get("name", src)
        for _, tgt, ed in G.out_edges(src, data=True):
            lab = (ed or {}).get("label") or ""
            if lab not in labels:
                # case-insensitive match for safety
                if lab.lower() not in {x.lower() for x in labels}:
                    continue
                # normalize to canonical casing if possible
                for canon in labels:
                    if canon.lower() == lab.lower():
                        lab = canon
                        break
            key = (lab, tgt, src)
            if key in seen:
                continue
            seen.add(key)
            by_right[lab].append({
                "target_id": tgt,
                "target": G.nodes[tgt].get("name", tgt),
                "target_type": G.nodes[tgt].get("type", "?"),
                "via_id": src,
                "via": src_name,
                "relationship": lab,
            })
    for lab in by_right:
        by_right[lab].sort(key=lambda r: (r["target"].lower(), r["via"].lower()))
    return dict(by_right)


def collect_paths_from_principal(
    G,
    source_oid: str,
    domain_filter=None,
    max_targets: int = 15,
    max_paths_per_target: int = 5,
    cutoff: int = 12,
    fast: bool = False,
) -> List[dict]:
    """Shortest paths from a compromised principal to high-value targets (outbound)."""
    if source_oid not in G:
        return []
    targets = _priority_high_value_targets(
        G, domain_filter, limit=3 if fast else max_targets
    )
    # Also include remaining high-value if not fast
    if not fast:
        all_hv = get_high_value_targets(G, domain_filter)
        seen_t = {t[0] for t in targets}
        for t in all_hv:
            if t[0] not in seen_t:
                targets.append(t)
            if len(targets) >= max_targets:
                break
    results = []
    src_name = G.nodes[source_oid].get("name", source_oid)
    for tid, tname, ttype in targets:
        if tid == source_oid:
            continue
        try:
            if not nx.has_path(G, source_oid, tid):
                continue
            path = nx.shortest_path(G, source_oid, tid)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue
        if len(path) - 1 > cutoff:
            continue
        hop_labels = []
        for i in range(len(path) - 1):
            hop_labels.append(_edge_label(G, path[i], path[i + 1]))
        path_str = " -> ".join(
            f"{G.nodes[path[i]]['name']}"
            + (f" -[{hop_labels[i]}]>" if i < len(path) - 1 else "")
            for i in range(len(path))
        )
        results.append({
            "source": src_name,
            "source_id": source_oid,
            "target": tname,
            "target_id": tid,
            "target_type": ttype,
            "length": len(path) - 1,
            "path": path,
            "path_str": path_str,
            "relationships": hop_labels,
        })
        if fast and len(results) >= max_paths_per_target:
            break
    results.sort(key=lambda r: (r["length"], r["target"].lower()))
    return results[: max_targets * max_paths_per_target]


# Rights that imply immediate abuse impact even without a path to Domain Admins.
IMPACT_RIGHT_LABELS = frozenset({
    "genericall", "genericwrite", "writedacl", "writeowner", "owns",
    "forcechangepassword", "resetpassword", "addmember", "addkeycredentiallink",
    "allextendedrights", "writeaccountrestrictions", "addallowedtoact",
    "adminto", "localadmin", "allowedtoact",
})
IMPACT_TARGET_TYPES = frozenset({
    "user", "computer", "gpo", "group", "domain",
    "certificate template", "enterprise ca",
})


def collect_impact_edges_from_rights(rights: Dict[str, List[dict]]) -> List[dict]:
    """High-signal abuse edges from an outbound rights map (not only HV paths)."""
    impact = []
    for lab, rows in (rights or {}).items():
        if (lab or "").lower() not in IMPACT_RIGHT_LABELS:
            continue
        for r in rows:
            ttype = str(r.get("target_type") or "").lower()
            if ttype not in IMPACT_TARGET_TYPES:
                continue
            impact.append(
                {
                    "right": lab,
                    "target": r.get("target"),
                    "target_type": r.get("target_type"),
                    "via": r.get("via"),
                }
            )
    impact.sort(
        key=lambda x: (
            str(x.get("target_type") or "").lower(),
            str(x.get("target") or "").lower(),
            str(x.get("right") or "").lower(),
        )
    )
    return impact


def _writable_rights_from_item(item: Any) -> List[str]:
    rights: List[str] = []
    if not isinstance(item, dict):
        return rights
    raw = (
        item.get("rights")
        or item.get("writable")
        or item.get("permission")
        or item.get("permissions")
        or item.get("attributes")
        or item.get("right")
    )
    if raw is None:
        return rights
    if isinstance(raw, str):
        rights = [x.strip() for x in re.split(r"[,;|]", raw) if x.strip()]
    elif isinstance(raw, (list, tuple)):
        for x in raw:
            if isinstance(x, dict):
                name = (
                    x.get("name")
                    or x.get("right")
                    or x.get("permission")
                    or x.get("attribute")
                )
                if name:
                    rights.append(str(name).strip())
            elif x:
                rights.append(str(x).strip())
    return [r for r in rights if r]


def _writable_target_from_item(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if not isinstance(item, dict):
        return ""
    for key in (
        "target",
        "object",
        "name",
        "dn",
        "distinguishedName",
        "distinguishedname",
        "samaccountname",
        "sAMAccountName",
        "ObjectIdentifier",
    ):
        val = item.get(key)
        if val:
            return str(val).strip()
    return ""


def _normalize_writable_row(item: Any, default_principal: str = "") -> Optional[dict]:
    if isinstance(item, str) and item.strip():
        return {
            "principal": default_principal,
            "target": item.strip(),
            "rights": ["writable"],
        }
    if not isinstance(item, dict):
        return None
    target = _writable_target_from_item(item)
    rights = _writable_rights_from_item(item)
    if not target:
        return None
    if not rights:
        rights = ["writable"]
    principal = (
        item.get("principal")
        or item.get("as")
        or item.get("user")
        or item.get("identity")
        or default_principal
        or ""
    )
    return {
        "principal": str(principal).strip(),
        "target": target,
        "rights": rights,
    }


def parse_writable_file(path: str) -> List[dict]:
    """Parse bloodyAD-style get writable JSON / JSONL / TSV into row dicts."""
    if not path or not os.path.isfile(path):
        raise OSError(f"writable file not found: {path}")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    text_stripped = text.strip()
    if not text_stripped:
        return []
    rows: List[dict] = []

    def _ingest(payload: Any, default_principal: str = "") -> None:
        if payload is None:
            return
        if isinstance(payload, list):
            for item in payload:
                rec = _normalize_writable_row(item, default_principal)
                if rec:
                    rows.append(rec)
            return
        if isinstance(payload, dict):
            inner_principal = str(
                payload.get("principal")
                or payload.get("user")
                or payload.get("as")
                or default_principal
                or ""
            ).strip()
            inner = (
                payload.get("writable")
                or payload.get("objects")
                or payload.get("results")
                or payload.get("entries")
            )
            if isinstance(inner, list):
                for item in inner:
                    rec = _normalize_writable_row(item, inner_principal)
                    if rec:
                        rows.append(rec)
                return
            rec = _normalize_writable_row(payload, inner_principal)
            if rec:
                rows.append(rec)

    if text_stripped[0] in "{[":
        try:
            _ingest(json.loads(text_stripped))
            return rows
        except json.JSONDecodeError:
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    _ingest(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if rows:
                return rows

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        # Header row of a one-column TSV (e.g. "target") is not a target
        first_col = re.split(r"[\t,]", line, maxsplit=1)[0].strip().lower()
        if first_col in ("target", "object", "dn", "name", "distinguishedname", "samaccountname"):
            continue
        if "\t" in line:
            parts = [p.strip() for p in line.split("\t") if p.strip()]
        elif "," in line:
            parts = [p.strip() for p in line.split(",", 1) if p.strip()]
        else:
            parts = [line]
        if not parts:
            continue
        target = parts[0]
        rights = [parts[1]] if len(parts) > 1 else ["writable"]
        rows.append({"principal": "", "target": target, "rights": rights})
    return rows


def filter_writable_rows(rows: Sequence[dict], principal: str) -> List[dict]:
    """Keep rows for this foothold.

    If any row names a principal, unscoped rows are dropped (do not apply
    to every --from-user). A file with no principals applies to the foothold.
    """
    if not rows:
        return []
    needle = (principal or "").strip()
    any_scoped = any(str(r.get("principal") or "").strip() for r in rows)
    out = []
    for r in rows:
        who = str(r.get("principal") or "").strip()
        if not who:
            if not any_scoped:
                out.append(r)
            continue
        if _writable_principal_matches(who, needle):
            out.append(r)
    return out


def _writable_principal_matches(who: str, needle: str) -> bool:
    """SAM match. If either side names a domain, the domains must agree."""
    who_sam, who_dom = _principal_ident_parts(who)
    nd_sam, nd_dom = _principal_ident_parts(needle)
    if who.strip().upper() == needle.strip().upper():
        return True
    if who_sam.upper() != nd_sam.upper():
        return False
    if who_dom and nd_dom:
        return _domain_hint_matches(
            {"name": f"{who_sam}@{who_dom}", "props": {"domain": who_dom}},
            nd_dom,
        )
    return True


def _writable_name_keys(value: str) -> set:
    raw = (value or "").strip().upper()
    if not raw:
        return set()
    keys = {raw}
    if raw.startswith("CN="):
        cn = raw[3:].split(",", 1)[0].strip()
        keys.add(cn)
        raw = cn
    noat = raw.split("@", 1)[0]
    keys.add(noat)
    host = noat.split(".", 1)[0]
    keys.add(host)
    keys.add(host.rstrip("$"))
    keys.add(noat.rstrip("$"))
    keys.discard("")
    return keys


def writable_signal_rank(right: str) -> int:
    """Higher = more useful than a bare generic write."""
    r = (right or "").lower().replace(" ", "")
    attr = r.split(":", 1)[1] if r.startswith("writeproperty:") else r
    if "keycredential" in attr:
        return 100
    if attr in ("unicodepwd", "userpassword", "useraccountcontrol"):
        return 90
    if attr in ("member", "memberof"):
        return 80
    if "allowedtoact" in attr or attr in ("addallowedtoact", "writeaccountrestrictions"):
        return 75
    if "serviceprincipalname" in attr:
        return 70
    if attr in ("genericall", "writedacl", "writeowner", "owns", "allextendedrights"):
        return 60
    if attr in ("forcechangepassword", "resetpassword", "addkeycredentiallink"):
        return 85
    if attr in ("genericwrite",):
        return 40
    if attr in ("adminto", "localadmin", "writable"):
        return 20
    return 30


def _writable_right_keys(right: str) -> set:
    r = (right or "").lower().replace(" ", "")
    keys = {r}
    if r.startswith("writeproperty:"):
        attr = r.split(":", 1)[1]
        keys.add(attr)
        if "keycredential" in attr:
            keys.add("addkeycredentiallink")
        if attr in ("unicodepwd", "userpassword"):
            keys.update({"forcechangepassword", "resetpassword"})
        if attr in ("member", "memberof"):
            keys.add("addmember")
        if "allowedtoact" in attr:
            keys.update({"addallowedtoact", "writeaccountrestrictions"})
    return keys


def _writable_target_matches(G, target: str) -> List[str]:
    """Match a bloodyAD target without crossing domains.

    user@domain and DOMAIN\\user stay in that domain. A bare SAM that exists
    in more than one domain matches nothing (same rule as principal lookup).
    Short hostnames still match a single computer FQDN.
    """
    sam, hint = _principal_ident_parts(target or "")
    resolved = resolve_principal_matches(G, target) if target else []
    if resolved and not _principal_ambiguous(G, resolved):
        if hint or len(resolved) == 1:
            return resolved
    want = _writable_name_keys(target)
    if not want:
        return []
    hits = []
    for nid, nd in G.nodes(data=True):
        if hint and not _domain_hint_matches(nd, hint):
            continue
        props = nd.get("props") or {}
        sam_prop = str(
            props.get("samaccountname")
            or props.get("sAMAccountName")
            or ""
        )
        have = _writable_name_keys(str(nd.get("name") or ""))
        have |= _writable_name_keys(str(nid))
        have |= _writable_name_keys(sam_prop)
        if want & have:
            hits.append(nid)
    if not hint and len({_primary_domain(G.nodes[h]) for h in hits}) > 1:
        return []
    return hits


def annotate_writable_vs_graph(
    G,
    rows: Sequence[dict],
    principal_oid: str,
) -> List[dict]:
    """Mark live writable hits that SharpHound outbound edges do not show."""
    membership = collect_nested_groups(G, principal_oid) if principal_oid in G else {
        "effective": []
    }
    srcs = {principal_oid} | {g["id"] for g in membership.get("effective") or []}
    graph_rights: Dict[str, set] = defaultdict(set)
    for src in srcs:
        if src not in G:
            continue
        for _, tgt, ed in G.out_edges(src, data=True):
            lab = str((ed or {}).get("label") or "").lower().replace(" ", "")
            if lab:
                graph_rights[tgt].add(lab)
    annotated = []
    for r in rows:
        rec = dict(r)
        target = rec.get("target") or ""
        match_ids = _writable_target_matches(G, target)
        imported = set()
        for right in rec.get("rights") or []:
            imported |= _writable_right_keys(str(right))
        have = set()
        for mid in match_ids:
            have |= graph_rights.get(mid) or set()
        rec["not_in_collector"] = not bool(imported & have) if imported else not bool(have)
        rec["matched_ids"] = match_ids
        rec["signal"] = max(
            (writable_signal_rank(x) for x in (rec.get("rights") or ["writable"])),
            default=0,
        )
        annotated.append(rec)
    annotated.sort(
        key=lambda x: (
            0 if x.get("not_in_collector") else 1,
            -int(x.get("signal") or 0),
            str(x.get("target") or "").lower(),
        )
    )
    return annotated


def build_compromise_dossier(
    G,
    principal: str,
    domain_filter=None,
    fast: bool = False,
    max_path_targets: int = 15,
    writable_rows: Optional[Sequence[dict]] = None,
) -> Optional[dict]:
    """
    Build a full compromise dossier for one principal:
    identity, membership (direct+nested), outbound rights, paths to HV, summary counts.
    """
    oid = resolve_principal_oid(G, principal, domain_filter)
    if not oid:
        return None
    d = G.nodes[oid]
    membership = collect_nested_groups(G, oid)
    # Effective principals for rights = self + all nested groups
    principal_oids = [oid] + [g["id"] for g in membership["effective"]]
    rights = collect_outbound_rights_for_principals(G, principal_oids)
    impact_edges = collect_impact_edges_from_rights(rights)
    paths = collect_paths_from_principal(
        G,
        oid,
        domain_filter=domain_filter,
        max_targets=5 if fast else max_path_targets,
        max_paths_per_target=3 if fast else 5,
        cutoff=8 if fast else 12,
        fast=fast,
    )
    counts = {
        "direct_groups": membership["direct_count"],
        "effective_groups": membership["effective_count"],
        "paths_to_high_value": len(paths),
        "impact_edges": len(impact_edges),
    }
    for lab in COMPROMISE_SUMMARY_RIGHTS:
        counts[lab] = len(rights.get(lab, []))
    # Any other rights found
    for lab, rows in rights.items():
        if lab not in counts:
            counts[lab] = len(rows)

    scoped = filter_writable_rows(writable_rows or [], d.get("name") or principal)
    effective_writable = annotate_writable_vs_graph(G, scoped, oid)
    counts["effective_writable"] = len(effective_writable)
    counts["effective_writable_not_in_collector"] = sum(
        1 for r in effective_writable if r.get("not_in_collector")
    )

    props = d.get("props") or {}
    linked_to = []
    if str(d.get("type") or "").lower() == "gpo":
        for source, _, edge_data in G.in_edges(oid, data=True):
            if str((edge_data or {}).get("label") or "").lower() != "gplink":
                continue
            linked = G.nodes[source]
            linked_to.append({
                "id": source,
                "name": linked.get("name") or source,
                "type": linked.get("type"),
            })
        linked_to.sort(key=lambda item: str(item.get("name") or "").lower())
    return {
        "query": principal,
        "resolved_id": oid,
        "name": d.get("name"),
        "distinguishedname": _prop_str_ci(props, "distinguishedname"),
        "linked_to": linked_to,
        "type": d.get("type"),
        "domain": props.get("domain") or props.get("tenantId"),
        "collections": list(props.get("_collections") or []),
        "is_azure": bool(d.get("is_azure")),
        "enabled": props.get("enabled", props.get("Enabled")),
        "highvalue": get_bool_prop_ci(props, ["highvalue", "HighValue"]),
        "membership": membership,
        "rights": rights,
        "impact_edges": impact_edges,
        "effective_writable": effective_writable,
        "paths_to_high_value": paths,
        "counts": counts,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "BloodBash",
        "version": __version__,
        "organization": __org__,
    }


def print_compromise_dossier(
    dossier: dict,
    detail_limit: int = 25,
    writable_show_all: bool = False,
) -> None:
    """Structured console report for a compromise dossier."""
    if not dossier:
        console.print("[yellow]No compromise dossier to print[/yellow]")
        return
    name = dossier.get("name") or dossier.get("query")
    console.rule(f"[bold magenta]Compromise Dossier: {name}[/bold magenta]")
    console.print(
        f"[bold cyan]{name}[/bold cyan]  ({dossier.get('type')})  "
        f"[dim]id={dossier.get('resolved_id')} domain={dossier.get('domain')}[/dim]"
    )
    console.print(
        f"[dim]Distinguished Name:[/dim] "
        f"[cyan]{dossier.get('distinguishedname') or '(unknown)'}[/cyan]"
    )
    collections = [c for c in (dossier.get("collections") or []) if c]
    if collections:
        console.print(f"[dim]collections: {', '.join(collections)}[/dim]")
    if dossier.get("enabled") is False:
        console.print("[yellow]Account appears disabled[/yellow]")
    if dossier.get("highvalue"):
        console.print("[red]Marked highvalue in collector data[/red]")

    # ── Summary counts ──
    counts = dossier.get("counts") or {}
    table = Table(
        title="Capability summary (outbound)",
        show_header=True,
        header_style="bold red",
    )
    table.add_column("Metric", style="cyan")
    table.add_column("Count", justify="right", style="red")
    table.add_row("Direct group membership", str(counts.get("direct_groups", 0)))
    table.add_row("Effective groups (nested)", str(counts.get("effective_groups", 0)))
    table.add_row("Paths to high-value", str(counts.get("paths_to_high_value", 0)))
    table.add_row("Direct impact edges", str(counts.get("impact_edges", 0)))
    table.add_row(
        "Effective writable (imported)",
        str(counts.get("effective_writable", 0)),
    )
    for lab in COMPROMISE_SUMMARY_RIGHTS:
        n = counts.get(lab, 0)
        if n:
            table.add_row(lab, str(n))
    # Extra rights not in summary list
    for lab, n in sorted(counts.items()):
        if lab in (
            "direct_groups",
            "effective_groups",
            "paths_to_high_value",
            "impact_edges",
            "effective_writable",
            "effective_writable_not_in_collector",
        ):
            continue
        if lab in COMPROMISE_SUMMARY_RIGHTS:
            continue
        if n:
            table.add_row(lab, str(n))
    console.print(table)

    linked_to = dossier.get("linked_to") or []
    if linked_to:
        console.print("\n[bold]Linked to[/bold]")
        for linked in linked_to:
            console.print(
                f"  • [cyan]{linked.get('name')}[/cyan] ({linked.get('type')})"
            )

    # ── Membership ──
    mem = dossier.get("membership") or {}
    console.print("\n[bold]Direct group membership[/bold]")
    direct = mem.get("direct") or []
    if not direct:
        console.print("  [dim](none)[/dim]")
    for g in direct[:detail_limit]:
        console.print(f"  • [green]{g['name']}[/green] ({g.get('type')})")
    if len(direct) > detail_limit:
        console.print(f"  [dim]... and {len(direct) - detail_limit} more[/dim]")

    console.print("\n[bold]Effective / nested groups[/bold]")
    effective = mem.get("effective") or []
    nested_only = [g for g in effective if g.get("depth", 1) > 1]
    if not nested_only and effective:
        console.print("  [dim](no nested groups beyond direct membership)[/dim]")
    for g in nested_only[:detail_limit]:
        console.print(
            f"  • [cyan]depth {g['depth']}[/cyan] [green]{g['name']}[/green] ({g.get('type')})"
        )
    if len(nested_only) > detail_limit:
        console.print(f"  [dim]... and {len(nested_only) - detail_limit} more[/dim]")

    # ── Rights breakdown ──
    rights = dossier.get("rights") or {}
    console.print("\n[bold]Outbound rights breakdown[/bold]")
    if not rights:
        console.print("  [dim](no outbound AdminTo/RDP/ACL rights found)[/dim]")
    for lab in list(COMPROMISE_SUMMARY_RIGHTS) + sorted(
        set(rights.keys()) - set(COMPROMISE_SUMMARY_RIGHTS)
    ):
        rows = rights.get(lab) or []
        if not rows:
            continue
        console.print(f"  [yellow]{lab}[/yellow] ([red]{len(rows)}[/red])")
        for r in rows[:detail_limit]:
            via = r.get("via") or ""
            via_note = f" [dim]via {via}[/dim]" if via and via != dossier.get("name") else ""
            console.print(
                f"    → [cyan]{r['target']}[/cyan] ({r.get('target_type')}){via_note}"
            )
        if len(rows) > detail_limit:
            console.print(f"    [dim]... and {len(rows) - detail_limit} more[/dim]")

    # ── Direct impact (GPO/user/computer abuse without DA path) ──
    impact = dossier.get("impact_edges") or []
    console.print("\n[bold]Direct impact edges (abuse without HV path)[/bold]")
    if not impact:
        console.print("  [dim](no high-impact write/reset/admin edges found)[/dim]")
    for r in impact[:detail_limit]:
        via = r.get("via") or ""
        via_note = f" [dim]via {via}[/dim]" if via and via != name else ""
        console.print(
            f"  • [yellow]{r.get('right')}[/yellow] → "
            f"[red]{r.get('target')}[/red] ({r.get('target_type')}){via_note}"
        )
    if len(impact) > detail_limit:
        console.print(f"  [dim]... and {len(impact) - detail_limit} more impact edges[/dim]")

    writable = dossier.get("effective_writable") or []
    n_imp = len(writable)
    n_new = sum(1 for r in writable if r.get("not_in_collector"))
    console.print(
        "\n[bold]Effective writable (imported; not SharpHound ACE filter)[/bold]"
    )
    if n_imp:
        console.print(
            f"  [dim]{n_imp} imported, {n_new} new vs SharpHound"
            + ("" if writable_show_all else " (showing new only; --writable-all for matches)")
            + "[/dim]"
        )
    if not writable:
        console.print(
            "  [dim](none imported; SharpHound only maps a set of abusable ACEs. "
            "Pass --writable-file from bloodyAD get writable for true effective write.)[/dim]"
        )
    shown = writable if writable_show_all else [r for r in writable if r.get("not_in_collector")]
    for r in shown[:detail_limit]:
        miss = " [yellow]not in SharpHound[/yellow]" if r.get("not_in_collector") else ""
        rights_s = ", ".join(r.get("rights") or [])
        console.print(
            f"  • [cyan]{r.get('target')}[/cyan]  {rights_s}{miss}"
        )
    if len(shown) > detail_limit:
        console.print(f"  [dim]... and {len(shown) - detail_limit} more[/dim]")

    # ── Paths to HV ──
    paths = dossier.get("paths_to_high_value") or []
    console.print("\n[bold]Attack paths to high-value targets[/bold]")
    if not paths:
        console.print("  [dim](no path to high-value targets found within limits)[/dim]")
    for p in paths[:detail_limit]:
        console.print(
            f"  [dim]len {p['length']}[/dim] → [bold red]{p['target']}[/bold red] "
            f"({p.get('target_type')})"
        )
        console.print(f"    {p.get('path_str')}")
    if len(paths) > detail_limit:
        console.print(f"  [dim]... and {len(paths) - detail_limit} more paths[/dim]")

    add_finding(
        "Compromise Dossier",
        f"{name}: {counts.get('effective_groups', 0)} groups, "
        f"{counts.get('LocalAdmin', 0) + counts.get('AdminTo', 0)} admin rights, "
        f"{counts.get('CanRDP', 0)} RDP, {counts.get('paths_to_high_value', 0)} HV paths, "
        f"{counts.get('impact_edges', 0)} impact edges",
        score=8,
    )


def export_compromise_dossier(dossier: dict, export_dir: str) -> List[str]:
    """
    Write a per-principal compromise pack:
      summary.md, counts.csv, membership_*.txt, rights/*.txt, paths_*.txt/csv, dossier.json
    """
    if not dossier:
        return []
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    rights_dir = os.path.join(export_dir, "rights")
    os.makedirs(rights_dir, exist_ok=True)
    written: List[str] = []
    name = dossier.get("name") or dossier.get("query") or "principal"
    counts = dossier.get("counts") or {}
    mem = dossier.get("membership") or {}
    rights = dossier.get("rights") or {}
    paths = dossier.get("paths_to_high_value") or []

    # summary.md
    summary_path = os.path.join(export_dir, "summary.md")
    lines = [
        f"# Compromise Dossier: {name}",
        "",
        f"- **Resolved:** `{dossier.get('name')}` ({dossier.get('type')})",
        f"- **Object ID:** `{dossier.get('resolved_id')}`",
        f"- **Domain / tenant:** `{dossier.get('domain')}`",
        f"- **Generated:** {dossier.get('generated_at')}",
        f"- **Tool:** BloodBash v{dossier.get('version', __version__)} ({dossier.get('organization', __org__)})",
        "",
        "## Summary counts",
        "",
        "| Metric | Count |",
        "|--------|------:|",
        f"| Direct groups | {counts.get('direct_groups', 0)} |",
        f"| Effective groups (nested) | {counts.get('effective_groups', 0)} |",
        f"| Paths to high-value | {counts.get('paths_to_high_value', 0)} |",
        f"| Effective writable (imported) | {counts.get('effective_writable', 0)} |",
    ]
    for lab in COMPROMISE_SUMMARY_RIGHTS:
        n = counts.get(lab, 0)
        if n:
            lines.append(f"| {lab} | {n} |")
    for lab, n in sorted(counts.items()):
        if lab in COMPROMISE_SUMMARY_RIGHTS or lab in (
            "direct_groups", "effective_groups", "paths_to_high_value",
            "effective_writable", "effective_writable_not_in_collector",
        ):
            continue
        if n:
            lines.append(f"| {lab} | {n} |")
    lines += ["", "## Files", "", "- `membership_direct.txt`", "- `membership_effective.txt`",
              "- `rights/*.txt`", "- `adminto_hosts.txt` / `adminto_hosts.csv` (bulk AdminTo host list)",
              "- `paths_to_high_value.txt`", "- `paths_to_high_value.csv`",
              "- `effective_writable.txt` / `effective_writable.csv`",
              "- `counts.csv`", "- `dossier.json`", ""]
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    written.append(summary_path)

    # counts.csv
    counts_path = os.path.join(export_dir, "counts.csv")
    write_csv_file(counts_path, ["Metric", "Count"], [[k, v] for k, v in sorted(counts.items())])
    written.append(counts_path)

    # membership lists
    direct_path = os.path.join(export_dir, "membership_direct.txt")
    with open(direct_path, "w", encoding="utf-8") as f:
        for g in mem.get("direct") or []:
            f.write(f"{g['name']}\t{g.get('type', '')}\tdepth={g.get('depth', 1)}\n")
    written.append(direct_path)

    effective_path = os.path.join(export_dir, "membership_effective.txt")
    with open(effective_path, "w", encoding="utf-8") as f:
        for g in mem.get("effective") or []:
            f.write(f"{g['name']}\t{g.get('type', '')}\tdepth={g.get('depth', 1)}\n")
    written.append(effective_path)

    # rights per label
    for lab, rows in sorted(rights.items()):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", lab)
        rpath = os.path.join(rights_dir, f"{safe}.txt")
        with open(rpath, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(
                    f"{r['target']}\t{r.get('target_type', '')}\t"
                    f"via={r.get('via', '')}\t{r.get('relationship', lab)}\n"
                )
        written.append(rpath)
        # also CSV per right
        cpath = os.path.join(rights_dir, f"{safe}.csv")
        write_csv_file(
            cpath,
            ["Target", "TargetType", "Via", "Relationship"],
            [[r["target"], r.get("target_type"), r.get("via"), r.get("relationship")] for r in rows],
        )
        written.append(cpath)

    # Bulk AdminTo / LocalAdmin host list (operator-friendly flat list)
    admin_hosts = []
    seen_hosts = set()
    for lab in ("AdminTo", "LocalAdmin"):
        for r in rights.get(lab) or []:
            t = r.get("target") or ""
            if not t or t in seen_hosts:
                continue
            ttype = str(r.get("target_type") or "").lower()
            looks_like_host = ("$" in t or "." in t or t.upper().endswith("$"))
            if ttype not in ("computer", "?", "") and not looks_like_host:
                continue
            seen_hosts.add(t)
            admin_hosts.append({
                "host": t,
                "right": r.get("relationship") or lab,
                "via": r.get("via") or "",
            })
    admin_hosts.sort(key=lambda x: x["host"].lower())
    hosts_txt = os.path.join(export_dir, "adminto_hosts.txt")
    with open(hosts_txt, "w", encoding="utf-8") as f:
        f.write(f"# Bulk AdminTo/LocalAdmin hosts for {dossier.get('name')}\n")
        f.write(f"# Count: {len(admin_hosts)}\n")
        for h in admin_hosts:
            f.write(f"{h['host']}\n")
    written.append(hosts_txt)
    hosts_csv = os.path.join(export_dir, "adminto_hosts.csv")
    write_csv_file(
        hosts_csv,
        ["Host", "Right", "Via"],
        [[h["host"], h["right"], h["via"]] for h in admin_hosts],
    )
    written.append(hosts_csv)

    wrows = dossier.get("effective_writable") or []
    wtxt = os.path.join(export_dir, "effective_writable.txt")
    with open(wtxt, "w", encoding="utf-8") as f:
        f.write("# Live/imported effective write (bloodyAD get writable style)\n")
        f.write("# SharpHound maps a filtered ACE set; this list is token effective access.\n")
        for r in wrows:
            miss = "not_in_collector" if r.get("not_in_collector") else "in_collector"
            f.write(f"{r.get('target')}\t{','.join(r.get('rights') or [])}\t{miss}\n")
    written.append(wtxt)
    wcsv = os.path.join(export_dir, "effective_writable.csv")
    write_csv_file(
        wcsv,
        ["Target", "Rights", "NotInCollector"],
        [
            [r.get("target"), ",".join(r.get("rights") or []), bool(r.get("not_in_collector"))]
            for r in wrows
        ],
    )
    written.append(wcsv)

    # paths
    paths_txt = os.path.join(export_dir, "paths_to_high_value.txt")
    with open(paths_txt, "w", encoding="utf-8") as f:
        if not paths:
            f.write("(none)\n")
        for p in paths:
            f.write(f"[{p['length']}] {p['source']} => {p['target']} ({p.get('target_type')})\n")
            f.write(f"  {p.get('path_str')}\n\n")
    written.append(paths_txt)

    paths_csv = os.path.join(export_dir, "paths_to_high_value.csv")
    write_csv_file(
        paths_csv,
        ["Length", "Source", "Target", "TargetType", "Path"],
        [[p["length"], p["source"], p["target"], p.get("target_type"), p.get("path_str")] for p in paths],
    )
    written.append(paths_csv)

    # full JSON (drop non-serializable path node id lists ok - they're strings)
    json_path = os.path.join(export_dir, "dossier.json")
    serializable = dict(dossier)
    # path lists of node ids are fine as JSON
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2, default=str)
    written.append(json_path)

    # plain README for operators who want txt only
    readme = os.path.join(export_dir, "README.txt")
    with open(readme, "w", encoding="utf-8") as f:
        f.write(f"Compromise dossier for {name}\n")
        f.write(f"Generated by BloodBash v{__version__} ({__org__})\n\n")
        f.write("Quick counts:\n")
        for k, v in sorted(counts.items()):
            if v:
                f.write(f"  {k}: {v}\n")
        f.write("\nSee summary.md and rights/ for full lists.\n")
    written.append(readme)

    console.print(f"[green]Compromise dossier exported:[/green] {export_dir} ({len(written)} files)")
    logger.info("Compromise dossier for %s written to %s", name, export_dir)
    return written


def run_compromise_dossiers(
    G,
    principals: str,
    domain_filter=None,
    export_dir: Optional[str] = None,
    fast: bool = False,
    writable_rows: Optional[Sequence[dict]] = None,
    writable_show_all: bool = False,
) -> List[dict]:
    """
    Build/print/export dossiers for one or more comma-separated principals.
    """
    names = [p.strip() for p in (principals or "").split(",") if p.strip()]
    if not names:
        console.print("[yellow]No principal provided for compromise dossier[/yellow]")
        return []
    dossiers = []
    for name in names:
        _, err = lookup_principal(G, name, domain_filter=domain_filter)
        if err:
            console.print(f"[red]{err}[/red]")
            continue
        dossier = build_compromise_dossier(
            G,
            name,
            domain_filter=domain_filter,
            fast=fast,
            writable_rows=writable_rows,
        )
        if not dossier:
            console.print(f"[red]Principal not found: {name}[/red]")
            continue
        print_compromise_dossier(dossier, writable_show_all=writable_show_all)
        if export_dir is not None:
            # Per-principal subdir when multiple names or explicit export root
            safe = re.sub(r"[^A-Za-z0-9._@-]+", "_", dossier.get("name") or name).strip("._")
            if not safe or safe in (".", "..") or ".." in safe:
                safe = "principal"
            root = os.path.abspath(export_dir or "compromise-dossiers")
            if len(names) == 1 and export_dir:
                out = root
            else:
                out = os.path.join(root, safe)
            # Ensure we never write outside the export root
            out_abs = os.path.abspath(out)
            if os.path.commonpath([root, out_abs]) != root:
                out_abs = os.path.join(root, "principal")
            export_compromise_dossier(dossier, out_abs)
        dossiers.append(dossier)
    return dossiers


# ────────────────────────────────────────────────
# Multi-report HTML suite / CSV sections / zip pack
# ────────────────────────────────────────────────
HTML_TABLE_SORT_JS = """
<script>
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('table.sortable').forEach(function (table) {
    const heads = table.querySelectorAll('th');
    heads.forEach(function (th, colIdx) {
      th.style.cursor = 'pointer';
      th.title = 'Click to sort';
      th.addEventListener('click', function () {
        const tbody = table.tBodies[0];
        if (!tbody) return;
        const rows = Array.from(tbody.querySelectorAll('tr'));
        const asc = th.getAttribute('data-sort') !== 'asc';
        heads.forEach(h => h.removeAttribute('data-sort'));
        th.setAttribute('data-sort', asc ? 'asc' : 'desc');
        rows.sort(function (a, b) {
          const ta = (a.children[colIdx] && a.children[colIdx].innerText || '').trim();
          const tb = (b.children[colIdx] && b.children[colIdx].innerText || '').trim();
          const na = parseFloat(ta), nb = parseFloat(tb);
          let cmp;
          if (!isNaN(na) && !isNaN(nb) && ta !== '' && tb !== '') cmp = na - nb;
          else cmp = ta.localeCompare(tb, undefined, {numeric: true, sensitivity: 'base'});
          return asc ? cmp : -cmp;
        });
        rows.forEach(r => tbody.appendChild(r));
      });
    });
  });
});
</script>
"""

HTML_REPORT_CSS = """
:root { --bg: #0f1419; --card: #1a2332; --text: #e7ecf3; --muted: #9aa7b8; --accent: #3dbbdb; --border: #2c3a4f; --danger: #ff6b6b; }
* { box-sizing: border-box; }
body { font-family: Segoe UI, system-ui, sans-serif; margin: 0; background: var(--bg); color: var(--text); }
header, footer { background: var(--card); border-bottom: 1px solid var(--border); padding: 1rem 1.5rem; }
footer { border-top: 1px solid var(--border); border-bottom: none; margin-top: 2rem; color: var(--muted); font-size: 0.9rem; }
main { padding: 1.5rem; max-width: 1200px; margin: 0 auto; }
h1, h2 { color: var(--accent); }
a { color: var(--accent); }
.meta { color: var(--muted); margin-bottom: 1rem; }
.cards { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1rem 0; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem 1rem; min-width: 160px; }
.card strong { display: block; font-size: 1.4rem; color: var(--danger); }
table { width: 100%; border-collapse: collapse; background: var(--card); margin: 1rem 0; }
th, td { border: 1px solid var(--border); padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
th { background: #243044; position: sticky; top: 0; }
tr:nth-child(even) { background: rgba(255,255,255,0.02); }
.nav a { margin-right: 0.75rem; }
.badge { display: inline-block; background: #243044; border-radius: 999px; padding: 0.1rem 0.5rem; font-size: 0.85rem; color: var(--muted); }
"""


def render_html_page(title: str, body_html: str, nav_links: Optional[List[Tuple[str, str]]] = None) -> str:
    nav = ""
    if nav_links:
        links = " ".join(f'<a href="{escape(href)}">{escape(label)}</a>' for label, href in nav_links)
        nav = f'<div class="nav">{links}</div>'
    today = date.today().isoformat()
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>{escape(title)} — BloodBash / {escape(__org__)}</title>
  <style>{HTML_REPORT_CSS}</style>
</head>
<body>
<header>
  <div class="badge">{escape(__org__)} open source</div>
  <h1>{escape(title)}</h1>
  <div class="meta">BloodBash v{escape(__version__)} · {escape(today)} ·
    <a href="{escape(__org_url__)}">{escape(__org_url__)}</a>
  </div>
  {nav}
</header>
<main>
{body_html}
</main>
<footer>
  Generated by BloodBash ({escape(__org__)}) · {escape(__project_url__)} · For authorized security testing only.
</footer>
{HTML_TABLE_SORT_JS}
</body>
</html>
"""


def _html_table(headers: Sequence[str], rows: Sequence[Sequence[Any]], sortable: bool = True) -> str:
    cls = "sortable" if sortable else ""
    thead = "".join(f"<th>{escape(str(h))}</th>" for h in headers)
    body_rows = []
    if not rows:
        body_rows.append(f"<tr><td colspan='{len(headers)}'>(none)</td></tr>")
    else:
        for row in rows:
            tds = "".join(f"<td>{escape(str(c) if c is not None else '')}</td>" for c in row)
            body_rows.append(f"<tr>{tds}</tr>")
    return f"<table class=\"{cls}\"><thead><tr>{thead}</tr></thead><tbody>{''.join(body_rows)}</tbody></table>"


def _csv_safe_cell(value: Any) -> Any:
    """
    Neutralize spreadsheet formula injection.

    A name beginning with = + - @ is executed by Excel/Sheets on open. Prefix
    with an apostrophe so the cell renders as text. Numbers are left alone.
    """
    if value is None:
        return ""
    if isinstance(value, (int, float, bool)):
        return value
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def write_csv_file(path: str, headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([_csv_safe_cell(h) for h in headers])
        for row in rows:
            w.writerow([_csv_safe_cell(c) for c in row])
    return path


def build_inventory_export_data(
    G,
    domain_filter=None,
    owned: Optional[str] = None,
    busiest_mode: str = "short",
    busiest_top: int = 5,
    path_break_top: int = 15,
    fast: bool = False,
    include_paths: bool = True,
) -> dict:
    """Aggregate inventory + path remediation datasets for report packs."""
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "password_age": collect_password_age_rows(G, domain_filter),
        "stale_accounts": collect_stale_account_rows(G, domain_filter),
        "privilege_inventory": collect_privilege_inventory(G, domain_filter),
        "structural": collect_structural_inventory(G, domain_filter),
        "owned_inventory": collect_owned_inventory(G, owned or "", domain_filter) if owned else [],
        "busiest_paths": [],
        "path_breaks": [],
        "findings": [
            {"score": s, "category": c, "details": d}
            for s, c, d in sorted(global_findings, key=lambda x: x[0], reverse=True)
        ],
        "high_value": [
            {"name": name, "type": typ}
            for _, name, typ in get_high_value_targets(G, domain_filter)
        ],
        "nodes": G.number_of_nodes(),
        "edges": G.number_of_edges(),
    }
    if include_paths:
        data["busiest_paths"] = collect_busiest_paths(
            G, mode=busiest_mode, top=busiest_top, domain_filter=domain_filter, fast=fast
        )
        data["path_breaks"] = collect_path_breaks(
            G, domain_filter=domain_filter, top=path_break_top, fast=fast
        )
    return data


def export_report_pack(
    G,
    export_dir: str,
    domain_filter=None,
    owned: Optional[str] = None,
    busiest_mode: str = "short",
    busiest_top: int = 5,
    path_break_top: int = 15,
    fast: bool = False,
    include_paths: bool = True,
) -> List[str]:
    """
    Write a multi-page HTML report suite + per-section CSVs + index.html.
    Returns list of written file paths.
    """
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    csv_dir = os.path.join(export_dir, "csv")
    os.makedirs(csv_dir, exist_ok=True)
    data = build_inventory_export_data(
        G,
        domain_filter=domain_filter,
        owned=owned,
        busiest_mode=busiest_mode,
        busiest_top=busiest_top,
        path_break_top=path_break_top,
        fast=fast,
        include_paths=include_paths,
    )
    written: List[str] = []
    pages = [
        ("index.html", "Report Index"),
        ("findings.html", "Prioritized Findings"),
        ("high_value.html", "High-Value Targets"),
        ("password_age.html", "Password Age Inventory"),
        ("stale_accounts.html", "Stale Accounts"),
        ("privilege_inventory.html", "Privilege Inventory"),
        ("structural.html", "Structural Inventory"),
        ("owned_inventory.html", "Owned Inventory"),
        ("busiest_paths.html", "Busiest Paths"),
        ("path_breaks.html", "Path Break Remediation"),
    ]
    nav = [(label, href) for href, label in pages]

    def write_page(filename: str, title: str, body: str):
        path = os.path.join(export_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            f.write(render_html_page(title, body, nav_links=nav))
        written.append(path)

    # Index
    cards = f"""
    <div class="cards">
      <div class="card"><span>Nodes</span><strong>{data['nodes']}</strong></div>
      <div class="card"><span>Edges</span><strong>{data['edges']}</strong></div>
      <div class="card"><span>Findings</span><strong>{len(data['findings'])}</strong></div>
      <div class="card"><span>High-value</span><strong>{len(data['high_value'])}</strong></div>
      <div class="card"><span>Busiest paths</span><strong>{len(data['busiest_paths'])}</strong></div>
      <div class="card"><span>Path breaks</span><strong>{len(data['path_breaks'])}</strong></div>
    </div>
    <h2>Reports</h2>
    <ul>
      {''.join(f'<li><a href="{escape(h)}">{escape(t)}</a></li>' for h, t in pages if h != 'index.html')}
      <li><a href="csv/">CSV exports</a></li>
    </ul>
    """
    write_page("index.html", "BloodBash Report Index", cards)

    # Findings
    f_rows = [[f["score"], f["category"], f["details"]] for f in data["findings"]]
    write_page("findings.html", "Prioritized Findings", _html_table(["Severity", "Category", "Details"], f_rows))
    written.append(write_csv_file(os.path.join(csv_dir, "findings.csv"), ["Severity", "Category", "Details"], f_rows))

    hv_rows = [[h["name"], h["type"]] for h in data["high_value"]]
    write_page("high_value.html", "High-Value Targets", _html_table(["Name", "Type"], hv_rows))
    written.append(write_csv_file(os.path.join(csv_dir, "high_value.csv"), ["Name", "Type"], hv_rows))

    pa_rows = [[r["name"], r["enabled"], r["days_old"], r["bucket"]] for r in data["password_age"]]
    write_page("password_age.html", "Password Age Inventory", _html_table(["User", "Enabled", "Days old", "Bucket"], pa_rows))
    written.append(write_csv_file(os.path.join(csv_dir, "password_age.csv"), ["User", "Enabled", "Days old", "Bucket"], pa_rows))

    sa_rows = [[r["name"], r["enabled"], r["days_inactive"], r["bucket"]] for r in data["stale_accounts"]]
    write_page("stale_accounts.html", "Stale Accounts", _html_table(["User", "Enabled", "Days inactive", "Bucket"], sa_rows))
    written.append(write_csv_file(os.path.join(csv_dir, "stale_accounts.csv"), ["User", "Enabled", "Days inactive", "Bucket"], sa_rows))

    priv_rows = [[r["group"], r["member_count"], "; ".join(r["members"][:50]), r["highvalue"]] for r in data["privilege_inventory"]]
    write_page(
        "privilege_inventory.html",
        "Privilege Inventory",
        _html_table(["Group", "Members", "Member list", "HighValue"], priv_rows),
    )
    written.append(write_csv_file(
        os.path.join(csv_dir, "privilege_inventory.csv"),
        ["Group", "Members", "Member list", "HighValue"],
        priv_rows,
    ))

    st = data["structural"]
    struct_body = (
        "<h2>Domains</h2>" + _html_table(["Name", "Type"], [[x["name"], x["type"]] for x in st["domains"]])
        + "<h2>Domain Controllers</h2>" + _html_table(["Name", "Type"], [[x["name"], x["type"]] for x in st["domain_controllers"]])
        + "<h2>Trusts</h2>" + _html_table(["From", "To", "Type"], [[x["from"], x["to"], x["type"]] for x in st["trusts"]])
    )
    write_page("structural.html", "Structural Inventory", struct_body)
    written.append(write_csv_file(
        os.path.join(csv_dir, "domains.csv"),
        ["Name", "Type"],
        [[x["name"], x["type"]] for x in st["domains"]],
    ))

    owned_rows = [[
        r["name"], r["type"], r["admin_to_count"], "; ".join(r["admin_to"][:30]),
        r["member_of_count"], "; ".join(r["member_of"][:30]),
    ] for r in data["owned_inventory"]]
    write_page(
        "owned_inventory.html",
        "Owned Inventory",
        _html_table(["Name", "Type", "AdminTo#", "AdminTo", "MemberOf#", "MemberOf"], owned_rows),
    )
    written.append(write_csv_file(
        os.path.join(csv_dir, "owned_inventory.csv"),
        ["Name", "Type", "AdminTo#", "AdminTo", "MemberOf#", "MemberOf"],
        owned_rows,
    ))

    bp_rows = [[r.get("kind"), r.get("name"), r.get("type"), r.get("path_count"), ", ".join(r.get("targets") or [])] for r in data["busiest_paths"]]
    write_page("busiest_paths.html", "Busiest Paths", _html_table(["Kind", "Principal", "Type", "Path count", "Targets"], bp_rows))
    written.append(write_csv_file(
        os.path.join(csv_dir, "busiest_paths.csv"),
        ["Kind", "Principal", "Type", "Path count", "Targets"],
        bp_rows,
    ))

    pb_rows = [[r["relationship"], r["from"], r["to"], r["paths_broken"], r["recommendation"]] for r in data["path_breaks"]]
    write_page(
        "path_breaks.html",
        "Path Break Remediation",
        _html_table(["Relationship", "From", "To", "Paths broken", "Recommendation"], pb_rows),
    )
    written.append(write_csv_file(
        os.path.join(csv_dir, "path_breaks.csv"),
        ["Relationship", "From", "To", "Paths broken", "Recommendation"],
        pb_rows,
    ))

    # Manifest for zip tooling
    manifest_path = os.path.join(export_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump({
            "tool": "BloodBash",
            "version": __version__,
            "organization": __org__,
            "files": [os.path.relpath(p, export_dir) for p in written if p.startswith(export_dir)],
            "generated_at": data["generated_at"],
        }, f, indent=2)
    written.append(manifest_path)
    console.print(f"[green]Report pack written:[/green] {export_dir} ({len(written)} files)")
    logger.info("Report pack written to %s (%d files)", export_dir, len(written))
    return written


def export_zip_pack(source_dir: str, zip_path: str) -> str:
    """Zip a report pack directory into a single deliverable archive."""
    source_dir = os.path.abspath(source_dir)
    zip_path = os.path.abspath(zip_path)
    parent = os.path.dirname(zip_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(source_dir):
            for name in files:
                full = os.path.join(root, name)
                arc = os.path.relpath(full, source_dir)
                zf.write(full, arcname=arc)
    console.print(f"[green]Exported report zip:[/green] {zip_path}")
    logger.info("Exported report zip %s", zip_path)
    return zip_path


def _node_enabled(props) -> bool:
    if _prop_raw_ci(props, ["enabled", "Enabled"]) is None:
        return True
    return get_bool_prop_ci(props, ["enabled", "Enabled"], default=True)


def collect_csv_pack_datasets(G, domain_filter=None) -> Dict[str, Tuple[List[str], List[List[Any]]]]:
    """PlumHound-style multi-CSV datasets: name -> (headers, rows)."""
    datasets: Dict[str, Tuple[List[str], List[List[Any]]]] = {}

    # Domains
    domain_rows = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure"):
            continue
        if str(d.get("type") or "").lower() != "domain":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        domain_rows.append([d.get("name") or n, str(d.get("type"))])
    for r in list_domains(G):
        if r["kind"] == "AD Domain" and not any(x[0] == r["name"] for x in domain_rows):
            if domain_filter and str(r["name"]).lower() != str(domain_filter).lower():
                continue
            domain_rows.append([r["name"], "Domain"])
    datasets["domains.csv"] = (["Name", "Type"], domain_rows)

    # Domain Admins (nested members of DA-style groups)
    da_rows = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure"):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get("type") or "").lower() not in ("user", "computer", "group"):
            continue
        is_priv, groups = is_member_of_privileged_group(G, n)
        if not is_priv:
            continue
        da_like = [g for g in groups if "domain admins" in g.lower() or "enterprise admins" in g.lower()]
        if not da_like and not any("domain admins" in (d.get("name") or "").lower() for _ in [0]):
            # still include if nested into any priv group matched above
            da_like = groups[:3]
        props = d.get("props") or {}
        da_rows.append([
            d.get("name") or n,
            d.get("type"),
            _node_enabled(props),
            "; ".join(da_like or groups[:5]),
        ])
    datasets["domain_admins.csv"] = (
        ["Name", "Type", "Enabled", "ViaGroups"],
        sorted(da_rows, key=lambda r: str(r[0]).lower()),
    )

    # Users / computers / groups inventory
    user_rows, comp_rows, group_rows = [], [], []
    for n, d in G.nodes(data=True):
        if d.get("is_azure"):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        props = d.get("props") or {}
        typ = str(d.get("type") or "").lower()
        name = d.get("name") or n
        if typ == "user":
            user_rows.append([
                name,
                _node_enabled(props),
                get_bool_prop_ci(props, ["admincount", "adminCount"]),
                _user_has_spn(props),
                get_bool_prop_ci(props, ["dontreqpreauth", "dontReqPreauth"]),
                get_bool_prop_ci(props, ["passwordneverexpires", "pwdneverexpires"]),
                get_bool_prop_ci(props, ["passwordnotrequired", "passwordnotreqd"]),
            ])
        elif typ == "computer":
            comp_rows.append([
                name,
                _node_enabled(props),
                _has_laps_enabled(props),
                is_domain_controller(G, n),
                _prop_raw_ci(props, ["operatingsystem", "OperatingSystem"]) or "",
            ])
        elif typ == "group":
            member_count = sum(
                1
                for u, _, ed in G.in_edges(n, data=True)
                if (ed.get("label") or "").lower() in ("memberof", "member")
            )
            group_rows.append([
                name,
                get_bool_prop_ci(props, ["highvalue", "HighValue"]),
                get_bool_prop_ci(props, ["admincount", "adminCount"]),
                member_count,
            ])
    datasets["users.csv"] = (
        ["Name", "Enabled", "AdminCount", "HasSPN", "DontReqPreauth", "PwdNeverExpires", "PwdNotRequired"],
        sorted(user_rows, key=lambda r: str(r[0]).lower()),
    )
    datasets["computers.csv"] = (
        ["Name", "Enabled", "HasLAPS", "IsDC", "OperatingSystem"],
        sorted(comp_rows, key=lambda r: str(r[0]).lower()),
    )
    datasets["groups.csv"] = (
        ["Name", "HighValue", "AdminCount", "InboundMemberEdges"],
        sorted(group_rows, key=lambda r: str(r[0]).lower()),
    )

    # Credential hygiene CSVs
    kerb_rows, asrep_rows, pne_rows = [], [], []
    for n, d in G.nodes(data=True):
        if d.get("is_azure") or str(d.get("type") or "").lower() != "user":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        props = d.get("props") or {}
        if not _node_enabled(props):
            continue
        name = d.get("name") or n
        if name.upper().startswith("KRBTGT"):
            continue
        if _user_has_spn(props) and not get_bool_prop_ci(props, ["sensitive", "Sensitive"]):
            kerb_rows.append([name, format_privilege_context_tags(d).strip()])
        if get_bool_prop_ci(props, ["dontreqpreauth", "dontReqPreauth"]):
            asrep_rows.append([name, format_privilege_context_tags(d).strip()])
        pne = get_bool_prop_ci(props, ["passwordneverexpires", "pwdneverexpires"])
        if not pne:
            uac = _prop_raw_ci(props, ["useraccountcontrol", "UserAccountControl"])
            try:
                pne = bool(int(uac) & 0x10000)
            except (TypeError, ValueError):
                pass
        if pne:
            pne_rows.append([name])
    datasets["kerberoastable.csv"] = (["Name", "Tags"], kerb_rows)
    datasets["asrep_roastable.csv"] = (["Name", "Tags"], asrep_rows)
    datasets["password_never_expires.csv"] = (["Name"], pne_rows)

    # LAPS not enabled
    laps_missing = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure") or str(d.get("type") or "").lower() != "computer":
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if not _has_laps_enabled(d.get("props") or {}):
            laps_missing.append([d.get("name") or n])
    datasets["laps_not_enabled.csv"] = (["Computer"], laps_missing)

    # Local admins (users) — AdminTo / LocalAdmin edges from user -> computer
    la_rows = []
    for u, v, ed in G.edges(data=True):
        label = (ed.get("label") or "").lower()
        if label not in ("adminto", "localadmin"):
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if str(vd.get("type") or "").lower() != "computer":
            continue
        if str(ud.get("type") or "").lower() not in ("user", "group"):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        la_rows.append([
            ud.get("name") or u,
            ud.get("type"),
            ed.get("label") or label,
            vd.get("name") or v,
        ])
    datasets["local_admins_users.csv"] = (
        ["Principal", "PrincipalType", "Right", "Computer"],
        sorted(la_rows, key=lambda r: (str(r[0]).lower(), str(r[3]).lower())),
    )

    # User sessions — HasSession computer -> user (BloodHound direction)
    sess_rows = []
    for u, v, ed in G.edges(data=True):
        if (ed.get("label") or "").lower() != "hassession":
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        # Normalize to Computer, User
        if str(ud.get("type") or "").lower() == "computer":
            comp, user = ud, vd
        elif str(vd.get("type") or "").lower() == "computer":
            comp, user = vd, ud
        else:
            continue
        if domain_filter and not (
            _domain_matches(comp, domain_filter) or _domain_matches(user, domain_filter)
        ):
            continue
        sess_rows.append([comp.get("name") or "", user.get("name") or ""])
    datasets["user_sessions.csv"] = (
        ["Computer", "User"],
        sorted(sess_rows, key=lambda r: (str(r[0]).lower(), str(r[1]).lower())),
    )

    # Over-privileged broad principals (PlumHound Everyone / Auth Users / Domain Users)
    OVERPRIV_PRINCIPAL_NEEDLES = (
        ("everyone", "relationships_everyone.csv"),
        ("authenticated users", "relationships_authenticated_users.csv"),
        ("pre-windows 2000", "relationships_pre_windows_2000.csv"),
        ("domain users", "relationships_domain_users.csv"),
        ("domain computers", "relationships_domain_computers.csv"),
        ("users@", "relationships_users_group.csv"),
        ("guests@", "relationships_guests.csv"),
    )
    MEMBERSHIP_LABELS = frozenset({"memberof", "member", "member_of", "contains", "gplink", "linkedto"})
    over_all: List[List[Any]] = []
    per_file_rows: Dict[str, List[List[Any]]] = {fn: [] for _, fn in OVERPRIV_PRINCIPAL_NEEDLES}
    for u, v, ed in G.edges(data=True):
        label = ed.get("label") or ""
        label_l = label.lower()
        if label_l in MEMBERSHIP_LABELS:
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        src_name = ud.get("name") or str(u)
        src_l = src_name.lower()
        dst_name = vd.get("name") or str(v)
        matched_file = None
        for needle, fname in OVERPRIV_PRINCIPAL_NEEDLES:
            if needle in src_l:
                matched_file = fname
                break
        if not matched_file:
            continue
        row = [src_name, label, dst_name, vd.get("type") or ""]
        per_file_rows[matched_file].append(row)
        over_all.append(row + [matched_file])
    rel_headers = ["Principal", "Relationship", "Target", "TargetType"]
    for _, fname in OVERPRIV_PRINCIPAL_NEEDLES:
        rows = sorted(per_file_rows[fname], key=lambda r: (str(r[0]).lower(), str(r[2]).lower(), str(r[1]).lower()))
        datasets[fname] = (rel_headers, rows)
    datasets["overprivileged_relationships.csv"] = (
        ["Principal", "Relationship", "Target", "TargetType", "SourceFile"],
        sorted(over_all, key=lambda r: (str(r[0]).lower(), str(r[2]).lower())),
    )

    # Computer AdminTo Computer (lateral movement via machine accounts)
    c2c_rows: List[List[Any]] = []
    for u, v, ed in G.edges(data=True):
        label = (ed.get("label") or "").lower()
        if label not in ("adminto", "localadmin"):
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        if str(ud.get("type") or "").lower() != "computer":
            continue
        if str(vd.get("type") or "").lower() != "computer":
            continue
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        c2c_rows.append([
            ud.get("name") or u,
            ed.get("label") or "AdminTo",
            vd.get("name") or v,
        ])
    datasets["computer_adminto_computer.csv"] = (
        ["SourceComputer", "Right", "TargetComputer"],
        sorted(c2c_rows, key=lambda r: (str(r[0]).lower(), str(r[2]).lower())),
    )

    # Bulk AdminTo host lists (principals with outbound AdminTo counts)
    bulk_map: Dict[str, List[str]] = defaultdict(list)
    bulk_type: Dict[str, str] = {}
    for u, v, ed in G.edges(data=True):
        if (ed.get("label") or "").lower() not in ("adminto", "localadmin"):
            continue
        ud, vd = G.nodes.get(u) or {}, G.nodes.get(v) or {}
        if str(vd.get("type") or "").lower() != "computer":
            continue
        if ud.get("is_azure") or vd.get("is_azure"):
            continue
        if domain_filter and not (
            _domain_matches(ud, domain_filter) or _domain_matches(vd, domain_filter)
        ):
            continue
        src = ud.get("name") or str(u)
        bulk_map[src].append(vd.get("name") or str(v))
        bulk_type[src] = str(ud.get("type") or "")
    bulk_rows = []
    for src, hosts in bulk_map.items():
        hosts_u = sorted(set(hosts), key=str.lower)
        bulk_rows.append([
            src,
            bulk_type.get(src, ""),
            len(hosts_u),
            "; ".join(hosts_u[:50]) + (f" (+{len(hosts_u) - 50})" if len(hosts_u) > 50 else ""),
        ])
    bulk_rows.sort(key=lambda r: (-int(r[2]), str(r[0]).lower()))
    datasets["bulk_adminto_hosts.csv"] = (
        ["Principal", "PrincipalType", "HostCount", "Hosts"],
        bulk_rows,
    )

    # Dual: privileged (DA/EA nested) AND has AdminTo/local admin (tiering violation)
    dual_rows: List[List[Any]] = []
    for n, d in G.nodes(data=True):
        if d.get("is_azure"):
            continue
        if not _domain_matches(d, domain_filter):
            continue
        if str(d.get("type") or "").lower() not in ("user", "computer"):
            continue
        is_priv, groups = is_member_of_privileged_group(G, n)
        if not is_priv:
            continue
        admin_targets = []
        for _, v, ed in G.out_edges(n, data=True):
            if (ed.get("label") or "").lower() not in ("adminto", "localadmin"):
                continue
            vd = G.nodes.get(v) or {}
            if str(vd.get("type") or "").lower() == "computer":
                admin_targets.append(vd.get("name") or str(v))
        if not admin_targets:
            continue
        dual_rows.append([
            d.get("name") or n,
            d.get("type"),
            "; ".join(groups[:5]),
            len(admin_targets),
            "; ".join(sorted(set(admin_targets), key=lambda s: str(s).lower())[:30]),
        ])
    datasets["dual_privileged_and_local_admin.csv"] = (
        ["Principal", "Type", "PrivGroups", "AdminToCount", "AdminToHosts"],
        sorted(dual_rows, key=lambda r: (-int(r[3]), str(r[0]).lower())),
    )

    return datasets


def export_csv_pack(G, export_dir: str, domain_filter=None) -> List[str]:
    """
    PlumHound-style multi-CSV report pack: one CSV per inventory task + index.csv.
    """
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    datasets = collect_csv_pack_datasets(G, domain_filter)
    written: List[str] = []
    index_rows: List[List[Any]] = []
    for filename, (headers, rows) in sorted(datasets.items()):
        path = os.path.join(export_dir, filename)
        write_csv_file(path, headers, rows)
        written.append(path)
        index_rows.append([filename, len(rows), ", ".join(headers)])
    index_path = os.path.join(export_dir, "index.csv")
    write_csv_file(index_path, ["File", "RowCount", "Columns"], index_rows)
    written.append(index_path)
    readme = os.path.join(export_dir, "README.txt")
    with open(readme, "w", encoding="utf-8") as f:
        f.write(
            f"BloodBash PlumHound-style CSV pack v{__version__} ({__org__})\n"
            f"Generated: {datetime.now(timezone.utc).isoformat()}\n"
            f"Files: {len(datasets)} datasets + index.csv\n"
            f"Use index.csv as a report index (similar to PlumHound REPORT-INDEX).\n"
        )
    written.append(readme)
    console.print(
        f"[green]CSV pack written:[/green] {export_dir} "
        f"({len(datasets)} datasets, {len(written)} files)"
    )
    logger.info("CSV pack written to %s (%d files)", export_dir, len(written))
    return written


# ────────────────────────────────────────────────
# Export
# ────────────────────────────────────────────────
def build_export_report(G, domain_filter=None):
    """Structured report shared by all --export formats (md/json/html/csv/yaml)."""
    high_value = [
        {"name": name, "type": typ}
        for _, name, typ in get_high_value_targets(G, domain_filter)
    ]
    collapsed = collapse_findings(global_findings)
    findings = [
        {"score": score, "category": cat, "details": det}
        for score, cat, det in collapsed
    ]
    # Pre-collapse rows: the console tells users to use --export json for these,
    # so the export must actually carry them.
    raw_findings = [
        {"score": score, "category": cat, "details": det}
        for score, cat, det in sorted(global_findings, key=lambda x: x[0], reverse=True)
    ]
    return {
        "tool": "BloodBash",
        "version": __version__,
        "organization": __org__,
        "organization_url": __org_url__,
        "project_url": __project_url__,
        "nodes": G.number_of_nodes(),
        "edges": G.number_of_edges(),
        "high_value": high_value,
        "findings": findings,
        "findings_raw": raw_findings,
        "findings_raw_count": len(global_findings),
        "findings_collapsed_count": len(collapsed),
    }

def export_results(G, output_prefix="bloodbash", format_type="md", domain_filter=None):
    if format_type == "sarif":
        return export_sarif(G, f"{output_prefix}.sarif", domain_filter=domain_filter)
    report = build_export_report(G, domain_filter)
    if format_type == "md":
        path = f"{output_prefix}.md"
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# BloodBash Report\n\n")
            f.write(f"**{__org__}** open source · BloodBash v{__version__}  \n")
            f.write(f"{__org_url__}  \n")
            f.write(f"{__project_url__}\n\n")
            f.write(f"Nodes: {report['nodes']}  \nEdges: {report['edges']}\n\n")

            f.write("## High-Value Targets\n")
            if report["high_value"]:
                for hv in report["high_value"]:
                    f.write(f"- {hv['name']} ({hv['type']})\n")
            else:
                f.write("- (none)\n")
            f.write("\n## Prioritized Findings\n")
            if report["findings"]:
                for finding in report["findings"]:
                    f.write(
                        f"- **[{finding['score']}] {finding['category']}**: {finding['details']}\n"
                    )
            else:
                f.write("- (none)\n")
        console.print(f"[green]Exported Markdown:[/green] {path}")
    elif format_type == "json":
        path = f"{output_prefix}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        console.print(f"[green]Exported JSON:[/green] {path}")
    elif format_type == "html":
        path = f"{output_prefix}.html"
        f_rows = [[f["score"], f["category"], f["details"]] for f in report["findings"]]
        hv_rows = [[h["name"], h["type"]] for h in report["high_value"]]
        body = (
            f"<p class='meta'>Nodes: {report['nodes']} | Edges: {report['edges']}</p>"
            "<h2>High-Value Targets</h2>"
            + _html_table(["Name", "Type"], hv_rows)
            + "<h2>Prioritized Findings</h2>"
            + _html_table(["Severity", "Category", "Details"], f_rows)
        )
        html = render_html_page("BloodBash Report", body)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        console.print(f"[green]Exported HTML:[/green] {path}")
    elif format_type == "csv":
        # General findings report (not LocalAdmin-only sessions stub)
        path = f"{output_prefix}.csv"
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Severity", "Category", "Details"])
            for finding in report["findings"]:
                writer.writerow([finding["score"], finding["category"], finding["details"]])
        console.print(f"[green]Exported CSV:[/green] {path}")
    elif format_type == "yaml":
        path = f"{output_prefix}.yaml"
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(report, f, default_flow_style=False)
        console.print(f"[green]Exported YAML:[/green] {path}")

def export_bloodhound_compatible(G, output_prefix="bloodbash_bh"):
    path = f"{output_prefix}.json"
    nodes_list = []
    for oid, data in G.nodes(data=True):
        nodes_list.append({"objectid": oid, "name": data.get('name'), "type": data.get('type'), "properties": data.get('props', {}), "is_azure": data.get('is_azure', False)})
    rels_list = []
    for u, v, data in G.edges(data=True):
        rels_list.append({"start": u, "end": v, "type": data.get('label')})
    bh_data = {
        "meta": {
            "version": __version__,
            "generator": "BloodBash",
            "organization": __org__,
            "organization_url": __org_url__,
            "project_url": __project_url__,
        },
        "nodes": nodes_list,
        "relationships": rels_list,
    }

    with open(path, "w", encoding="utf-8") as f:
        json.dump(bh_data, f, indent=2)
    console.print(f"[green]Exported BloodHound-compatible JSON:[/green] {path}")

def _watch_signature(paths: Sequence[str]) -> str:
    """Fingerprint of collector inputs used to detect new/changed collections."""
    try:
        return compute_collection_fingerprint(paths)
    except OSError:
        return ""


def _watch_argv(argv: Sequence[str]) -> List[str]:
    """Child argv for --watch runs: drop the watch flags to avoid recursion."""
    out: List[str] = []
    skip_next = False
    for i, token in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        if token == "--watch":
            # --watch takes an optional value; next token is a value only if not a flag
            if i + 1 < len(argv) and not str(argv[i + 1]).startswith("-"):
                skip_next = True
            continue
        if token in ("--watch-interval",):
            skip_next = True
            continue
        if token.startswith("--watch-interval="):
            continue
        out.append(token)
    return out


def run_watch_mode(
    paths: Sequence[str],
    *,
    interval: float = 5.0,
    run_once=None,
    max_cycles: Optional[int] = None,
    sleep_fn=None,
) -> int:
    """
    Poll collector inputs and re-run analysis when they change.

    ``run_once`` is injected for testability; production passes the analysis
    entry point. Returns the number of completed cycles.
    """
    sleep_fn = sleep_fn or time.sleep
    last = _watch_signature(paths)
    cycles = 0
    polls = 0
    console.print(
        f"[cyan]Watching[/cyan] {', '.join(str(p) for p in paths)} "
        f"every {interval:g}s (Ctrl-C to stop)"
    )
    if run_once is not None:
        run_once()
        cycles += 1
    # max_cycles bounds the number of analysis runs; polls bound the wait so an
    # unchanged collection cannot loop forever in non-interactive callers.
    max_polls = None if max_cycles is None else max(max_cycles * 10, 50)
    while max_cycles is None or cycles < max_cycles:
        if max_polls is not None and polls >= max_polls:
            break
        polls += 1
        sleep_fn(interval)
        current = _watch_signature(paths)
        if current and current != last:
            last = current
            console.print("[green]Collection changed[/green]: re-running analysis")
            if run_once is not None:
                run_once()
            cycles += 1
    return cycles


# ────────────────────────────────────────────────
# Suppressions, baselines, SARIF, gates, explain
# ────────────────────────────────────────────────
class SuppressionSet:
    """
    Deterministic allowlist of accepted findings.

    Each entry may filter by ``category`` (exact), ``contains`` (substring in
    details), and ``expires`` (ISO date; expired entries stop applying).
    """

    def __init__(self, entries: Optional[Sequence[dict]] = None, source: str = ""):
        self.entries = [e for e in (entries or []) if isinstance(e, dict)]
        self.source = source
        self._today = date.today()

    def __len__(self) -> int:
        return len(self.entries)

    def _active(self, entry: dict) -> bool:
        raw = entry.get("expires") or entry.get("expiry")
        if not raw:
            return True
        try:
            if isinstance(raw, str):
                exp = date.fromisoformat(raw.strip()[:10])
            else:
                exp = raw
            return exp >= self._today
        except (ValueError, TypeError):
            # Unparseable expiry must not silently disable a suppression
            return False

    def is_suppressed(self, category: str, details: str) -> bool:
        cat = (category or "").strip().lower()
        det = (details or "").lower()
        for entry in self.entries:
            if not self._active(entry):
                continue
            entry_cat = str(entry.get("category") or entry.get("rule") or "").strip().lower()
            needle = str(entry.get("contains") or entry.get("match") or "").strip().lower()
            if entry_cat and entry_cat != cat:
                continue
            if needle and needle not in det:
                continue
            if entry_cat or needle:
                return True
        return False

    @classmethod
    def from_baseline(cls, path: str) -> "SuppressionSet":
        """Treat every finding in a previous report as accepted."""
        report = _load_baseline_report(path)
        entries = [
            {"category": f.get("category"), "contains": f.get("details")}
            for f in report.get("findings_raw") or report.get("findings") or []
            if isinstance(f, dict)
        ]
        return cls(entries=entries, source=path)


def load_suppressions(path: Optional[str]) -> SuppressionSet:
    """Load a YAML suppression file: ``suppressions: [{category, contains, expires}]``."""
    if not path:
        return SuppressionSet()
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"Suppression file not found: {path}")
    with open(p, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = data.get("suppressions") or data.get("entries") or []
    else:
        entries = []
    if not isinstance(entries, list):
        raise ValueError("suppressions must be a list of mapping entries")
    return SuppressionSet(entries=entries, source=str(p))


def apply_suppressions(
    findings: Optional[Sequence[Tuple[int, str, str]]] = None,
    suppressions: Optional[SuppressionSet] = None,
) -> List[Tuple[int, str, str]]:
    src = list(findings if findings is not None else global_findings)
    if not suppressions or not len(suppressions):
        return src
    return [f for f in src if not suppressions.is_suppressed(f[1], f[2])]


def _load_baseline_report(path: str) -> dict:
    p = Path(path).expanduser()
    if not p.is_file():
        raise OSError(f"Baseline report not found: {path}")
    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Baseline is not a BloodBash JSON report: {path}")
    return data


def _finding_key(finding: dict) -> Tuple[str, str]:
    return (str(finding.get("category") or ""), str(finding.get("details") or ""))


def diff_findings_against_baseline(
    baseline_path: str,
    findings: Optional[Sequence[Tuple[int, str, str]]] = None,
) -> dict:
    """Compare current findings with a previous JSON report."""
    report = _load_baseline_report(baseline_path)
    baseline_rows = report.get("findings_raw") or report.get("findings") or []
    baseline = {}
    for row in baseline_rows:
        if isinstance(row, dict):
            baseline[_finding_key(row)] = row
    current = {}
    for score, cat, det in (findings if findings is not None else global_findings):
        current[(cat, det)] = {"score": score, "category": cat, "details": det}

    new = [current[k] for k in current.keys() - baseline.keys()]
    resolved = [baseline[k] for k in baseline.keys() - current.keys()]
    new.sort(key=lambda f: -int(f.get("score") or 0))
    resolved.sort(key=lambda f: -int(f.get("score") or 0))
    return {
        "baseline": str(baseline_path),
        "new": new,
        "resolved": resolved,
        "unchanged": bool(current.keys() & baseline.keys()),
        "new_count": len(new),
        "resolved_count": len(resolved),
    }


def print_baseline_diff(diff: dict, limit: int = 20) -> None:
    console.rule("[bold magenta]Baseline diff (new vs previous report)[/bold magenta]")
    console.print(f"[dim]Baseline: {diff.get('baseline')}[/dim]")
    new = diff.get("new") or []
    resolved = diff.get("resolved") or []
    console.print(
        f"  [red]{len(new)} new[/red] · [green]{len(resolved)} resolved[/green]"
    )
    for row in new[:limit]:
        console.print(
            f"  [red]+[/red] [{row.get('score')}] {row.get('category')}: {row.get('details')}"
        )
    for row in resolved[:limit]:
        console.print(
            f"  [green]-[/green] [{row.get('score')}] {row.get('category')}: {row.get('details')}"
        )


def evaluate_findings_gate(
    threshold: Optional[int],
    findings: Optional[Sequence[Tuple[int, str, str]]] = None,
    suppressions: Optional[SuppressionSet] = None,
) -> int:
    """Exit code for ``--fail-on-severity``: 2 when a finding meets the threshold."""
    if threshold is None:
        return 0
    rows = apply_suppressions(findings, suppressions)
    try:
        limit = int(threshold)
    except (TypeError, ValueError):
        return 0
    for score, _cat, _det in rows:
        if int(score) >= limit:
            return 2
    return 0


def export_sarif(
    G,
    path: str,
    findings: Optional[Sequence[Tuple[int, str, str]]] = None,
    suppressions: Optional[SuppressionSet] = None,
    domain_filter=None,
    artifact_uri: str = "bloodbash://collection",
) -> str:
    """Write SARIF 2.1.0 with ATT&CK taxa for code scanning / DefectDojo."""
    rows = list(findings if findings is not None else global_findings)
    rows.sort(key=lambda x: -int(x[0]))
    rules: Dict[str, dict] = {}
    results: List[dict] = []
    for score, cat, det in rows:
        rule_id = f"BloodBash/{cat}"
        if rule_id not in rules:
            attack = attack_techniques_for(cat)
            rule = {
                "id": rule_id,
                "name": cat.replace(" ", ""),
                "shortDescription": {"text": cat},
                "properties": {
                    "tags": ["security", "active-directory"] + [t["id"] for t in attack],
                    "security-severity": str(score),
                },
            }
            if attack:
                rule["relationships"] = [
                    {
                        "target": {
                            "id": t["id"],
                            "toolComponent": {"name": "ATT&CK"},
                        }
                    }
                    for t in attack
                ]
            rules[rule_id] = rule
        suppressed = bool(suppressions and suppressions.is_suppressed(cat, det))
        result = {
            "ruleId": rule_id,
            "level": sarif_level_for(score),
            "message": {"text": str(det)},
            "properties": {
                "severityScore": int(score),
                "attack": [t["id"] for t in attack_techniques_for(cat)],
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{"name": str(det)[:120]}],
                }
            ],
        }
        if suppressed:
            result["suppressions"] = [
                {"kind": "external", "justification": "listed in suppression file"}
            ]
        results.append(result)

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "BloodBash",
                "version": __version__,
                "informationUri": __project_url__,
                "organization": __org__,
                "rules": sorted(rules.values(), key=lambda r: r["id"]),
            }
        },
        "columnKind": "utf16CodeUnits",
        "results": results,
    }
    taxa = _attack_taxonomy()
    if taxa:
        run["taxonomies"] = [
            {
                "name": "ATT&CK",
                "organization": "MITRE",
                "informationUri": "https://attack.mitre.org/",
                "taxa": [
                    {"id": tid, "name": info["name"], "shortDescription": {"text": info["name"]}}
                    for tid, info in sorted(taxa.items())
                ],
            }
        ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    console.print(f"[green]Exported SARIF:[/green] {path} ({len(results)} result(s))")
    return path


def explain_finding(identifier: str, G=None) -> None:
    """
    Explain one finding by index (as printed) or by category.

    Shows contributing rows, ATT&CK mapping, and the matching graph edges so a
    reviewer can confirm the rule fired for the right reason.
    """
    rows = collapse_findings(global_findings)
    ident = (identifier or "").strip()
    matched: List[Tuple[int, str, str]] = []
    if ident.isdigit():
        idx = int(ident)
        if 1 <= idx <= len(rows):
            matched = [rows[idx - 1]]
    if not matched:
        low = ident.lower()
        matched = [r for r in rows if r[1].lower() == low]
        if not matched:
            matched = [r for r in rows if low and low in r[2].lower()]
    if not matched:
        console.print(f"[yellow]No finding matches {identifier!r}[/yellow]")
        return
    cat = matched[0][1]
    all_rows = [f for f in global_findings if f[1] == cat]
    console.rule(f"[bold magenta]Explain: {cat}[/bold magenta]")
    console.print(f"  Rows: [red]{len(all_rows)}[/red] (raw, pre-collapse)")
    for tech in attack_techniques_for(cat):
        console.print(f"  ATT&CK: [magenta]{tech['id']}[/magenta] {tech['name']}")
    for score, _c, det in all_rows[:10]:
        console.print(f"  • [{score}] {det}")
    if len(all_rows) > 10:
        console.print(f"  [dim]... and {len(all_rows) - 10} more[/dim]")
    if G is not None and len(G):
        samples = [r[2] for r in all_rows[:3]]
        names = set()
        for det in samples:
            for node, d in G.nodes(data=True):
                node_name = d.get("name") or ""
                if node_name and node_name in det:
                    names.add(node)
        if names:
            console.print("[dim]Edges touching the first examples:[/dim]")
            shown = 0
            for node in sorted(names):
                for u, v, ed in G.out_edges(node, data=True):
                    console.print(
                        f"  {G.nodes[u].get('name', u)} --[{(ed or {}).get('label')}]--> "
                        f"{G.nodes[v].get('name', v)}"
                    )
                    shown += 1
                    if shown >= 15:
                        break
                if shown >= 15:
                    break


def export_graphml(G, path: str, domain_filter=None) -> str:
    """Export the graph for Gephi/yEd; list/dict props are JSON-encoded."""
    H = nx.MultiDiGraph()
    keep = set()
    for n, d in G.nodes(data=True):
        if not _domain_matches(d, domain_filter):
            continue
        keep.add(n)
        props = d.get("props") or {}
        H.add_node(
            n,
            name=str(d.get("name") or n),
            type=str(d.get("type") or "Unknown"),
            is_azure=bool(d.get("is_azure")),
            props=json.dumps(props, default=str) if isinstance(props, dict) else str(props),
        )
    for u, v, d in G.edges(data=True):
        if u in keep and v in keep:
            H.add_edge(u, v, label=str((d or {}).get("label") or ""))
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    nx.write_graphml(H, path)
    console.print(f"[green]Exported GraphML:[/green] {path}")
    return path


TICKET_REMEDIATION = {
    "DCSync": "Remove DS-Replication-Get-Changes / -All from non-tier-0 principals.",
    "Kerberoastable": "Move service accounts to gMSAs, rotate passwords, enforce 25+ chars.",
    "AS-REP Roastable": "Require Kerberos pre-authentication on affected accounts.",
    "ESC1-ESC8": "Remove EnrolleeSuppliesSubject / dangerous ACLs; enforce manager approval.",
    "Shadow Credentials": "Remove AddKeyCredentialLink rights outside Key Admins.",
    "RBCD": "Clear msDS-AllowedToActOnBehalfOfOtherIdentity on affected computers.",
    "Can Configure RBCD": "Remove WriteAccountRestrictions/GenericAll on computer objects.",
    "GPO Abuse": "Restrict GPO write rights to tier-0 change control groups.",
    "Trust Abuse": "Enable SID filtering; review forest trust design.",
    "LAPS": "Enable LAPS on all computers; restrict ReadLAPSPassword to helpdesk.",
    "LAPS Readers": "Narrow ReadLAPSPassword to a single tiered admin group.",
    "Azure Privileged Roles": "Remove standing Global Admin; require PIM eligibility.",
    "Azure App Secrets": "Move to workload identity federation; limit credential owners.",
    "Azure MFA Bypass": "Enforce MFA via conditional access for affected users.",
}


def export_tickets(G, export_dir: str, min_score: int = 8) -> List[str]:
    """One Markdown ticket per finding at or above ``min_score``."""
    export_dir = os.path.abspath(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    written: List[str] = []
    rows = sorted(collapse_findings(global_findings), key=lambda x: -int(x[0]))
    used = set()
    for score, cat, det in rows:
        if int(score) < int(min_score):
            continue
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{cat}-{det}"[:80]).strip("-._") or "finding"
        if slug in used:
            continue
        used.add(slug)
        path = os.path.join(export_dir, f"{slug}.md")
        techniques = attack_techniques_for(cat)
        lines = [
            f"# [{score}] {cat}",
            "",
            f"**Severity:** {score}",
            f"**ATT&CK:** " + (", ".join(f"{t['id']} ({t['name']})" for t in techniques) or "n/a"),
            "",
            "## Detail",
            "",
            det,
            "",
            "## Remediation",
            "",
            TICKET_REMEDIATION.get(cat, "Review the affected object and remove the unnecessary right."),
            "",
            f"_Generated by BloodBash v{__version__} ({__org__})._",
            "",
        ]
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        written.append(path)
    console.print(f"[green]Exported tickets:[/green] {export_dir} ({len(written)} file(s))")
    return written


def default_snapshot_dir() -> Path:
    return default_graph_cache_dir() / "snapshots"


def save_findings_snapshot(G, cache_dir: Optional[str] = None, label: str = "") -> str:
    """Store a compact, timestamped findings snapshot for trend comparison."""
    base = Path(cache_dir).expanduser() if cache_dir else default_snapshot_dir()
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = re.sub(r"[^A-Za-z0-9._-]+", "-", label or "run").strip("-") or "run"
    path = base / f"{stamp}-{safe_label}.json"
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "label": label,
        "version": __version__,
        "nodes": G.number_of_nodes() if G is not None else 0,
        "edges": G.number_of_edges() if G is not None else 0,
        "findings": [
            {"score": s, "category": c, "details": d}
            for s, c, d in sorted(global_findings, key=lambda x: -int(x[0]))
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    console.print(f"[green]Findings snapshot:[/green] {path}")
    return str(path)


def list_snapshots(cache_dir: Optional[str] = None) -> List[dict]:
    base = Path(cache_dir).expanduser() if cache_dir else default_snapshot_dir()
    if not base.is_dir():
        return []
    out = []
    for p in sorted(base.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append(
            {
                "path": str(p),
                "label": data.get("label") or "",
                "created_at": data.get("created_at") or "",
                "findings": len(data.get("findings") or []),
            }
        )
    return out


def compare_latest_two_snapshots(cache_dir: Optional[str] = None) -> Optional[dict]:
    snaps = list_snapshots(cache_dir)
    if len(snaps) < 2:
        return None
    prev, cur = snaps[-2], snaps[-1]
    try:
        old = json.loads(Path(prev["path"]).read_text(encoding="utf-8"))
        new = json.loads(Path(cur["path"]).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    old_keys = {(f.get("category"), f.get("details")) for f in old.get("findings") or []}
    new_keys = {(f.get("category"), f.get("details")) for f in new.get("findings") or []}
    return {
        "previous": prev,
        "current": cur,
        "new": sorted(new_keys - old_keys),
        "resolved": sorted(old_keys - new_keys),
    }


# ────────────────────────────────────────────────
# Plugin detectors
# ────────────────────────────────────────────────
PLUGIN_DETECTOR_TEMPLATE = '''"""BloodBash plugin detector.

Each module exposes ``run(G, add_finding)``. Add findings with:
    add_finding("My Category", "detail text", score=7)
"""
'''


def load_plugin_detectors(directory: Optional[str]) -> List[dict]:
    """Load ``*.py`` detectors exposing ``run(G, add_finding)`` from a directory."""
    if not directory:
        return []
    base = Path(directory).expanduser()
    if not base.is_dir():
        raise FileNotFoundError(f"Plugin directory not found: {directory}")
    loaded: List[dict] = []
    for path in sorted(base.glob("*.py")):
        if path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"bloodbash_plugin_{path.stem}", path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:  # plugin code is untrusted input
            console.print(f"[yellow]Skipping plugin {path.name}: {exc}[/yellow]")
            continue
        run_fn = getattr(module, "run", None)
        if not callable(run_fn):
            console.print(f"[yellow]Skipping plugin {path.name}: no run(G, add_finding)[/yellow]")
            continue
        loaded.append({"name": path.stem, "path": str(path), "run": run_fn})
    return loaded


def run_plugin_detectors(detectors: Sequence[dict], G) -> int:
    """Run plugin detectors, isolating failures so one plugin cannot abort a run."""
    total = 0
    for det in detectors:
        try:
            result = det["run"](G, add_finding)
            if isinstance(result, int):
                total += result
        except Exception as exc:
            console.print(f"[yellow]Plugin {det.get('name')} failed: {exc}[/yellow]")
    if detectors:
        console.print(
            f"[green]Plugins:[/green] ran {len(detectors)} detector(s), "
            f"{total} finding(s) reported"
        )
    return total


def _dot_escape(value: Any) -> str:
    """Escape a Graphviz quoted-string body (backslash, quotes, newlines)."""
    text = str(value if value is not None else "")
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\r", "\\n")
    )


def export_to_dot(G, dot_path, domain_filter=None):
    with open(dot_path, "w", encoding="utf-8") as f:
        f.write("digraph BloodBash {\n  rankdir=LR;\n  node [shape=box];\n")
        for n, d in G.nodes(data=True):
            if not _domain_matches(d, domain_filter):
                continue
            name = d.get("name") or str(n)
            typ = d.get("type") or "Unknown"
            color = "red" if any(k in name.lower() for k in ['admin', 'krbtgt', 'ca', 'template', 'global admin']) else "blue"
            f.write(
                f'  "{_dot_escape(n)}" [label="{_dot_escape(name)}\\n{_dot_escape(typ)}", color={color}];\n'
            )
        for u, v, d in G.edges(data=True):
            if domain_filter and not (_domain_matches(G.nodes[u], domain_filter) or _domain_matches(G.nodes[v], domain_filter)):
                continue
            label = _dot_escape(d.get("label", "?"))
            f.write(f'  "{_dot_escape(u)}" -> "{_dot_escape(v)}" [label="{label}"];\n')
        f.write("}\n")
    console.print(f"[green]Exported Graphviz DOT:[/green] {dot_path}")
    console.print(f"[dim]Render with: dot -Tpng {dot_path} -o graph.png[/dim]")

# ────────────────────────────────────────────────
# Structured CLI help (Rich tables)
# ────────────────────────────────────────────────
HELP_TABLE_SECTIONS = [
    (
        "Input",
        [
            ("directory", "SharpHound / AzureHound JSON directory or .zip", "positional; default: ."),
        ],
    ),
    (
        "Run mode",
        [
            ("--quick-wins", "High-signal day-0 triage (also the default)", "DCSync, ADCS, roast, RBCD, LAPS, paths…"),
            ("--all", "Full attack analysis (AD+Azure)", "auto --fast on large graphs; inventory via --inventory"),
            ("--profile FILE|name", "YAML analysis profile", "quick, quick-wins, adcs-heavy, hygiene, or path"),
            ("--wizard", "Interactive mode picker", "first-run friendly"),
            ("--fast", "Limit heavy pathfinding", "top DA/EA-style targets only"),
            ("--verbose", "Print verbose graph summary", ""),
            ("--debug", "Verbose parse/build logging", "troubleshooting"),
            ("--all-findings", "End with a full findings table (every row)", "always prints, even if empty"),
            ("--tasks FILE…", "Run PlumHound-style .tasks list(s)", "query subset, no Neo4j"),
            ("-h, --help", "Short help: start here + cheat sheet", ""),
            ("--help-advanced", "Full flag tables + all examples", ""),
        ],
    ),
    (
        "AD privilege & abuse checks",
        [
            ("--dcsync", "GetChanges + GetChangesAll (unexpected vs nested DA/EA)", ""),
            ("--dangerous-permissions", "Dangerous ACLs on high-value objects", ""),
            ("--rbcd", "RBCD configured + who can configure AllowedToAct", ""),
            ("--gpo-abuse", "Weak / abusable GPO permissions", ""),
            ("--sid-history", "SID history abuse candidates", ""),
            ("--unconstrained-delegation", "Unconstrained delegation", "DC vs non-DC sections"),
            ("--constrained-delegation", "Constrained delegation (S4U)", ""),
            ("--sessions", "LocalAdmin / RDP / DCOM / session summary", ""),
            ("--laps", "LAPS coverage (haslaps) + ReadLAPSPassword readers", ""),
            ("--shadow-credentials", "AddKeyCredentialLink / shadow cred paths", ""),
        ],
    ),
    (
        "AD credentials",
        [
            ("--kerberoastable", "Users with SPNs (Kerberoast)", "AdminCount/OWNED/LASTLOG tags"),
            ("--as-rep-roastable", "Users with DONT_REQ_PREAUTH (AS-REP roast)", "AdminCount/OWNED/LASTLOG tags"),
            ("--privileged-roast", "Kerberoast/AS-REP users nested into DA/EA/…", "high priority"),
            ("--password-descriptions", "Passwords / secrets in descriptions", ""),
            ("--password-never-expires", "PasswordNeverExpires users", ""),
            ("--password-not-required", "PasswordNotRequired users", ""),
        ],
    ),
    (
        "ADCS & GPO content",
        [
            ("--adcs", "Certificate template ESC1–ESC8 (+ESC9/13 when present)", ""),
            ("--gpo-parsing", "GPO metadata / linked GPO signals", ""),
            ("--gpo-content-dir DIR", "Parse GPO XML (tasks, scripts, cPassword)", "SYSVOL export dir"),
        ],
    ),
    (
        "Azure / Entra",
        [
            ("--azure-privileged-roles", "Privileged directory roles", ""),
            ("--azure-app-secrets", "App / SP credential control paths", ""),
            ("--azure-mfa-bypass", "Explicit MFA disable signals", ""),
            ("--azure-guest-access", "Guest user exposure", ""),
            ("--azure-sp-abuse", "Service principal abuse rights", ""),
        ],
    ),
    (
        "Paths & remediation",
        [
            ("--shortest-paths", "Paths to high-value targets", "see --path-mode"),
            ("--path-mode short|abuse|deep", "Path discovery strategy", "abuse/deep = multi-hop lateral"),
            ("--path-depth N", "Max hop depth for path search", "default 12–16 by mode"),
            ("--path-sources N", "Max user sources per HV target", ""),
            ("--max-paths N", "Max paths printed per HV target", "default 10–15"),
            ("--deep-paths", "Multi-hop pack: deep mode + stones + path-break", "high discoverability"),
            ("--golden-path", "Jackpot path to Domain Admins (+ slot animation)", "TTY animates"),
            ("--no-animate", "Skip golden-path slot animation", "static jackpot UI"),
            ("--no-stepping-stones", "Hide intermediate choke-point ranking", ""),
            ("--busiest-paths [short|all]", "Rank principals on the most paths to HV", "default mode: short"),
            ("--busiest-paths-top N", "How many busiest principals to show", "default: 5"),
            ("--path-break", "Edges to remove to break the most paths", "remediation hints"),
            ("--path-break-top N", "How many path-break edges to show", "default: 15"),
            ("--owned a,b", "Shortest paths *to* owned principals", "inbound to foothold"),
            ("--owned-file FILE", "Line-delimited owned principal list", "merges with --owned"),
            ("--from-user / --compromise USER", "Compromise dossier for USER (outbound)", "membership, rights, HV paths"),
            ("--from-user-file FILE", "Line-delimited foothold list for dossiers", "merges with --from-user"),
            ("--from-user-export [DIR]", "Export dossier + adminto_hosts lists", "default: compromise-<user>/"),
            ("--writable-file FILE", "Import bloodyAD get writable JSON/TSV", "merge into --from-user"),
            ("--writable-all", "Show imported writes already in SharpHound", "default: new only"),
            ("--path-from SRC", "Arbitrary path sources", "use with --path-to"),
            ("--path-to DST", "Arbitrary path targets", "use with --path-from"),
            ("--indirect", "Include group-mediated paths/rights", ""),
            ("--deep-analysis", "Slow group nesting + cycle detection", ""),
        ],
    ),
    (
        "Inventory",
        [
            ("--inventory", "Structural + password-age + stale + privilege", "ops inventory pack"),
            ("--password-age", "Password age bucket inventory", "<1d … >20y ladders"),
            ("--stale-accounts", "Inactive / never-active account inventory", ""),
            ("--privilege-inventory", "Privileged group membership tables", ""),
            ("--owned-inventory", "AdminTo / MemberOf for --owned principals", "requires --owned / --owned-file"),
        ],
    ),
    (
        "Export & deliverables",
        [
            ("--export [fmt]", "Write findings report", "md|json|html|csv|yaml|sarif (default md)"),
            ("--fail-on-severity N", "Exit 2 when any finding scores >= N", "CI gate"),
            ("--baseline REPORT.json", "Diff vs a previous --export json report", "new vs resolved"),
            ("--suppress FILE", "YAML suppressions with optional expiry", "category / contains"),
            ("--explain ID|CATEGORY", "Show why a finding fired", "rows, ATT&CK, edges"),
            ("--tickets DIR", "Markdown ticket per high finding", "--ticket-min-score"),
            ("--graphml FILE", "GraphML export for Gephi / yEd", ""),
            ("--snapshot / --trend", "Save snapshots and compare the last two", ""),
            ("--plugins-dir DIR", "Load plugin detectors run(G, add_finding)", ""),
            ("--watch [DIR]", "Re-run when collector files change", "--watch-interval N"),
            ("--export-bh", "BloodHound-compatible full graph JSON", ""),
            ("--dot [FILE]", "Graphviz DOT export", "default: bloodbash.dot"),
            ("--report-pack DIR", "Multi-page HTML suite + CSVs + index.html", ""),
            ("--csv-pack DIR", "PlumHound-style multi-CSV inventory pack", "index.csv + overpriv + AdminTo"),
            ("--tasks FILE…", "Run PlumHound-style .tasks list(s)", "--tasks-out, --tasks-format"),
            ("--tasks-out DIR", "Output directory for --tasks reports", "default: task-reports/"),
            ("--tasks-format FMT", "Override every task's output format", "CSV|HTML|HTMLCSV|STDOUT|ZIP"),
            ("--tasks-strict", "Exit 2 when any task fails", "default: report and continue"),
            ("--tasks-validate FILE…", "Parse and list tasks without running", "0 clean, 2 on errors"),
            ("--tasks-list", "List example lists shipped in tasks/", "MIT-licensed samples"),
            ("--export-zip [FILE]", "Zip --report-pack or --csv-pack", "default: bloodbash-reports.zip"),
            ("--all-findings", "Print complete findings table at end of run", "not limited to top 20"),
            ("--log-file [FILE]", "Write a run audit log", "default: bloodbash.log"),
        ],
    ),
    (
        "Filters & utilities",
        [
            ("--domain X", "Filter to one AD domain or Azure tenantId", ""),
            ("--list-domains", "List domains/tenants in collection and exit", ""),
            ("--db FILE", "Graph SQLite path (default: auto-cache by fingerprint)", "skip re-ingest on hit"),
            ("--cache-dir DIR", "Auto graph-cache directory", "default: ~/.cache/bloodbash"),
            ("--no-cache", "Always re-ingest; do not read/write graph cache", ""),
            ("--rebuild-cache", "Force rebuild and refresh the graph cache", ""),
            ("--inspect NODE", "Dump props + edges for node(s)", "comma-separated"),
        ],
    ),
]

# Start-here + cheat sheet for short --help (new-user approachability).
# Use {prog} as a placeholder for the executable name.
HELP_START_HERE = [
    ("1. Day-0 triage (default)", "{prog} ./sharpout"),
    ("   same as --quick-wins", "{prog} ./sharpout --quick-wins"),
    ("2. Just owned a user", "{prog} ./sharpout --from-user alice --from-user-export"),
    ("3. Full analysis", "{prog} ./sharpout --all --fast"),
]

HELP_CHEAT_SHEET = [
    ("Default / quick wins", "{prog} DIR"),
    ("Full scan", "{prog} DIR --all --fast"),
    ("Compromise dossier", "{prog} DIR --from-user USER --from-user-export"),
    ("One domain", "{prog} DIR --quick-wins --domain CORP.LOCAL"),
    ("Built-in profile", "{prog} DIR --profile hygiene"),
    ("Interactive wizard", "{prog} DIR --wizard"),
    ("List domains", "{prog} DIR --list-domains"),
    ("All flags + examples", "{prog} --help-advanced"),
]

# Categorized example commands shown in --help-advanced (and mirrored in README).
HELP_EXAMPLE_SECTIONS = [
    (
        "Examples — basics",
        [
            ("Show short help", "{prog} --help"),
            ("Show full help", "{prog} --help-advanced"),
            ("Default = quick wins", "{prog} ./sharpout"),
            ("Quick wins (explicit)", "{prog} ./sharpout --quick-wins"),
            ("Quick wins + one domain", "{prog} ./sharpout --quick-wins --domain CORP.LOCAL"),
            ("Interactive wizard", "{prog} ./sharpout --wizard"),
            ("Full analysis (AD + Azure)", "{prog} ./sharpout --all"),
            ("Full analysis, large env", "{prog} ./sharpout --all --fast"),
            ("Quiet-ish: one domain only", "{prog} ./sharpout --all --domain CORP.LOCAL"),
            ("List domains / tenants", "{prog} ./sharpout --list-domains"),
            ("Zip input", "{prog} ./2024-collection.zip --quick-wins"),
            ("Sample AD lab data", "{prog} SampleSharphoundADData --quick-wins"),
            ("Sample Azure data", "{prog} SampleAzurehoundData --azure-privileged-roles --azure-guest-access"),
        ],
    ),
    (
        "Examples — compromise dossier (foothold / newly owned user)",
        [
            ("Dossier: what can alice do?", "{prog} ./sharpout --from-user alice"),
            ("Alias --compromise", "{prog} ./sharpout --compromise alice@corp.local"),
            ("Dossier + export pack (txt/csv/json + adminto_hosts)", "{prog} ./sharpout --from-user alice --from-user-export"),
            ("Export to custom directory", "{prog} ./sharpout --from-user alice --from-user-export ./alice-dossier"),
            ("Multiple footholds", "{prog} ./sharpout --from-user alice,bob,svc_backup --from-user-export ./footholds"),
            ("Dossier + full findings table", "{prog} ./sharpout --from-user alice --all-findings"),
            ("Dossier + domain filter", "{prog} ./sharpout --from-user alice --domain CORP.LOCAL --from-user-export"),
            ("Dossier on sample data", "{prog} SampleSharphoundADData --from-user SCOTT --from-user-export ./scott-out --fast"),
            ("Inbound paths TO owned loot (not outbound)", "{prog} ./sharpout --owned alice --owned-inventory"),
            ("Owned list from file", "{prog} ./sharpout --owned-file ./owned.txt --owned-inventory"),
            ("Foothold dossiers from file", "{prog} ./sharpout --from-user-file ./footholds.txt --from-user-export"),
            ("Import bloodyAD get writable", "{prog} ./sharpout --from-user alice --writable-file ./writable.json"),
            ("CLI + file owned merge", "{prog} ./sharpout --owned alice --owned-file ./more-owned.txt"),
            ("Contrast: path from alice to DA", "{prog} ./sharpout --path-from alice --path-to 'domain admins'"),
        ],
    ),

    (
        "Examples — attack paths & remediation",
        [
            ("Shortest paths to high-value", "{prog} ./sharpout --shortest-paths"),
            ("Abuse-weighted multi-hop paths", "{prog} ./sharpout --shortest-paths --path-mode abuse"),
            ("Deep multi-hop + stepping stones", "{prog} ./sharpout --deep-paths"),
            ("Deep paths with hop budget", "{prog} ./sharpout --path-mode deep --path-depth 16 --max-paths 20"),
            ("Golden path: jackpot + slot machine", "{prog} ./sharpout --golden-path"),
            ("Golden path (no animation)", "{prog} ./sharpout --golden-path --no-animate"),
            ("Golden path from foothold", "{prog} ./sharpout --golden-path --from-user alice"),
            ("Busiest paths (short)", "{prog} ./sharpout --busiest-paths short --busiest-paths-top 10"),
            ("Busiest paths (all lengths)", "{prog} ./sharpout --busiest-paths all --busiest-paths-top 5"),
            ("Path-break remediation", "{prog} ./sharpout --path-break --path-break-top 20"),
            ("Paths + remediation pack", "{prog} ./sharpout --busiest-paths short --path-break --fast --report-pack ./path-reports"),
            ("Custom source → target", "{prog} ./sharpout --path-from helpdesk --path-to 'domain admins@corp.local'"),
            ("Indirect / group-mediated edges", "{prog} ./sharpout --shortest-paths --indirect"),
            ("Deep group nesting + cycles", "{prog} ./sharpout --deep-analysis"),
            ("Inspect one node", "{prog} ./sharpout --inspect alice@corp.local"),
        ],
    ),

    (
        "Examples — selective AD checks",
        [
            ("Critical trio", "{prog} ./sharpout --dcsync --adcs --dangerous-permissions"),
            ("Credential abuse", "{prog} ./sharpout --kerberoastable --as-rep-roastable --password-descriptions"),
            ("Privileged roast (DA/EA nested)", "{prog} ./sharpout --privileged-roast"),
            ("Delegation suite", "{prog} ./sharpout --unconstrained-delegation --constrained-delegation --rbcd"),
            ("Shadow credentials", "{prog} ./sharpout --shadow-credentials"),
            ("Password hygiene", "{prog} ./sharpout --password-never-expires --password-not-required --password-age"),
            ("Sessions / local admin surface", "{prog} ./sharpout --sessions"),
            ("LAPS coverage + password readers", "{prog} ./sharpout --laps"),
            ("GPO abuse + XML content", "{prog} ./sharpout --gpo-abuse --gpo-content-dir ./sysvol-gpo-xml"),
            ("SID history", "{prog} ./sharpout --sid-history"),
            ("All findings table (no top-20 cap)", "{prog} ./sharpout --dcsync --adcs --all-findings"),
        ],
    ),
    (
        "Examples — inventory, profiles, deliverables",
        [
            ("List domains / tenants and exit", "{prog} ./sharpout --list-domains"),
            ("Full inventory", "{prog} ./sharpout --inventory"),
            ("Stale + password-age only", "{prog} ./sharpout --stale-accounts --password-age"),
            ("Privilege group inventory", "{prog} ./sharpout --privilege-inventory"),
            ("Built-in profile: quick", "{prog} ./sharpout --profile quick"),
            ("Built-in profile: ADCS-heavy", "{prog} ./sharpout --profile adcs-heavy"),
            ("Built-in profile: hygiene", "{prog} ./sharpout --profile hygiene"),
            ("Custom profile file", "{prog} ./sharpout --profile ./my-engagement.yaml"),
            ("HTML report pack + zip", "{prog} ./sharpout --inventory --busiest-paths short --path-break --report-pack ./reports --export-zip bloodbash-reports.zip"),
            ("PlumHound-style multi-CSV pack", "{prog} ./sharpout --csv-pack ./ph-reports"),
            ("PlumHound task list", "{prog} ./sharpout --tasks ./my-list.tasks"),
            ("Task list + output dir", "{prog} ./sharpout --tasks ./my-list.tasks --tasks-out ./task-reports"),
            ("Task list + zip", "{prog} ./sharpout --tasks ./my-list.tasks --tasks-out ./task-reports --export-zip tasks.zip"),
            ("Validate a task list", "{prog} --tasks-validate ./my-list.tasks"),
            ("Example task lists", "{prog} --tasks-list"),
            ("Sample: shipped core list", "{prog} ./sharpout --tasks tasks/core.tasks --tasks-out ./task-reports"),
            ("Tasks alongside full analysis", "{prog} ./sharpout --all --fast --tasks ./my-list.tasks"),
            ("CSV pack + zip deliverable", "{prog} ./sharpout --csv-pack ./ph-reports --export-zip ph-reports.zip"),
            ("Markdown / HTML / CSV export", "{prog} ./sharpout --all --export=html"),
            ("JSON export + BH graph + DOT", "{prog} ./sharpout --all --export=json --export-bh --dot graph.dot"),
            ("Auto graph cache (default)", "{prog} ./sharpout --dcsync  # second run reuses cache"),
            ("Different checks, same cache", "{prog} ./sharpout --kerberoastable"),
            ("Force rebuild cache", "{prog} ./sharpout --all --rebuild-cache"),
            ("Disable cache", "{prog} ./sharpout --all --no-cache"),
            ("Explicit SQLite path", "{prog} ./sharpout --all --db bloodbash.db"),
            ("Re-open explicit DB if sources gone", "{prog} . --db bloodbash.db --from-user alice"),
            ("Custom cache directory", "{prog} ./sharpout --cache-dir /tmp/bb-cache --all"),
            ("Run log", "{prog} ./sharpout --all --log-file ./bloodbash.log"),
        ],
    ),

    (
        "Examples — Azure / Entra",
        [
            ("Privileged roles", "{prog} ./azureout --azure-privileged-roles"),
            ("App secrets / SP control paths", "{prog} ./azureout --azure-app-secrets --azure-sp-abuse"),
            ("MFA + guests", "{prog} ./azureout --azure-mfa-bypass --azure-guest-access"),
            ("All Azure checks", "{prog} ./azureout --azure-privileged-roles --azure-app-secrets --azure-mfa-bypass --azure-guest-access --azure-sp-abuse --all-findings"),
            ("Sample AzureHound file", "{prog} SampleAzurehoundData --azure-privileged-roles --azure-guest-access --all-findings"),
        ],
    ),
]


def _display_prog_name(prog: Optional[str] = None) -> str:
    """CLI name for help examples — prefer binary-style ``bloodbash``, not ``BloodBash.py``."""
    raw = prog if prog else (os.path.basename(sys.argv[0]) if sys.argv else "bloodbash")
    name = os.path.basename(str(raw)).strip() or "bloodbash"
    lower = name.lower()
    for suf in (".py", ".exe"):
        if lower.endswith(suf):
            name = name[: -len(suf)]
            lower = name.lower()
            break
    if lower in ("bloodbash",) or name == "BloodBash":
        return "bloodbash"
    # Release assets: bloodbash-linux-x64 / bloodbash-windows-x64 → bloodbash
    if lower.startswith("bloodbash"):
        return "bloodbash"
    return name or "bloodbash"


def print_structured_help(prog: Optional[str] = None, advanced: bool = False) -> None:
    """Print Rich help. Default is short (start-here); advanced=True for full tables."""
    prog = _display_prog_name(prog)
    console.print(
        Panel(
            f"[bold cyan]BloodBash v{__version__}[/bold cyan]  ·  [bold]{__org__}[/bold]\n"
            f"[dim]Offline SharpHound & AzureHound analyzer — no Neo4j required[/dim]\n"
            f"[dim]{__org_url__}[/dim]\n"
            f"[dim]{__project_url__}[/dim]",
            title="Help" if not advanced else "Help (advanced)",
            border_style="bright_blue",
        )
    )
    console.print(
        f"[bold]Usage[/bold]:  [cyan]{prog}[/cyan] "
        f"[yellow]\\[options][/yellow] [green]\\[directory][/green]\n"
    )

    if not advanced:
        console.print(
            "[bold green]Start with these 3[/bold green]\n"
            "[dim]No flags needed for day-0 triage — bare directory = --quick-wins.[/dim]\n"
        )
        start = Table(
            show_header=True,
            header_style="bold green",
            border_style="green",
            expand=True,
            title="Getting started",
        )
        start.add_column("Goal", style="green", max_width=32, overflow="fold")
        start.add_column("Command", style="cyan", overflow="fold")
        for goal, cmd in HELP_START_HERE:
            start.add_row(goal, cmd.format(prog=prog))
        console.print(start)
        console.print()

        cheat = Table(
            show_header=True,
            header_style="bold magenta",
            border_style="bright_blue",
            expand=True,
            title="Cheat sheet",
        )
        cheat.add_column("Task", style="white", max_width=28, overflow="fold")
        cheat.add_column("Command", style="cyan", overflow="fold")
        for task, cmd in HELP_CHEAT_SHEET:
            cheat.add_row(task, cmd.format(prog=prog))
        console.print(cheat)
        console.print()

        console.print(
            "[dim]Foothold? [cyan]--from-principal PRINCIPAL[/cyan] (outbound dossier). "
            "[cyan]--owned[/cyan] is inbound paths *to* a principal.\n"
            f"All flags + every example: [cyan]{prog} --help-advanced[/cyan]  ·  "
            f"Cookbook: docs/cookbook.md[/dim]"
        )
        console.print(
            f"[dim]For authorized security testing / red teaming only. "
            f"BloodBash by {__org__}.[/dim]"
        )
        return

    console.print(
        "[dim]Bare directory (no check flags) runs [cyan]--quick-wins[/cyan] triage. "
        "Use [cyan]--all[/cyan] for every module.\n"
        "Engagement foothold? [cyan]--from-principal PRINCIPAL[/cyan] (outbound dossier). "
        "[cyan]--owned[/cyan] is inbound paths *to* a principal.[/dim]\n"
    )

    for title, rows in HELP_TABLE_SECTIONS:
        table = Table(
            title=title,
            show_header=True,
            header_style="bold magenta",
            border_style="bright_blue",
            expand=True,
            pad_edge=False,
        )
        table.add_column("Flag / argument", style="cyan", no_wrap=True, overflow="fold")
        table.add_column("Description", style="white", overflow="fold")
        table.add_column("Notes / values", style="dim", overflow="fold")
        for flag, desc, notes in rows:
            table.add_row(flag, desc, notes or "—")
        console.print(table)
        console.print()

    for title, rows in HELP_EXAMPLE_SECTIONS:
        examples = Table(
            title=title,
            show_header=True,
            header_style="bold green",
            border_style="green",
            expand=True,
        )
        examples.add_column("Scenario", style="green", no_wrap=False, max_width=36, overflow="fold")
        examples.add_column("Command", style="cyan", overflow="fold")
        for scenario, cmd in rows:
            examples.add_row(scenario, cmd.format(prog=prog))
        console.print(examples)
        console.print()

    console.print(
        "[dim]Tip: --from-principal = what the foothold can do (outbound). "
        "--owned = who can reach that principal (inbound).[/dim]"
    )
    console.print(
        f"[dim]For authorized security testing / red teaming only. "
        f"BloodBash by {__org__}.[/dim]"
    )


class StructuredHelpArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that renders --help as categorized Rich tables."""

    def print_help(self, file=None):
        print_structured_help(prog=self.prog)

    def format_help(self):
        # Used by some callers; return a plain-text hint (tables go to console).
        return (
            f"BloodBash v{__version__} structured help — run with --help "
            f"for Rich tables. {__org_url__}\n"
        )

    def error(self, message):
        console.print(f"[bold red]error:[/bold red] {message}\n")
        self.print_help()
        self.exit(2)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = StructuredHelpArgumentParser(
        prog=_display_prog_name(),
        description=(
            f"BloodBash v{__version__} by {__org__} — offline SharpHound & AzureHound analyzer "
            f"({__org_url__})"
        ),
        add_help=True,
    )

    parser.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Path to SharpHound & AzureHound JSON files or zip archive.",
    )
    parser.add_argument(
        "--merge",
        nargs="+",
        metavar="PATH",
        help="Additional SharpHound/AzureHound dirs or zips to merge (multi-domain/forest)",
    )
    parser.add_argument(
        "--trust",
        action="store_true",
        help="Domain trust / SID-filtering abuse checks",
    )
    parser.add_argument("--shortest-paths", action="store_true", help="Paths to high-value targets (see --path-mode)")
    parser.add_argument(
        "--golden-path",
        action="store_true",
        help=(
            "Find one path to Domain Admins and show a jackpot reveal "
            "(Vegas slot animation on interactive TTYs). "
            "Optional seed via --from-user / --path-from"
        ),
    )
    parser.add_argument(
        "--no-animate",
        action="store_true",
        help="Disable golden-path slot-machine animation (static jackpot only)",
    )
    parser.add_argument(
        "--path-mode",
        choices=["short", "abuse", "deep"],
        default=None,
        help=(
            "Path discovery: short (hop-shortest), abuse (prefer FCP/AdminTo/session/ACL), "
            "deep (multi-hop alternates + stepping stones). Default: short; deep-paths → deep"
        ),
    )
    parser.add_argument(
        "--path-depth",
        type=int,
        default=None,
        metavar="N",
        help="Max path hop depth (default: 12 short / 14 abuse / 16 deep; lower under --fast)",
    )
    parser.add_argument(
        "--path-sources",
        type=int,
        default=None,
        metavar="N",
        help="Max user sources to evaluate per high-value target (default scales by mode)",
    )
    parser.add_argument(
        "--max-paths",
        type=int,
        default=None,
        metavar="N",
        help="Max paths to print per high-value target (default 10; deep uses 15)",
    )
    parser.add_argument(
        "--deep-paths",
        action="store_true",
        help=(
            "Multi-hop discoverability pack: enables path analysis in abuse/deep mode "
            "(path-mode=deep), higher hop budget, stepping stones, busiest + path-break"
        ),
    )
    parser.add_argument(
        "--no-stepping-stones",
        action="store_true",
        help="Disable stepping-stone intermediate ranking after path analysis",
    )
    parser.add_argument("--dangerous-permissions", action="store_true", help="Dangerous ACLs on high-value objects")
    parser.add_argument("--adcs", action="store_true", help="ADCS ESC template vulnerabilities")
    parser.add_argument("--gpo-abuse", action="store_true", help="Weak / abusable GPO permissions")
    parser.add_argument("--dcsync", action="store_true", help="DCSync GetChanges+GetChangesAll rights")
    parser.add_argument("--rbcd", action="store_true", help="Resource-based constrained delegation")
    parser.add_argument("--sessions", action="store_true", help="LocalAdmin / RDP / DCOM / session summary")
    parser.add_argument("--kerberoastable", action="store_true", help="Kerberoastable accounts")
    parser.add_argument("--as-rep-roastable", action="store_true", help="AS-REP roastable accounts")
    parser.add_argument(
        "--privileged-roast",
        action="store_true",
        help="Kerberoast/AS-REP users nested into Domain Admins / Enterprise Admins / other priv groups",
    )
    parser.add_argument("--sid-history", action="store_true", help="SID history abuse candidates")
    parser.add_argument("--unconstrained-delegation", action="store_true", help="Unconstrained delegation")
    parser.add_argument("--password-descriptions", action="store_true", help="Passwords in descriptions")
    parser.add_argument("--password-never-expires", action="store_true", help="PasswordNeverExpires users")
    parser.add_argument("--password-not-required", action="store_true", help="PasswordNotRequired users")
    parser.add_argument("--shadow-credentials", action="store_true", help="Shadow credential paths")
    parser.add_argument("--gpo-parsing", action="store_true", help="GPO metadata analysis")
    parser.add_argument(
        "--gpo-content-dir",
        type=str,
        default=None,
        help="Directory containing GPO XML reports for full content analysis",
    )
    parser.add_argument("--constrained-delegation", action="store_true", help="Constrained delegation")
    parser.add_argument("--laps", action="store_true", help="LAPS deployment status")
    parser.add_argument("--azure-privileged-roles", action="store_true", help="Azure privileged roles")
    parser.add_argument("--azure-app-secrets", action="store_true", help="Azure app/SP secrets control")
    parser.add_argument("--azure-mfa-bypass", action="store_true", help="Azure MFA bypass signals")
    parser.add_argument("--azure-guest-access", action="store_true", help="Azure guest access")
    parser.add_argument("--azure-sp-abuse", action="store_true", help="Azure service principal abuse")
    parser.add_argument(
        "--azure-entra-posture",
        action="store_true",
        help="Entra consent grants, standing privileged assignments, unmanaged devices",
    )
    parser.add_argument("--verbose", action="store_true", help="Verbose graph summary")
    parser.add_argument(
        "--all",
        action="store_true",
        help=(
            "Full attack-path analysis (AD+Azure). Auto --fast on large graphs; "
            "inventory modules require --inventory (not included)"
        ),
    )
    parser.add_argument(
        "--quick-wins",
        action="store_true",
        help=(
            "Run high-signal day-0 triage only: unexpected DCSync, ADCS, dangerous ACLs, "
            "RBCD (+ can configure), privileged roast, unconstrained (non-DC), shadow creds, "
            "LAPS readers, sessions, short paths + path-break (implies --fast). "
            "Also applied automatically when no check flags are given."
        ),
    )
    parser.add_argument(
        "--wizard",
        action="store_true",
        help="Interactive setup: pick quick-wins / full / dossier / profile",
    )
    parser.add_argument(
        "--help-advanced",
        action="store_true",
        help="Show full flag tables and all example commands, then exit",
    )
    parser.add_argument(
        "--all-findings",
        action="store_true",
        help="At end of run, print a table of every finding (always shown, even if empty)",
    )
    parser.add_argument(
        "--export",
        nargs="?",
        const="md",
        choices=["md", "json", "html", "csv", "yaml", "sarif"],
        help="Export results (md|json|html|csv|yaml|sarif)",
    )
    parser.add_argument("--export-bh", action="store_true", help="Export BloodHound-compatible graph JSON")
    parser.add_argument("--dot", nargs="?", const="bloodbash.dot", help="Export Graphviz DOT file")
    parser.add_argument("--fast", action="store_true", help="Fast mode (limit heavy pathfinding)")
    parser.add_argument("--domain", help="Filter by domain (AD) or tenantId (Azure)")
    parser.add_argument(
        "--list-domains",
        action="store_true",
        help="List AD domains / Azure tenants in the collection and exit",
    )
    parser.add_argument("--indirect", action="store_true", help="Include indirect paths/permissions")
    parser.add_argument(
        "--db",
        help=(
            "SQLite path for the graph snapshot (default: auto-cache under "
            "~/.cache/bloodbash/ keyed by collection fingerprint)"
        ),
    )
    parser.add_argument(
        "--cache-dir",
        metavar="DIR",
        help="Directory for automatic graph cache files (default: ~/.cache/bloodbash)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable graph cache load/save (always re-ingest JSON/zip)",
    )
    parser.add_argument(
        "--rebuild-cache",
        action="store_true",
        help="Force re-ingest and overwrite the graph cache for this collection",
    )
    parser.add_argument("--owned", help="Comma-separated owned principals (find paths *to* them)")
    parser.add_argument(
        "--owned-file",
        metavar="FILE",
        help=(
            "Line-delimited file of owned principals (one name per line; # comments ok). "
            "Merged with --owned if both are set."
        ),
    )
    parser.add_argument(
        "--from-principal",
        "--from-user",
        "--compromise",
        dest="from_user",
        metavar="PRINCIPAL",
        help=(
            "Compromise dossier for PRINCIPAL (outbound): membership, nested groups, "
            "AdminTo/RDP/ACL counts, paths to high-value. Comma-separated for multiple."
        ),
    )
    parser.add_argument(
        "--from-principal-file",
        "--from-user-file",
        metavar="FILE",
        help=(
            "Line-delimited file of foothold principals for compromise dossiers "
            "(one name per line; # comments ok). Merged with --from-principal if both are set."
        ),
    )
    parser.add_argument(
        "--from-user-export",
        nargs="?",
        const="",
        metavar="DIR",
        help=(
            "Export compromise dossier to DIR (txt/csv/json lists). "
            "If DIR omitted, writes compromise-<user>/ under the cwd."
        ),
    )
    parser.add_argument(
        "--writable-file",
        metavar="FILE",
        help=(
            "Import effective write results (bloodyAD get writable JSON/JSONL/TSV) "
            "into --from-user. SharpHound only maps a filtered ACE set; this file "
            "is token-effective access from whoever you authenticated as."
        ),
    )
    parser.add_argument(
        "--writable-all",
        action="store_true",
        help=(
            "With --writable-file, also list imported writes that already exist "
            "as SharpHound edges (default: collector-miss only)."
        ),
    )
    parser.add_argument("--path-from", help="Comma-separated source principals for arbitrary paths")
    parser.add_argument("--path-to", help="Comma-separated target principals for arbitrary paths")
    parser.add_argument("--inspect", help="Comma-separated nodes to inspect (full props + edges)")
    parser.add_argument("--deep-analysis", action="store_true", help="Enable full (slow) group cycle detection")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug output for troubleshooting")
    parser.add_argument(
        "--busiest-paths",
        nargs="?",
        const="short",
        choices=["short", "all"],
        help="Rank principals on the most paths to high-value targets (short|all)",
    )
    parser.add_argument("--busiest-paths-top", type=int, default=5, help="Top N busiest principals (default 5)")
    parser.add_argument(
        "--path-break",
        action="store_true",
        help="Recommend edges to remove to break the most attack paths",
    )
    parser.add_argument("--path-break-top", type=int, default=15, help="Top N path-break edges (default 15)")
    parser.add_argument("--password-age", action="store_true", help="Password age inventory ladders")
    parser.add_argument("--stale-accounts", action="store_true", help="Inactive / never-active account inventory")
    parser.add_argument("--privilege-inventory", action="store_true", help="Privileged group membership inventory")
    parser.add_argument(
        "--owned-inventory",
        action="store_true",
        help="Inventory AdminTo/MemberOf for --owned / --owned-file principals",
    )
    parser.add_argument(
        "--inventory",
        action="store_true",
        help="Run structural + password-age + stale + privilege inventories",
    )
    parser.add_argument(
        "--report-pack",
        metavar="DIR",
        help="Multi-page HTML suite + CSVs + index.html",
    )
    parser.add_argument(
        "--csv-pack",
        metavar="DIR",
        help="PlumHound-style multi-CSV inventory pack (domains, DA, roastables, LAPS, sessions, …)",
    )
    parser.add_argument(
        "--export-zip",
        nargs="?",
        const="bloodbash-reports.zip",
        metavar="FILE",
        help="Zip the report pack into a single deliverable (default bloodbash-reports.zip)",
    )
    parser.add_argument(
        "--fail-on-severity",
        type=int,
        metavar="N",
        default=None,
        help=(
            "Exit 2 when any reported finding has severity >= N (CI gate). "
            "Suppressed and baseline-matched findings do not count."
        ),
    )
    parser.add_argument(
        "--baseline",
        metavar="REPORT.json",
        help=(
            "Compare against a previous --export json report. Prints new vs resolved "
            "and hides already-known findings from the gate."
        ),
    )
    parser.add_argument(
        "--suppress",
        metavar="FILE",
        help="YAML suppressions: suppressions: [{category, contains, expires}]",
    )
    parser.add_argument(
        "--explain",
        metavar="ID|CATEGORY",
        help="Explain one reported finding (row number or category), then exit",
    )
    parser.add_argument(
        "--graphml",
        metavar="FILE",
        help="Export the graph as GraphML (Gephi / yEd)",
    )
    parser.add_argument(
        "--tickets",
        metavar="DIR",
        help="Write one Markdown ticket per finding at or above --ticket-min-score",
    )
    parser.add_argument(
        "--ticket-min-score",
        type=int,
        default=8,
        metavar="N",
        help="Minimum severity for --tickets (default 8)",
    )
    parser.add_argument(
        "--snapshot",
        action="store_true",
        help="Save a findings snapshot for trend comparison (under the cache dir)",
    )
    parser.add_argument(
        "--trend",
        action="store_true",
        help="Compare the two most recent findings snapshots and exit",
    )
    parser.add_argument(
        "--plugins-dir",
        metavar="DIR",
        help="Directory of plugin detectors exposing run(G, add_finding)",
    )
    parser.add_argument(
        "--watch",
        metavar="DIR",
        nargs="?",
        const=".",
        help=(
            "Re-run analysis when collector files under DIR change. "
            "Runs once first; Ctrl-C to stop."
        ),
    )
    parser.add_argument(
        "--watch-interval",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="Poll interval for --watch (default 5)",
    )
    parser.add_argument(
        "--profile",
        metavar="FILE",
        help="YAML analysis profile (path or built-in name under profiles/)",
    )
    parser.add_argument(
        "--log-file",
        nargs="?",
        const="bloodbash.log",
        metavar="FILE",
        help="Write a run log file (default bloodbash.log)",
    )
    parser.add_argument(
        "--tasks",
        nargs="+",
        action="append",
        metavar="FILE",
        help=(
            "Run PlumHound-style .tasks list(s). Repeatable; lists run in order "
            "into one output directory"
        ),
    )
    parser.add_argument(
        "--tasks-out",
        metavar="DIR",
        help="Output directory for --tasks reports (default task-reports/)",
    )
    parser.add_argument(
        "--tasks-format",
        choices=sorted(TASK_FORMATS),
        metavar="FMT",
        help="Override the output format of every task in the list",
    )
    parser.add_argument(
        "--tasks-strict",
        action="store_true",
        help="Exit 2 when any task fails to parse or run (default: report and continue)",
    )
    parser.add_argument(
        "--tasks-list",
        action="store_true",
        help="List the example task lists shipped in tasks/ and exit",
    )
    parser.add_argument(
        "--tasks-validate",
        nargs="+",
        metavar="FILE",
        help="Parse .tasks list(s), print every task, and exit (0 clean, 2 on errors)",
    )
    return parser


# ────────────────────────────────────────────────
# Main execution
# ────────────────────────────────────────────────
def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    global_findings.clear()
    auto_default_quick_wins = False

    if getattr(args, "help_advanced", False):
        print_structured_help(prog=parser.prog, advanced=True)
        sys.exit(0)

    if getattr(args, "tasks_validate", None):
        sys.exit(validate_task_list_cli(args.tasks_validate, prog=parser.prog))

    if getattr(args, "tasks_list", False):
        print_bundled_task_lists()
        sys.exit(0)

    # --tasks: run the lists and exit. --all/--quick-wins alongside it run the
    # normal analysis first, then the tasks, in one invocation.
    run_tasks_only = bool(getattr(args, "tasks", None)) and not (
        args.all or getattr(args, "quick_wins", False) or getattr(args, "profile", None)
    )

    # --watch: re-run the same invocation when collector files change
    if getattr(args, "watch", None) is not None:
        watch_paths = [args.watch]
        if args.merge:
            watch_paths.extend(args.merge)

        def _rerun():
            global_findings.clear()
            cmd = [sys.executable, os.path.abspath(__file__)] + _watch_argv(sys.argv[1:])
            subprocess.run(cmd, check=False)

        try:
            run_watch_mode(
                watch_paths,
                interval=float(getattr(args, "watch_interval", 5.0) or 5.0),
                run_once=_rerun,
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]Watch stopped[/yellow]")
        sys.exit(0)

    # Resolve --owned-file / --from-user-file into comma lists before mode selection
    apply_principal_list_files_to_args(args)

    # --golden-path: quiet load, one path to DA, exit (no other analysis/output)
    if getattr(args, "golden_path", False):
        # Silence all load progress so stdout is ONLY the path line
        os.environ["TQDM_DISABLE"] = "1"
        import io
        from contextlib import redirect_stdout, redirect_stderr
        from unittest.mock import patch

        _devnull = io.StringIO()
        _real_print = console.print
        _real_rule = getattr(console, "rule", None)
        console.print = lambda *_a, **_k: None  # type: ignore[method-assign]
        if _real_rule is not None:
            console.rule = lambda *_a, **_k: None  # type: ignore[method-assign]
        try:
            paths = [args.directory]
            if getattr(args, "merge", None):
                paths.extend(args.merge)
            with redirect_stdout(_devnull), redirect_stderr(_devnull):
                with patch("sys.stdout", _devnull), patch("sys.stderr", _devnull):
                    G, _name_to_oid, _info = load_or_build_graph(
                        paths,
                        db_path=args.db if getattr(args, "db", None) else None,
                        cache_dir=getattr(args, "cache_dir", None),
                        no_cache=bool(getattr(args, "no_cache", False)),
                        rebuild_cache=bool(getattr(args, "rebuild_cache", False)),
                        debug=False,
                    )
        finally:
            console.print = _real_print  # type: ignore[method-assign]
            if _real_rule is not None:
                console.rule = _real_rule  # type: ignore[method-assign]

        seeds = []
        if getattr(args, "from_user", None):
            seeds.append(args.from_user)
        if getattr(args, "path_from", None):
            seeds.append(args.path_from)
        if getattr(args, "owned", None):
            seeds.append(args.owned)
        from_csv = ",".join(seeds) if seeds else None
        depth = getattr(args, "path_depth", None) or 16
        code = run_golden_path(
            G,
            domain_filter=args.domain,
            from_principals=from_csv,
            path_depth=int(depth),
            animate=not bool(getattr(args, "no_animate", False)),
        )
        sys.exit(code)

    # --deep-paths: multi-hop discoverability pack (abuse/deep pathfinding + remediation)
    if getattr(args, "deep_paths", False):
        args.shortest_paths = True
        if not getattr(args, "path_mode", None):
            args.path_mode = "deep"
        if getattr(args, "max_paths", None) is None:
            args.max_paths = 15
        if getattr(args, "path_depth", None) is None:
            args.path_depth = 16
        # Surface choke points / remediation when user asked for deep discovery
        if not getattr(args, "busiest_paths", None):
            args.busiest_paths = "short"
        if not getattr(args, "path_break", False):
            args.path_break = True
        console.print(
            "[green]Deep paths mode:[/green] multi-hop abuse discovery "
            f"(path-mode={args.path_mode}, depth≤{args.path_depth})"
        )

    if getattr(args, "wizard", False):
        run_setup_wizard(args)

    if args.profile:
        try:
            profile = load_analysis_profile(args.profile)
            apply_profile_to_args(args, profile)
            console.print(f"[green]Loaded profile:[/green] {args.profile}")
        except Exception as e:
            console.print(f"[red]Failed to load profile {args.profile}: {e}[/red]")
            sys.exit(2)

    if getattr(args, "quick_wins", False):
        if args.all:
            console.print(
                "[yellow]--quick-wins ignored because --all was also set "
                "(running full analysis).[/yellow]"
            )
        else:
            apply_quick_wins_to_args(args)
            console.print(
                "[green]Quick wins mode:[/green] high-signal triage checks "
                f"({len(QUICK_WINS_CHECKS)} modules, --fast)"
            )
    elif not args.all and not cli_has_explicit_analysis_intent(args):
        # Bare directory (or only filters like --domain/--verbose) → day-0 triage
        apply_quick_wins_to_args(args)
        args.quick_wins = True
        auto_default_quick_wins = True
        console.print(
            "[green]Default mode:[/green] quick-wins triage "
            f"({len(QUICK_WINS_CHECKS)} modules, --fast). "
            "Use [cyan]--all[/cyan] for full analysis."
        )

    log_path = setup_run_logging(args.log_file)
    if log_path:
        console.print(f"[dim]Run log:[/dim] {log_path}")

    DEBUG = args.debug
    if DEBUG:
        console.print("[bold blue]=== DEBUG MODE ENABLED ===[/bold blue]")
    start_time = time.time()
    logger.info("Starting analysis directory=%s", args.directory)

    paths = [args.directory]
    if getattr(args, "merge", None):
        paths.extend(args.merge)
    G, name_to_oid, cache_info = load_or_build_graph(
        paths,
        db_path=args.db if getattr(args, "db", None) else None,
        cache_dir=getattr(args, "cache_dir", None),
        no_cache=bool(getattr(args, "no_cache", False)),
        rebuild_cache=bool(getattr(args, "rebuild_cache", False)),
        debug=DEBUG,
    )
    if DEBUG and cache_info:
        console.print(
            f"[blue]DEBUG: graph cache hit={cache_info.get('cache_hit')} "
            f"path={cache_info.get('cache_path')} "
            f"fp={(cache_info.get('fingerprint') or '')[:16]}[/blue]"
        )

    print_collection_health(G)

    if args.list_domains:
        print_list_domains(G)
        return

    if warn_if_domain_filter_empty(G, args.domain):
        sys.exit(3)

    # --tasks without a normal analysis mode: run the lists and stop here.
    if run_tasks_only:
        export_dir = args.tasks_out or os.path.join(os.getcwd(), "task-reports")
        try:
            run_tasks_for_cli(
                [path for group in args.tasks for path in group],
                G,
                export_dir,
                strict=bool(getattr(args, "tasks_strict", False)),
                fmt_override=getattr(args, "tasks_format", None),
                owned=getattr(args, "owned", None),
                domain_filter=args.domain,
            )
        except (TaskListError, TaskQueryError, OSError) as exc:
            console.print(f"[red]--tasks failed: {exc}[/red]")
            sys.exit(2)
        return

    run_inventory = bool(args.inventory)
    if run_inventory:
        args.password_age = True
        args.stale_accounts = True
        args.privilege_inventory = True

    # Large-graph enterprise defaults: --all auto-enables --fast (pathfinding caps)
    n_nodes = G.number_of_nodes()
    n_edges = G.number_of_edges()
    large_graph = n_nodes >= LARGE_GRAPH_NODES or n_edges >= LARGE_GRAPH_EDGES
    if args.all and large_graph and not args.fast:
        args.fast = True
        console.print(
            f"[yellow]Large graph ({n_nodes} nodes / {n_edges} edges): "
            f"auto-enabled --fast for --all (pathfinding + ACL display caps)[/yellow]"
        )

    # Suppress empty detector headers under broad triage modes
    set_quiet_empty_sections(
        bool(args.all or getattr(args, "quick_wins", False))
    )

    selected_checks = any([
        args.shortest_paths, args.dangerous_permissions, args.adcs, args.gpo_abuse,
        args.dcsync, args.rbcd, args.sessions, args.kerberoastable, args.as_rep_roastable,
        args.privileged_roast,
        args.sid_history, args.unconstrained_delegation, args.password_descriptions,
        args.password_never_expires, args.password_not_required, args.shadow_credentials,
        args.gpo_parsing, args.constrained_delegation, args.laps,
        args.azure_privileged_roles, args.azure_app_secrets, args.azure_mfa_bypass,
        args.azure_guest_access, args.azure_sp_abuse, args.owned, args.path_from,
        args.path_to, args.inspect, args.export_bh, args.dot, args.deep_analysis,
        args.gpo_content_dir, args.busiest_paths, args.path_break, args.password_age,
        args.stale_accounts, args.privilege_inventory, args.owned_inventory,
        args.inventory, args.report_pack, args.csv_pack, args.export_zip, args.from_user,
        getattr(args, "from_user_export", None) is not None,
        getattr(args, "trust", False),
        getattr(args, "deep_paths", False),
        getattr(args, "path_mode", None),
        getattr(args, "tasks", None),
    ])
    run_all = args.all or not selected_checks
    # Pure compromise-dossier run should not pull in default "run everything"
    if args.from_user and not args.all:
        # If only from-user (+ export/log/domain/fast) selected, skip run_all bulk checks
        only_dossier = not any([
            args.shortest_paths, args.dangerous_permissions, args.adcs, args.gpo_abuse,
            args.dcsync, args.rbcd, args.sessions, args.kerberoastable, args.as_rep_roastable,
            args.privileged_roast,
            args.sid_history, args.unconstrained_delegation, args.password_descriptions,
            args.password_never_expires, args.password_not_required, args.shadow_credentials,
            args.gpo_parsing, args.constrained_delegation, args.laps,
            args.azure_privileged_roles, args.azure_app_secrets, args.azure_mfa_bypass,
            args.azure_guest_access, args.azure_sp_abuse, args.owned, args.path_from,
            args.path_to, args.inspect, args.export_bh, args.dot, args.deep_analysis,
            args.gpo_content_dir, args.busiest_paths, args.path_break, args.password_age,
            args.stale_accounts, args.privilege_inventory, args.owned_inventory,
            args.inventory, args.report_pack, args.csv_pack,
        ])
        if only_dossier:
            run_all = False

    if args.from_user and not args.all and not any([
        args.shortest_paths, args.dangerous_permissions, args.adcs, args.gpo_abuse,
        args.dcsync, args.rbcd, args.sessions, args.kerberoastable, args.as_rep_roastable,
        args.privileged_roast,
        args.sid_history, args.unconstrained_delegation, args.password_descriptions,
        args.password_never_expires, args.password_not_required, args.shadow_credentials,
        args.gpo_parsing, args.constrained_delegation, args.laps,
        args.azure_privileged_roles, args.azure_app_secrets, args.azure_mfa_bypass,
        args.azure_guest_access, args.azure_sp_abuse, args.owned, args.path_from,
        args.inspect, args.export_bh, args.dot, args.deep_analysis, args.gpo_content_dir,
        args.busiest_paths, args.path_break, args.password_age, args.stale_accounts,
        args.privilege_inventory, args.owned_inventory, args.inventory, args.report_pack,
        args.csv_pack,
    ]):
        mode_str = f"Compromise dossier (--from-user {args.from_user})"
    elif args.all:
        mode_str = "Full attack analysis (AD + Azure) (--all"
        if args.fast:
            mode_str += ", --fast"
        mode_str += "; inventory via --inventory)"
    elif getattr(args, "quick_wins", False):
        if auto_default_quick_wins:
            mode_str = "Quick wins (default triage — use --all for full analysis)"
        else:
            mode_str = "Quick wins (high-signal triage) (--quick-wins)"
    elif selected_checks:
        mode_str = "Selected checks (including AD and Azure features)"
    else:
        mode_str = "Default (verbose summary + common checks)"
    if DEBUG:
        mode_str += " [DEBUG]"
    # Focused dossiers already identify the target; the full ASCII banner adds noise.
    if not (args.from_user and not args.all and mode_str.startswith("Compromise dossier")):
        print_intro_banner(mode_str)
    if args.verbose or run_all:
        print_verbose_summary(G, args.domain)
    if args.shortest_paths or run_all or getattr(args, "deep_paths", False):
        pmode = getattr(args, "path_mode", None)
        if not pmode:
            # Full --all (non-fast): prefer abuse-weighted chains over pure MemberOf
            if run_all and not args.fast:
                pmode = "abuse"
            else:
                pmode = "short"
        max_p = getattr(args, "max_paths", None)
        if max_p is None:
            max_p = 15 if pmode == "deep" else (12 if pmode == "abuse" else 10)
        print_shortest_paths(
            G,
            fast=args.fast,
            max_paths=int(max_p),
            domain_filter=args.domain,
            indirect=args.indirect,
            path_mode=pmode,
            path_depth=getattr(args, "path_depth", None),
            path_sources=getattr(args, "path_sources", None),
            show_stepping_stones=not bool(getattr(args, "no_stepping_stones", False)),
        )
    if args.dangerous_permissions or run_all:
        print_dangerous_permissions(
            G, args.domain, args.indirect, fast=bool(args.fast or large_graph)
        )
        print_interesting_acl_abuse(G, args.domain)
        print_broad_principal_acls(G, args.domain)
    if args.adcs or run_all:
        print_adcs_vulnerabilities(G, args.domain)
    if args.gpo_abuse or run_all:
        print_gpo_abuse(G, args.domain)
    if args.dcsync or run_all:
        print_dcsync_rights(G, args.domain)
    if args.rbcd or run_all:
        print_rbcd(G, args.domain)
        # Can-configure RBCD walks every computer ACL — expensive on enterprise graphs.
        # Skip under large/fast --all unless --deep-analysis or explicit --rbcd without --all.
        skip_cfg_rbcd = (
            bool(run_all)
            and (bool(args.fast) or large_graph)
            and not bool(getattr(args, "deep_analysis", False))
            and not (bool(args.rbcd) and not bool(args.all))
        )
        if skip_cfg_rbcd:
            console.print(
                "[dim]Skipping can-configure RBCD on large/fast --all "
                "(pass --rbcd without --all, or --deep-analysis, to run)[/dim]"
            )
        else:
            print_can_configure_rbcd(G, args.domain)
    if args.sessions or run_all:
        print_sessions_localadmin(G, args.domain, fast=bool(getattr(args, "fast", False)))
    if args.kerberoastable or run_all:
        print_kerberoastable(G, args.domain)
    if args.as_rep_roastable or run_all:
        print_as_rep_roastable(G, args.domain)
    if args.privileged_roast or run_all:
        print_privileged_roast_targets(G, args.domain)
    if args.sid_history or run_all:
        print_sid_history_abuse(G, args.domain)
    if args.unconstrained_delegation or run_all:
        print_unconstrained_delegation(G, args.domain)
    if args.password_descriptions or run_all:
        print_password_in_descriptions(G, args.domain)
    if args.password_never_expires or run_all:
        print_password_never_expires(G, args.domain)
    if args.password_not_required or run_all:
        print_password_not_required(G, args.domain)
    if args.shadow_credentials or run_all:
        print_shadow_credentials(G, args.domain)
    if args.gpo_parsing or run_all:
        print_gpo_content_parsing(G, args.domain)
    if args.constrained_delegation or run_all:
        print_constrained_delegation(G, args.domain)
    if args.laps or run_all:
        print_laps_status(G, args.domain)
        print_laps_readers(G, args.domain)
    # Skip empty Azure sections on pure SharpHound graphs under --all.
    # Explicit --azure-* flags still run (and report "none") so users can force them.
    _has_azure = graph_has_azure(G)
    _run_azure = lambda explicit: bool(explicit) or (bool(run_all) and _has_azure)
    if not _has_azure and run_all and not any(
        [
            args.azure_privileged_roles,
            args.azure_app_secrets,
            args.azure_mfa_bypass,
            args.azure_guest_access,
            args.azure_sp_abuse,
        ]
    ):
        console.print(
            "[dim]No Azure/Entra objects in collection — skipping Azure checks "
            "(pass --azure-* to force)[/dim]"
        )
    if _run_azure(args.azure_privileged_roles):
        print_azure_privileged_roles(G, args.domain)
    if _run_azure(args.azure_app_secrets):
        print_azure_app_secrets(G, args.domain)
    if _run_azure(args.azure_mfa_bypass):
        print_azure_mfa_bypass(G, args.domain)
    if _run_azure(args.azure_guest_access):
        print_azure_guest_access(G, args.domain)
    if _run_azure(args.azure_sp_abuse):
        print_azure_service_principal_abuse(G, args.domain)
    if getattr(args, "azure_entra_posture", False) or (run_all and _has_azure):
        print_azure_consent_and_pim(G, args.domain)
    if args.owned:
        print_paths_to_owned(G, args.owned, args.domain)
    if args.from_user:
        export_root = None
        if args.from_user_export is not None:
            if args.from_user_export == "":
                # Default directory derived from first principal
                first = args.from_user.split(",")[0].strip()
                safe = re.sub(r"[^A-Za-z0-9._@-]+", "_", first) or "principal"
                export_root = os.path.join(os.getcwd(), f"compromise-{safe}")
            else:
                export_root = args.from_user_export
        writable_rows = None
        wpath = getattr(args, "writable_file", None)
        if wpath:
            try:
                writable_rows = parse_writable_file(wpath)
                console.print(
                    f"[dim]Loaded {len(writable_rows)} effective-writable "
                    f"row(s) from {wpath}[/dim]"
                )
            except OSError as e:
                console.print(f"[red]--writable-file: {e}[/red]")
        run_compromise_dossiers(
            G,
            args.from_user,
            domain_filter=args.domain,
            export_dir=export_root,
            fast=args.fast,
            writable_rows=writable_rows,
            writable_show_all=bool(getattr(args, "writable_all", False)),
        )
    elif args.from_user_export is not None and not args.from_user:
        console.print(
            "[yellow]--from-user-export requires --from-user / --compromise "
            "or --from-user-file[/yellow]"
        )
    elif getattr(args, "writable_file", None) and not args.from_user:
        console.print(
            "[yellow]--writable-file requires --from-user / --compromise "
            "or --from-user-file[/yellow]"
        )
    if args.path_from and args.path_to:
        print_arbitrary_paths(G, args.path_from, args.path_to, args.domain)
    if args.inspect:
        for ident in [x.strip() for x in args.inspect.split(',') if x.strip()]:
            inspect_node(G, ident, args.domain)
    if args.gpo_content_dir:
        print_gpo_content_analysis(G, args.gpo_content_dir, args.domain)

    # Inventory is opt-in via --inventory / explicit flags (not auto on --all)
    if args.password_age or run_inventory:
        print_password_age_inventory(G, args.domain)
    if args.stale_accounts or run_inventory:
        print_stale_account_inventory(G, args.domain)
    if args.privilege_inventory or run_inventory:
        print_privilege_inventory(G, args.domain)
    if run_inventory:
        print_structural_inventory(G, args.domain)
    if args.owned_inventory and args.owned:
        print_owned_inventory(G, args.owned, args.domain)
    elif args.owned_inventory and not args.owned:
        console.print(
            "[yellow]--owned-inventory requires --owned or --owned-file[/yellow]"
        )

    busiest_mode = args.busiest_paths if args.busiest_paths else ("short" if run_all else None)
    if busiest_mode is True or (isinstance(busiest_mode, str) and busiest_mode.lower() not in ("short", "all")):
        busiest_mode = "short"
    if busiest_mode:
        print_busiest_paths(
            G,
            mode=busiest_mode,
            top=args.busiest_paths_top,
            domain_filter=args.domain,
            fast=args.fast,
            path_mode=getattr(args, "path_mode", None),
        )
    if args.path_break or run_all:
        print_path_breaks(
            G,
            domain_filter=args.domain,
            top=args.path_break_top,
            fast=args.fast,
        )

    # Trusts: quick-wins / --trust / full run
    if getattr(args, "trust", False) or run_all:
        print_trust_abuse(G, args.domain)
    # Stats always useful on --all; deep group nesting only with --deep-analysis
    if run_all:
        print_stats_dashboard(G, args.domain)
        if args.deep_analysis:
            print_group_analysis(G, args.domain, deep_analysis=True)
    elif args.deep_analysis:
        print_group_analysis(G, args.domain, deep_analysis=True)
    if args.export:
        export_results(G, format_type=args.export, domain_filter=args.domain)

    report_dir = args.report_pack
    if args.export_zip and not report_dir and not args.csv_pack:
        report_dir = os.path.join(os.getcwd(), "bloodbash-report-pack")
    if report_dir:
        export_report_pack(
            G,
            report_dir,
            domain_filter=args.domain,
            owned=args.owned,
            busiest_mode=busiest_mode or "short",
            busiest_top=args.busiest_paths_top,
            path_break_top=args.path_break_top,
            fast=args.fast,
            include_paths=True,
        )
    if args.csv_pack:
        export_csv_pack(G, args.csv_pack, domain_filter=args.domain)
    if args.export_zip:
        zip_target = args.export_zip
        zip_src = report_dir or args.csv_pack
        if zip_src:
            export_zip_pack(zip_src, zip_target)
        else:
            console.print("[yellow]--export-zip requires --report-pack or --csv-pack[/yellow]")

    if args.export_bh:
        export_bloodhound_compatible(G)
    if args.dot:
        export_to_dot(G, args.dot, args.domain)
    if getattr(args, "graphml", None):
        export_graphml(G, args.graphml, args.domain)
    if getattr(args, "tasks", None):
        export_dir = args.tasks_out or os.path.join(os.getcwd(), "task-reports")
        try:
            run_tasks_for_cli(
                [path for group in args.tasks for path in group],
                G,
                export_dir,
                strict=bool(getattr(args, "tasks_strict", False)),
                fmt_override=getattr(args, "tasks_format", None),
                owned=getattr(args, "owned", None),
                domain_filter=args.domain,
            )
        except (TaskListError, TaskQueryError, OSError) as exc:
            console.print(f"[red]--tasks failed: {exc}[/red]")
            sys.exit(2)

    # Suppressions, baseline diff, SARIF, tickets, snapshots, plugin detectors
    suppressions = SuppressionSet()
    if getattr(args, "suppress", None):
        try:
            suppressions = load_suppressions(args.suppress)
            console.print(
                f"[dim]Suppressions: {len(suppressions)} entry(ies) from {args.suppress}[/dim]"
            )
        except (OSError, ValueError) as exc:
            console.print(f"[red]--suppress: {exc}[/red]")
            sys.exit(2)
    if getattr(args, "baseline", None):
        try:
            diff = diff_findings_against_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            console.print(f"[red]--baseline: {exc}[/red]")
            sys.exit(2)
        print_baseline_diff(diff)
        baseline_supp = SuppressionSet.from_baseline(args.baseline)
        known_suppressed = baseline_supp.is_suppressed
        remaining = [
            f for f in apply_suppressions(global_findings, suppressions)
            if not known_suppressed(f[1], f[2])
        ]
    else:
        remaining = apply_suppressions(global_findings, suppressions)
    plugins = []
    if getattr(args, "plugins_dir", None):
        try:
            plugins = load_plugin_detectors(args.plugins_dir)
        except OSError as exc:
            console.print(f"[red]--plugins-dir: {exc}[/red]")
            sys.exit(2)
        if plugins:
            run_plugin_detectors(plugins, G)
            # Plugin findings are subject to the same suppression rules
            remaining = apply_suppressions(global_findings, suppressions)

    if getattr(args, "export", None) == "sarif":
        export_sarif(
            G,
            "bloodbash.sarif",
            findings=remaining,
            suppressions=suppressions,
            domain_filter=args.domain,
        )
    if getattr(args, "tickets", None):
        export_tickets(G, args.tickets, min_score=int(getattr(args, "ticket_min_score", 8)))
    if getattr(args, "snapshot", False):
        save_findings_snapshot(G, cache_dir=getattr(args, "cache_dir", None))
    print_prioritized_findings(
        show_all=bool(getattr(args, "all_findings", False)),
        findings=remaining,
    )
    if len(remaining) != len(global_findings):
        console.print(
            f"[dim]{len(global_findings) - len(remaining)} finding(s) hidden by "
            f"suppressions/baseline[/dim]"
        )
    if getattr(args, "explain", None):
        explain_finding(args.explain, G)
        return
    if getattr(args, "trend", False):
        trend = compare_latest_two_snapshots(getattr(args, "cache_dir", None))
        if not trend:
            console.print("[yellow]Trend needs at least two --snapshot runs[/yellow]")
        else:
            console.print(
                f"[bold]Trend[/bold]: {len(trend['new'])} new · "
                f"{len(trend['resolved'])} resolved"
            )
            for cat, det in trend["new"][:20]:
                console.print(f"  [red]+[/red] {cat}: {det}")
            for cat, det in trend["resolved"][:20]:
                console.print(f"  [green]-[/green] {cat}: {det}")
    gate_code = evaluate_findings_gate(
        getattr(args, "fail_on_severity", None),
        findings=remaining,
        suppressions=suppressions,
    )
    elapsed = time.time() - start_time
    logger.info("Completed in %.2f seconds with %d findings", elapsed, len(global_findings))
    console.print(f"\n[italic green]Completed in {elapsed:.2f} seconds[/italic green]")
    console.rule(
        f"[bold cyan]BloodBash by {__org__}[/bold cyan]  ·  [dim]{__org_url__}[/dim]",
        style="cyan",
    )
    print_approachability_footer(auto_default=auto_default_quick_wins)
    if DEBUG:
        console.print(f"[bold blue]DEBUG: Total findings: {len(global_findings)}[/bold blue]")
    if gate_code:
        console.print(
            f"[bold red]Severity gate failed[/bold red]: findings at or above "
            f"severity {args.fail_on_severity}"
        )
        sys.exit(gate_code)

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        try:
            console.print("\n[yellow]Interrupted by user[/yellow]")
        except Exception:
            pass
        sys.exit(130)
