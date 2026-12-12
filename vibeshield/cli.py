"""Typer + Rich CLI for vibeshield."""

import asyncio
import sys
import shutil
from pathlib import Path
from typing import Optional, List
import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.box import DOUBLE, ROUNDED

try:
    import pyperclip
    HAS_CLIPBOARD = True
except ImportError:
    HAS_CLIPBOARD = False

from .cloak import cloak_env, uncloak_env, run_with_secrets, list_cloaked, init_project
from .scanner import Scanner, scan_and_probe
from .reporter import generate_report, print_report, save_report, SEVERITY_WEIGHTS, SEVERITY_WEIGHTS_STR
from .scanner import Severity

app = typer.Typer(
    name="vibeshield",
    help="Secret cloaking and indie pre-launch security scanning",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()

SEVERITY_CONFIG = {
    "critical": {"label": "CRITICAL", "color": "red", "icon": "🔴"},
    "high": {"label": "HIGH", "color": "magenta", "icon": "🟠"},
    "medium": {"label": "MEDIUM", "color": "yellow", "icon": "🟡"},
    "low": {"label": "LOW", "color": "blue", "icon": "🔵"},
    "info": {"label": "INFO", "color": "cyan", "icon": "ℹ️"},
}

CATEGORY_BARS = [
    ("Secrets", ["PUBLIC_SECRET", "BUNDLE_SECRET", "HARDCODED_SECRET"], "🔐"),
    ("Auth", ["MISSING_AUTH", "TRUSTING_CLIENT_ID"], "🔑"),
    ("Rate Limits", ["MISSING_RATE_LIMIT"], "⚡"),
    ("Headers", ["MISSING_HEADER", "MISSING_CSP", "MISSING_HSTS", "WILDCARD_CORS"], "🛡️"),
    ("Webhooks", ["MISSING_STRIPE_SIGNATURE"], "🪝"),
    ("Injection", ["SQL_INJECTION"], "💉"),
]


def _category_score(findings, rules):
    relevant = [f for f in findings if any(f["rule_id"].startswith(r) for r in rules)]
    if not relevant:
        return 100
    deduction = sum(SEVERITY_WEIGHTS_STR.get(f["severity"], 0) for f in relevant)
    return max(0, 100 - deduction)


def _render_score_banner(score, grade):
    color = "green" if score >= 80 else "yellow" if score >= 60 else "red"
    bar_width = 40
    filled = int(bar_width * score / 100)
    bar = "█" * filled + "░" * (bar_width - filled)
    banner = Panel(
        f"\n[bold {color}]Launch Readiness Score: {score}/100  (Grade {grade})[/bold {color}]\n"
        f"[{color}]{bar}[/{color}] {score}%\n",
        title="🛡️  vibeshield",
        box=DOUBLE,
        border_style=color,
        padding=(1, 2),
    )
    console.print(banner)


def _render_category_bars(findings):
    table = Table(show_header=False, box=None, padding=(0, 1))
    table.add_column("Category", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Bar")

    for label, rules, icon in CATEGORY_BARS:
        score = _category_score(findings, rules)
        color = "green" if score >= 80 else "yellow" if score >= 60 else "red"
        bar_width = 20
        filled = int(bar_width * score / 100)
        bar = "█" * filled + "░" * (bar_width - filled)
        table.add_row(f"{icon}  {label}", f"[{color}]{score}%[/{color}]", f"[{color}]{bar}[/{color}]")

    console.print(table)
    console.print()


def _render_findings_table(findings, show_fix_prompts=False):
    if not findings:
        console.print(Panel("[green]✓ No vulnerabilities found[/green]", box=ROUNDED, border_style="green"))
        return

    table = Table(box=ROUNDED, show_lines=True)
    table.add_column("Severity", width=10)
    table.add_column("Rule", style="bold cyan", width=28)
    table.add_column("File:Line", style="dim", width=32)
    table.add_column("CWE", width=8)
    table.add_column("Summary", width=50)

    for f in sorted(findings, key=lambda x: SEVERITY_WEIGHTS_STR.get(x["severity"], 0), reverse=True):
        cfg = SEVERITY_CONFIG.get(f["severity"], SEVERITY_CONFIG["info"])
        sev_text = Text(f"{cfg['icon']} {cfg['label']}", style=cfg['color'])
        cwe = f["cwe_id"] or "—"
        file_line = f"{Path(f['file_path']).name}:{f['line_number']}"
        summary = f["description"][:75] + ("…" if len(f["description"]) > 75 else "")
        table.add_row(sev_text, f["rule_id"], file_line, cwe, summary)

    console.print(table)

    if show_fix_prompts:
        console.print("\n[bold]📋 AI Fix Prompts[/bold]\n")
        for f in sorted(findings, key=lambda x: SEVERITY_WEIGHTS_STR.get(x["severity"], 0), reverse=True)[:10]:
            cfg = SEVERITY_CONFIG.get(f["severity"], SEVERITY_CONFIG["info"])
            console.print(Panel(
                f["fix_prompt"],
                title=f"[bold]{cfg['icon']} {f['rule_id']}[/bold]  [dim]{Path(f['file_path']).name}:{f['line_number']}[/dim]",
                box=ROUNDED,
                border_style=cfg['color'],
            ))


@app.command()
def cloak(
    env_path: str = typer.Option(".env", "--env", "-e", help="Path to .env file"),
):
    """Move real secrets to OS Keychain/encrypted vault, rewrite .env with shadow tokens."""
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Cloaking secrets...", total=None)
            cloaked = cloak_env(env_path)
            progress.update(task, completed=True)

        if not cloaked:
            console.print("[yellow]No secrets to cloak (already shadowed or empty)[/yellow]")
            return

        console.print(f"[green]✓ Cloaked {len(cloaked)} secret(s)[/green]")
        table = Table(box=ROUNDED)
        table.add_column("Key", style="bold")
        table.add_column("Shadow Token", style="dim cyan")
        for k, v in cloaked.items():
            table.add_row(k, v)
        console.print(table)

    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)


@app.command()
def uncloak(
    env_path: str = typer.Option(".env", "--env", "-e", help="Path to .env file"),
):
    """Restore real values from vault/keyring back to .env."""
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Uncloaking secrets...", total=None)
            restored = uncloak_env(env_path)
            progress.update(task, completed=True)

        console.print(f"[green]✓ Restored {len(restored)} value(s)[/green]")

    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)


@app.command()
def run(
    cmd: List[str] = typer.Argument(..., help="Command to run with real secrets injected"),
    env_path: str = typer.Option(".env", "--env", "-e", help="Path to .env file"),
):
    """Spawn subprocess with real secrets injected, streaming output with redaction."""
    try:
        result = run_with_secrets(cmd, env_path)
        sys.exit(result.returncode)
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted[/yellow]")
        raise typer.Exit(130)


@app.command()
def scan(
    path: str = typer.Argument(".", help="Project root to scan"),
    probe: Optional[str] = typer.Option(None, "--probe", "-p", help="Probe live URL (e.g. http://localhost:3000)"),
    json_output: bool = typer.Option(False, "--json", help="Output JSON report"),
    sarif_output: bool = typer.Option(False, "--sarif", help="Output SARIF report"),
    save: bool = typer.Option(False, "--save", help="Save reports to ./vibeshield-report.json/.sarif"),
    fix_prompts: bool = typer.Option(False, "--fix-prompts", help="Print copy-pasteable AI fix prompts"),
    copy: bool = typer.Option(False, "--copy", help="Copy first fix prompt to clipboard (requires pyperclip)"),
):
    """Static scan + optional live probe for security issues."""
    async def _run():
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=None)
            result = await scan_and_probe(path, probe)
            progress.update(task, completed=True)

        report = generate_report(result)

        if json_output or sarif_output:
            print_report(report, json_output, sarif_output)
        else:
            # Rich terminal report
            _render_score_banner(report.score, report.grade)
            _render_category_bars(report.findings)
            _render_findings_table(report.findings, show_fix_prompts=fix_prompts)

            # Summary
            by_sev = report.by_severity
            parts = []
            for sev in ["critical", "high", "medium", "low", "info"]:
                if by_sev.get(sev, 0):
                    cfg = SEVERITY_CONFIG[sev]
                    parts.append(f"[{cfg['color']}]{cfg['icon']} {by_sev[sev]} {cfg['label']}[/{cfg['color']}]")
            console.print(f"\n{'  '.join(parts)}  •  {len(report.findings)} total findings")

            # Recommendations
            console.print("\n[bold]Recommendations:[/bold]")
            for i, rec in enumerate(report.recommendations, 1):
                console.print(f"  {i}. {rec}")

        if save:
            files = save_report(report)
            console.print(f"\n[green]Reports saved:[/green]")
            for fmt, fpath in files.items():
                console.print(f"  {fmt}: {fpath}")

        if copy and HAS_CLIPBOARD and report.findings:
            top_fix = sorted(report.findings, key=lambda x: SEVERITY_WEIGHTS.get(x.severity, 0), reverse=True)[0].fix_prompt
            pyperclip.copy(top_fix)
            console.print("[green]✓ Copied top fix prompt to clipboard[/green]")
        elif copy and not HAS_CLIPBOARD:
            console.print("[yellow]pyperclip not installed; cannot copy to clipboard[/yellow]")

        if report.score < 70:
            raise typer.Exit(1)

    asyncio.run(_run())


@app.command(name="status")
def status_cmd(
    env_path: str = typer.Option(".env", "--env", "-e", help="Path to .env file"),
):
    """Show cloaked .env keys and their shadow tokens in a clean table."""
    try:
        cloaked = list_cloaked(env_path)
        if not cloaked:
            console.print(Panel("[yellow]No cloaked secrets found[/yellow]", title="🔐 Secret Status", box=ROUNDED, border_style="yellow"))
            return

        table = Table(title="🔐 Cloaked Secrets", box=ROUNDED, show_lines=True)
        table.add_column("Key", style="bold")
        table.add_column("Shadow Token", style="cyan")
        for k, v in cloaked.items():
            table.add_row(k, v)

        console.print(table)
        console.print(f"\n[green]Total: {len(cloaked)} secret(s) protected[/green]")

    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)


@app.command()
def list(
    env_path: str = typer.Option(".env", "--env", "-e", help="Path to .env file"),
):
    """Alias for status."""
    status_cmd(env_path)


@app.command()
def init(
    path: str = typer.Argument(".", help="Project root to initialize"),
    cloak: bool = typer.Option(False, "--cloak", "-c", help="Run cloak after init if .env exists"),
):
    """Initialize vibeshield in a project: creates .gitignore, .cursorignore, .opencodeignore."""
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Initializing vibeshield...", total=None)
            result = init_project(path, run_cloak=cloak)
            progress.update(task, completed=True)
        
        # Results table
        table = Table(title="🛡️  vibeshield init", box=ROUNDED, show_lines=True)
        table.add_column("File", style="bold")
        table.add_column("Status", style="bold")
        
        for key, label in [
            ("gitignore_modified", ".gitignore"),
            ("cursorignore_modified", ".cursorignore"),
            ("opencodeignore_modified", ".opencodeignore"),
        ]:
            status = "✓ Updated" if result[key] else "✓ Existed"
            table.add_row(label, f"[green]{status}[/green]")
        
        if cloak and result["cloak_result"] is not None:
            cloaked = result["cloak_result"]
            table.add_row("cloak", f"[green]✓ Cloaked {len(cloaked)} secret(s)[/green]")
        elif cloak:
            table.add_row("cloak", "[yellow]No .env found[/yellow]")
        
        console.print(table)
        console.print("\n[green]✓ vibeshield initialized[/green]")
        
    except Exception as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)


@app.command()
def mcp():
    """Start MCP server for AI coding agents (OpenCode, Claude Code, Cursor)."""
    console.print("[green]Starting vibeshield MCP server...[/green]")
    from .mcp_server import main as mcp_main
    asyncio.run(mcp_main())


def main():
    app()


if __name__ == "__main__":
    main()