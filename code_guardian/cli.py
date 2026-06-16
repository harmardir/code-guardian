"""Code Guardian CLI entrypoint."""
from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich import box

from code_guardian.models import ScanResult, Severity
from code_guardian.scanner import scan_repositories

app = typer.Typer(
    name="code-guardian",
    help="Scan Git repositories for vulnerabilities using Trivy.",
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


def _setup_logging(verbose: bool) -> None:
    """
    Configure structured logging.
    - INFO by default: shows scan progress without overwhelming output
    - DEBUG with --verbose: shows Trivy commands, API calls, etc.
    - We use RichHandler so logs are readable alongside Rich's table output.
    """
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[
            RichHandler(
                console=err_console,
                show_path=False,
                rich_tracebacks=True,
            )
        ],
    )


def _severity_color(sev: str) -> str:
    colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "UNKNOWN": "dim",
    }
    return colors.get(sev.upper(), "white")


def _print_summary(results: list[ScanResult]) -> None:
    """Print a Rich summary table to stdout."""
    table = Table(
        title="Code Guardian — Scan Summary",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold blue",
    )

    table.add_column("Repository", style="bold", min_width=25)
    table.add_column("Stars ⭐", justify="right")
    table.add_column("Forks 🍴", justify="right")
    table.add_column("CRITICAL", justify="right", style="bold red")
    table.add_column("HIGH", justify="right", style="red")
    table.add_column("MEDIUM", justify="right", style="yellow")
    table.add_column("LOW", justify="right", style="cyan")
    table.add_column("Total", justify="right", style="bold")
    table.add_column("Status")

    for r in results:
        if not r.success:
            table.add_row(
                r.repo_name,
                "-", "-", "-", "-", "-", "-", "-",
                f"[bold red]FAILED[/bold red]: {r.error or 'unknown error'}",
            )
            continue

        pop = r.popularity
        stars = str(pop.stars) if pop else "-"
        forks = str(pop.forks) if pop else "-"
        c = r.severity_counts

        status = "[bold green]✓ OK[/bold green]"
        if c.CRITICAL > 0:
            status = "[bold red]⚠ CRITICAL[/bold red]"
        elif c.HIGH > 0:
            status = "[red]⚠ HIGH[/red]"

        table.add_row(
            r.repo_name,
            stars,
            forks,
            str(c.CRITICAL) if c.CRITICAL else "[dim]0[/dim]",
            str(c.HIGH) if c.HIGH else "[dim]0[/dim]",
            str(c.MEDIUM) if c.MEDIUM else "[dim]0[/dim]",
            str(c.LOW) if c.LOW else "[dim]0[/dim]",
            str(c.total()),
            status,
        )

    console.print()
    console.print(table)
    console.print()

    # Print output file locations
    for r in results:
        if r.result_file_path:
            console.print(f"  📄 [dim]{r.repo_name}[/dim] → [blue]{r.result_file_path}[/blue]")
        if r.graph_output_path:
            console.print(f"  📊 [dim]{r.repo_name}[/dim] → [blue]{r.graph_output_path}[/blue]")

    console.print()


@app.command()
def scan(
    repos: list[str] = typer.Argument(
        ...,
        help="One or more Git repository URLs to scan.",
        metavar="REPO_URL",
    ),
    output_dir: Path = typer.Option(
        Path("./output"),
        "--output", "-o",
        help="Directory to write result files and graphs.",
    ),
    github_token: Optional[str] = typer.Option(
        None,
        "--github-token", "-t",
        envvar="GITHUB_TOKEN",
        help="GitHub personal access token (increases API rate limit).",
        show_default=False,
    ),
    max_concurrent: int = typer.Option(
        3,
        "--concurrency", "-c",
        help="Maximum number of repositories to scan concurrently.",
        min=1,
        max=10,
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose", "-v",
        help="Enable debug logging.",
    ),
    fail_on_critical: bool = typer.Option(
        False,
        "--fail-on-critical",
        help="Exit with code 2 if any CRITICAL vulnerabilities are found.",
    ),
) -> None:
    """
    Scan one or more Git repositories for vulnerabilities.

    Examples:

      code-guardian https://github.com/OWASP/NodeGoat

      code-guardian https://github.com/OWASP/NodeGoat https://github.com/OWASP/railsgoat -o ./results

      code-guardian https://github.com/OWASP/NodeGoat --fail-on-critical
    """
    _setup_logging(verbose)

    if not repos:
        err_console.print("[red]Error:[/red] At least one repository URL is required.")
        raise typer.Exit(code=1)

    output_dir.mkdir(parents=True, exist_ok=True)

    console.print(f"\n[bold blue]Code Guardian[/bold blue] — scanning {len(repos)} repositor{'y' if len(repos) == 1 else 'ies'}...\n")

    try:
        results = asyncio.run(
            scan_repositories(
                repo_urls=repos,
                output_dir=output_dir,
                github_token=github_token,
                max_concurrent=max_concurrent,
            )
        )
    except KeyboardInterrupt:
        err_console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        raise typer.Exit(code=130)
    except Exception as e:
        err_console.print(f"[bold red]Fatal error:[/bold red] {e}")
        raise typer.Exit(code=1)

    _print_summary(results)

    # Exit codes:
    # 0 — success, no issues
    # 1 — tool error (bad args, fatal failure)
    # 2 — scan succeeded but critical vulnerabilities found (when --fail-on-critical)
    # 3 — one or more repos failed to scan
    failed = [r for r in results if not r.success]
    has_criticals = any(r.severity_counts.CRITICAL > 0 for r in results if r.success)

    if failed:
        err_console.print(f"[yellow]Warning:[/yellow] {len(failed)} repository scan(s) failed.")

    if fail_on_critical and has_criticals:
        err_console.print("[bold red]CRITICAL vulnerabilities detected. Exiting with code 2.[/bold red]")
        raise typer.Exit(code=2)

    if failed and not any(r.success for r in results):
        raise typer.Exit(code=3)


def main():
    app()


if __name__ == "__main__":
    main()
