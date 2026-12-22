"""
Rich-based display helpers for CLI output.

Provides progress bars, result tables, scan reports,
and mapping display using the Rich library.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from anon.domain.models import (
    FileProcessingResult,
    MappingDatabase,
    ProjectProcessingResult,
    ScanResult,
)

console = Console()
error_console = Console(stderr=True, style="bold red")


def make_progress() -> Progress:
    """Create a Rich progress bar for file processing."""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    )


def print_file_result(result: FileProcessingResult, verbose: bool = False) -> None:
    """Print a single file processing result."""
    rel = result.dest_path.name
    if result.skipped:
        if verbose:
            console.print(f"  [dim]SKIP[/dim]  {rel}  [dim]{result.skip_reason}[/dim]")
    elif result.success:
        if result.replacements_made > 0:
            console.print(
                f"  [green]OK[/green]   {rel}  "
                f"[yellow]{result.replacements_made} replacement(s)[/yellow]"
            )
        elif verbose:
            console.print(f"  [green]OK[/green]   {rel}")
    else:
        console.print(f"  [red]FAIL[/red] {rel}  [red]{result.error}[/red]")


def print_project_summary(result: ProjectProcessingResult, operation: str = "Anonymize") -> None:
    """Print a summary table after processing a project."""
    table = Table(title=f"{operation} Summary", show_header=True, header_style="bold cyan")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="bold")

    table.add_row("Total files discovered", str(result.total_files))
    table.add_row("Files processed", f"[green]{result.processed_files}[/green]")
    table.add_row("Files skipped", str(result.skipped_files))
    table.add_row(
        "Files failed",
        f"[red]{result.failed_files}[/red]" if result.failed_files else "0",
    )
    if result.total_replacements > 0:
        table.add_row("Total replacements", f"[yellow]{result.total_replacements}[/yellow]")
    if result.mapping_path:
        table.add_row("Mapping file", str(result.mapping_path))

    console.print()
    console.print(table)


def print_scan_result(result: ScanResult, source: Path) -> None:
    """Print a detailed scan report."""
    console.print()
    console.print(
        Panel(
            f"[bold]Scan Report[/bold]: [cyan]{source}[/cyan]",
            style="blue",
        )
    )

    # Summary table
    summary = Table(show_header=False)
    summary.add_column("Metric", style="cyan")
    summary.add_column("Value", justify="right", style="bold")
    summary.add_row("Files checked", str(result.total_files - result.unchecked_files))
    summary.add_row("Unchecked files", str(result.unchecked_files))
    summary.add_row(
        "Files with sensitive data",
        f"[yellow]{result.files_with_sensitive_data}[/yellow]",
    )
    summary.add_row("Total matches found", f"[red]{result.total_matches}[/red]")
    console.print(summary)

    if not result.matches_by_category:
        if result.unchecked_files:
            return
        console.print("\n[green]No sensitive data detected.[/green]")
        return

    # By category
    console.print()
    cat_table = Table(title="Matches by Category", header_style="bold magenta")
    cat_table.add_column("Category", style="magenta")
    cat_table.add_column("Count", justify="right", style="bold")

    for category, count in sorted(
        result.matches_by_category.items(), key=lambda x: x[1], reverse=True
    ):
        cat_table.add_row(category, str(count))
    console.print(cat_table)

    # Per-file breakdown
    if result.file_matches:
        console.print()
        file_table = Table(title="Files with Sensitive Data", header_style="bold yellow")
        file_table.add_column("File", style="yellow")
        file_table.add_column("Matches", justify="right")
        file_table.add_column("Categories")

        for file_path, matches in sorted(
            result.file_matches.items(), key=lambda x: len(x[1]), reverse=True
        ):
            cats = ", ".join(sorted({m.category.value for m in matches}))
            file_table.add_row(
                str(Path(file_path).name),
                str(len(matches)),
                cats,
            )
        console.print(file_table)


def print_mapping(mapping: MappingDatabase) -> None:
    """Display the mapping database as a Rich table."""
    if not mapping.entries:
        console.print("[yellow]No mapping entries found.[/yellow]")
        return

    table = Table(
        title=f"Mapping Database — {len(mapping.entries)} entries",
        header_style="bold cyan",
    )
    table.add_column("Original", style="red", no_wrap=False, max_width=50)
    table.add_column("Anonymized", style="green", no_wrap=False, max_width=40)
    table.add_column("Category", style="magenta")

    for entry in sorted(mapping.entries.values(), key=lambda e: e.category.value):
        # Truncate very long originals for display
        orig = entry.original
        if len(orig) > 60:
            orig = orig[:57] + "..."
        table.add_row(orig, entry.anonymized, entry.category.value)

    console.print()
    console.print(table)


def print_error(message: str) -> None:
    """Print an error message to stderr."""
    error_console.print(f"[bold red]Error:[/bold red] {message}")


def print_success(message: str) -> None:
    """Print a success message."""
    console.print(f"[bold green]✓[/bold green] {message}")


def print_warning(message: str) -> None:
    """Print a warning message."""
    console.print(f"[bold yellow]⚠[/bold yellow]  {message}")
