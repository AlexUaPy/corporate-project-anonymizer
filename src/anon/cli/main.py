"""
Enterprise-grade CLI for the anonymization tool.

Commands:
    anon anonymize <src> <dst>   — Anonymize a project directory
    anon restore   <src> <dst>   — Restore an anonymized project
    anon scan      <src>         — Scan without modifying
    anon validate-rules          — Validate a rules config file
    anon show-mapping <src>      — Display mapping database
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated, Optional

import typer

from anon.application.service import SAFE_THRESHOLD, AnonymizationService
from anon.cli.display import (
    console,
    print_error,
    print_file_result,
    print_mapping,
    print_project_summary,
    print_scan_result,
    print_success,
    print_warning,
    make_progress,
)
from anon.domain.models import FileProcessingResult, ProcessingMode
from anon.infrastructure.mapping_store import load_mapping
from anon.rules.config import RulesConfig
from anon.rules.loader import load_rules
from anon.utils.logging import setup_logging

app = typer.Typer(
    name="anon",
    help=(
        "[bold cyan]anon[/bold cyan] — Offline corporate project anonymizer\n\n"
        "Reversibly anonymize sensitive data before sharing with AI systems.\n"
        "All processing is 100% local. No data leaves your machine."
    ),
    rich_markup_mode="rich",
    add_completion=False,
    no_args_is_help=True,
)

# ── Shared option types ───────────────────────────────────────────────────────

ConfigOption = Annotated[
    Optional[Path],
    typer.Option(
        "--config",
        "-c",
        help="Path to custom rules YAML config file.",
        metavar="FILE",
    ),
]
VerboseOption = Annotated[
    bool,
    typer.Option("--verbose", "-v", help="Enable verbose/debug output."),
]
WorkersOption = Annotated[
    int,
    typer.Option("--workers", "-w", help="Number of parallel worker threads.", min=1, max=32),
]


def _load_config(config_path: Optional[Path]) -> RulesConfig:
    """Load config or return empty config."""
    if config_path is None:
        return RulesConfig.empty()
    try:
        return load_rules(config_path)
    except ValueError as e:
        print_error(str(e))
        raise typer.Exit(1)


# ── anonymize command ─────────────────────────────────────────────────────────


@app.command("anonymize")
def cmd_anonymize(
    source: Annotated[Path, typer.Argument(help="Source project directory to anonymize.")],
    dest: Annotated[Path, typer.Argument(help="Destination directory for anonymized output.")],
    config: ConfigOption = None,
    verbose: VerboseOption = False,
    workers: WorkersOption = 4,
    safe: Annotated[bool, typer.Option("--safe", help="Safe mode: conservative replacements.")] = False,
    interactive: Annotated[
        bool, typer.Option("--interactive", "-i", help="Preview changes before applying.")
    ] = False,
) -> None:
    """
    Anonymize a project directory.

    Copies and transforms files into the destination directory,
    replacing sensitive corporate data with deterministic placeholders.
    A mapping file is saved for later restoration.

    Example:
        anon anonymize ./my-project ./my-project.anon
    """
    setup_logging(verbose)

    source = source.resolve()
    dest = dest.resolve()

    if not source.exists():
        print_error(f"Source does not exist: {source}")
        raise typer.Exit(1)

    rules = _load_config(config)

    if safe and interactive:
        raise typer.BadParameter("--safe and --interactive cannot be combined")
    if safe:
        print_warning(f"Confidence >= {SAFE_THRESHOLD:.2f} only. Lower-confidence values "
                      "may remain visible. Review output manually.")

    def confirm(summary: str, details: list[str]) -> bool:
        typer.echo(summary)
        for line in details:
            typer.echo(f"  {line}")
        try:
            return typer.confirm("Apply this plan?", default=False)
        except (typer.Abort, EOFError):
            return False

    mode = ProcessingMode.SAFE if safe else (
        ProcessingMode.INTERACTIVE if interactive else ProcessingMode.AUTOMATIC
    )

    console.print(
        f"\n[bold cyan]Anonymizing[/bold cyan] [yellow]{source}[/yellow] "
        f"→ [green]{dest}[/green]"
    )
    if mode != ProcessingMode.AUTOMATIC:
        console.print(f"  Mode: [bold]{mode.value}[/bold]")

    service = AnonymizationService(
        rules_config=rules,
        mode=mode,
        confirm_callback=confirm if interactive else None,
        workers=workers,
        verbose=verbose,
    )

    processed_results: list[FileProcessingResult] = []

    with make_progress() as progress:
        task = progress.add_task("Processing files...", total=None)

        def on_file_done(result: FileProcessingResult) -> None:
            processed_results.append(result)
            progress.advance(task)
            if verbose or not result.success:
                print_file_result(result, verbose)

        try:
            summary = service.anonymize_project(source, dest, progress_callback=on_file_done)
        except ValueError as e:
            print_error(str(e))
            raise typer.Exit(1)
        except Exception as e:
            print_error(f"Unexpected error: {e}")
            if verbose:
                import traceback
                traceback.print_exc()
            raise typer.Exit(1)

    print_project_summary(summary, "Anonymize")

    if summary.failed_files:
        print_warning(f"{summary.failed_files} file(s) failed to process.")
        raise typer.Exit(2)

    print_success(f"Bundle created. Run export-ai on {dest} before sharing.")
    print_warning("Keep the result root and private mapping confidential. "
                  "Binary files are excluded. PDFs are text-only.")


# ── restore command ───────────────────────────────────────────────────────────


@app.command("restore")
def cmd_restore(
    source: Annotated[Path, typer.Argument(help="Anonymized project directory to restore.")],
    dest: Annotated[Path, typer.Argument(help="Destination directory for restored output.")],
    config: ConfigOption = None,
    verbose: VerboseOption = False,
    workers: WorkersOption = 4,
) -> None:
    """
    Restore an anonymized project to its original values.

    Reads the mapping file from the source directory and reverses
    all anonymization replacements.

    Example:
        anon restore ./my-project.anon ./my-project.restored
    """
    setup_logging(verbose)

    source = source.resolve()
    dest = dest.resolve()

    if not source.exists():
        print_error(f"Source does not exist: {source}")
        raise typer.Exit(1)

    console.print(
        f"\n[bold cyan]Restoring[/bold cyan] [yellow]{source}[/yellow] "
        f"→ [green]{dest}[/green]"
    )

    rules = _load_config(config)
    service = AnonymizationService(rules_config=rules, workers=workers, verbose=verbose)

    with make_progress() as progress:
        task = progress.add_task("Restoring files...", total=None)

        def on_file_done(result: FileProcessingResult) -> None:
            progress.advance(task)
            if verbose or not result.success:
                print_file_result(result, verbose)

        try:
            summary = service.restore_project(source, dest, progress_callback=on_file_done)
        except (FileNotFoundError, ValueError) as e:
            print_error(str(e))
            raise typer.Exit(1)
        except Exception as e:
            print_error(f"Unexpected error: {e}")
            raise typer.Exit(1)

    print_project_summary(summary, "Restore")

    if summary.failed_files:
        print_warning(f"{summary.failed_files} file(s) failed.")
        raise typer.Exit(2)

    print_success("Restore complete.")


# ── scan command ──────────────────────────────────────────────────────────────


@app.command("scan")
def cmd_scan(
    source: Annotated[Path, typer.Argument(help="Project directory to scan.")],
    config: ConfigOption = None,
    verbose: VerboseOption = False,
) -> None:
    """
    Scan a project for sensitive data without modifying anything.

    Useful for auditing what would be anonymized before running
    the full anonymization.

    Example:
        anon scan ./my-project --config rules.yaml
    """
    setup_logging(verbose)
    source = source.resolve()

    if not source.exists():
        print_error(f"Source does not exist: {source}")
        raise typer.Exit(1)

    console.print(f"\n[bold cyan]Scanning[/bold cyan] [yellow]{source}[/yellow] ...")

    rules = _load_config(config)
    service = AnonymizationService(rules_config=rules, verbose=verbose)

    try:
        result = service.scan_project(source)
    except Exception as e:
        print_error(str(e))
        raise typer.Exit(2) from e

    print_scan_result(result, source)
    if result.unchecked_files:
        print_warning(f"Incomplete scan: {result.unchecked_files} unchecked file(s).")
        raise typer.Exit(2)

    # Exit code 1 if sensitive data was found (useful in CI pipelines)
    if result.total_matches > 0:
        raise typer.Exit(1)


# ── validate-rules command ────────────────────────────────────────────────────


@app.command("validate-rules")
def cmd_validate_rules(
    config: Annotated[Path, typer.Argument(help="Path to rules YAML config file.")],
) -> None:
    """
    Validate a custom rules configuration file.

    Reports any syntax or semantic errors in the YAML config.

    Example:
        anon validate-rules ./rules.yaml
    """
    if not config.exists():
        print_error(f"Config file not found: {config}")
        raise typer.Exit(1)

    rules = _load_config(config)
    print_success(f"Config file is valid: {config}")
    console.print(f"  Usernames: {len(rules.usernames)}")
    console.print(f"  Company names: {len(rules.company_names)}")
    console.print(f"  Domains:       {len(rules.domains)}")
    console.print(f"  Custom regex:  {len(rules.custom_regex)}")


@app.command("show-mapping")
def cmd_show_mapping(
    source: Annotated[
        Path, typer.Argument(help="Anonymized project directory containing mapping file.")
    ],
    export: Annotated[
        Optional[Path],
        typer.Option("--export", "-e", help="Export mapping as JSON to this file."),
    ] = None,
) -> None:
    """
    Display the anonymization mapping database.

    Shows the full original→anonymized mapping for an anonymized project.
    Optionally exports the simplified mapping to a JSON file.

    Example:
        anon show-mapping ./my-project.anon
        anon show-mapping ./my-project.anon --export mapping.json
    """
    source = source.resolve()

    try:
        mapping = load_mapping(source)
    except (FileNotFoundError, ValueError) as e:
        print_error(str(e))
        raise typer.Exit(1)

    if export:
        export = export.resolve()
        root = source.parent if source.name.casefold() == "private" else source
        if export.is_relative_to((root / "share").resolve()) or export.exists():
            print_error("Choose a new private export path outside share.")
            raise typer.Exit(2)
    print_mapping(mapping)

    if export:
        import json
        simple = mapping.to_simple_dict()
        with export.open("x", encoding="utf-8") as stream:
            json.dump(simple, stream, indent=2, ensure_ascii=False)
        print_success(f"Mapping exported to: {export}")


# ── version command ───────────────────────────────────────────────────────────


@app.command("version")
def cmd_version() -> None:
    """Show the current version of anon."""
    from anon import __version__
    console.print(f"[bold cyan]anon[/bold cyan] v{__version__}")
    console.print("Offline corporate project anonymizer")
    console.print("No data ever leaves your machine.")


@app.command("export-ai")
def cmd_export_ai(bundle: Path, dest: Path) -> None:
    """Check a local bundle and create a ZIP without sending it anywhere."""
    from anon.application.gate import export_ai
    try:
        report = export_ai(bundle, dest)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        typer.echo(f"Export blocked ({type(exc).__name__}). Check bundle and destination.", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"Export {report['status']}. Findings: {len(report['issues'])}. See private-review.json.")
    if report["status"] == "blocked":
        raise typer.Exit(1)


@app.command("restore-edited")
def cmd_restore_edited(bundle: Path, edited: Path, original: Path, dest: Path,
                       allow_removals: bool = typer.Option(False, "--allow-removals")) -> None:
    """Restore a complete edited copy into a new private review directory."""
    from anon.application.edited import restore_edited
    try:
        report = restore_edited(bundle, edited, original, dest, allow_removals=allow_removals)
    except (ValueError, OSError, SyntaxError) as exc:
        typer.echo(f"Restore blocked ({type(exc).__name__}): {exc}", err=True)
        raise typer.Exit(1) from exc
    if report["risks"]:
        typer.echo("Check risks in review.json before applying the patch.", err=True)
    typer.echo(f"Private review ready. Changed paths: {len(report['changes'])}")


def main() -> None:
    """Main entrypoint."""
    app()


if __name__ == "__main__":
    main()
