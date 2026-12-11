"""Rich terminal UI with a complete standard-library fallback."""

from __future__ import annotations

import shutil
from typing import Any, Iterable, Optional, Sequence

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.table import Table

    RICH_AVAILABLE = True
except Exception:  # Rich is optional; Termux installs can be constrained.
    Console = Panel = Progress = SpinnerColumn = TextColumn = Table = None  # type: ignore
    RICH_AVAILABLE = False


class TerminalUI:
    def __init__(self):
        self.width = max(40, min(shutil.get_terminal_size((80, 24)).columns, 120))
        self.console = Console(width=self.width) if RICH_AVAILABLE else None

    @property
    def rich_available(self) -> bool:
        return RICH_AVAILABLE

    def banner(self, version: str, environment: str, authorized: str, no_attack: str) -> None:
        title = f"WiFi Security Toolkit — Enterprise Edition v{version}"
        if self.console:
            self.console.print(Panel.fit(f"[bold cyan]{title}[/bold cyan]\nEnvironment: {environment}\n[yellow]{authorized}[/yellow]\n{no_attack}", border_style="cyan"))
        else:
            print("=" * min(self.width, 72))
            print(title.center(min(self.width, 72)))
            print("=" * min(self.width, 72))
            print(f"Environment: {environment}")
            print(authorized)
            print(no_attack)

    def heading(self, title: str) -> None:
        if self.console:
            self.console.rule(f"[bold cyan]{title}[/bold cyan]")
        else:
            print(f"\n{'=' * min(self.width, 68)}")
            print(title.center(min(self.width, 68)))
            print("=" * min(self.width, 68))

    def menu(self, title: str, items: Sequence[tuple[str, str]], exit_label: str) -> None:
        if self.console and self.width >= 60:
            table = Table(title=title, show_header=False, expand=False)
            table.add_column("Option", style="bold green", no_wrap=True)
            table.add_column("Feature")
            for number, label in items:
                table.add_row(f"[{number}]", label)
            table.add_row("[0]", exit_label)
            self.console.print(table)
        else:
            print(f"\n{title}")
            for number, label in items:
                print(f"[{number}] {label}")
            print(f"[0] {exit_label}\n")

    def table(self, title: str, columns: Sequence[str], rows: Iterable[Sequence[Any]]) -> None:
        rows = list(rows)
        if self.console:
            table = Table(title=title, expand=False)
            for column in columns:
                table.add_column(str(column), overflow="fold")
            for row in rows:
                table.add_row(*[str(value) for value in row])
            self.console.print(table)
            return
        print(f"\n{title}")
        print(" | ".join(str(column) for column in columns))
        print("-" * min(self.width, 96))
        for row in rows:
            print(" | ".join(str(value) for value in row))

    def panel(self, title: str, text: str) -> None:
        if self.console:
            self.console.print(Panel(text, title=title, border_style="cyan"))
        else:
            print(f"\n{title}\n{text}")

    def status(self, message: str) -> None:
        if self.console:
            self.console.print(f"[cyan][*][/cyan] {message}")
        else:
            print(f"[*] {message}")

    def success(self, message: str) -> None:
        if self.console:
            self.console.print(f"[green][+][/green] {message}")
        else:
            print(f"[+] {message}")

    def warning(self, message: str) -> None:
        if self.console:
            self.console.print(f"[yellow][!][/yellow] {message}")
        else:
            print(f"[!] {message}")

    def error(self, message: str) -> None:
        if self.console:
            self.console.print(f"[red][-][/red] {message}")
        else:
            print(f"[-] {message}")

    def unsupported(self, feature: str, alternative: Optional[str] = None) -> None:
        message = f"[NOT SUPPORTED ON THIS PLATFORM] {feature}"
        if alternative:
            message += f"\nAlternative: {alternative}"
        self.warning(message)

    def progress(self, description: str):
        """Context manager-like progress indicator; safe without Rich."""
        if RICH_AVAILABLE and self.console:
            return Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=self.console, transient=True)
        return _FallbackProgress(description)


class _FallbackProgress:
    def __init__(self, description: str):
        self.description = description

    def __enter__(self):
        print(f"[*] {self.description}")
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def add_task(self, description: str, total: Optional[float] = None):
        print(f"[*] {description}")
        return 0

    def update(self, task_id: Any, advance: float = 1) -> None:
        return None
