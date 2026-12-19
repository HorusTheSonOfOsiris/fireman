"""Table output shared by the commands that print a long table: a pager when it won't fit, and plain mode."""

from __future__ import annotations

import sys
from collections.abc import Callable
from contextlib import nullcontext

import click
from rich import box
from rich.console import Console
from rich.table import Table

_WINDOWS = sys.platform == "win32"
"""pydoc pages through ``more`` on Windows, which shows colour codes and heavy box lines as junk."""


def style_option[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Add the ``--no-style`` flag.

    Args:
        command: Command function, which gets it as ``no_style``.

    Returns:
        The decorated command.
    """
    return click.option(
        "--no-style",
        is_flag=True,
        help="Print the table without colours or bold, with plain box characters, for pagers that show them as junk. "
        "On Windows a paged table is always plain.",
    )(command)


def show_table(table: Table, *, no_style: bool) -> None:
    """Print a table, in the pager when it won't fit on the terminal.

    Piped output never pages: pydoc then prints it as is.

    Args:
        table: The table to print.
        no_style: Drop colours and bold, and draw the box with characters the DOS code pages (437, 850) have.
    """
    console = Console()
    # One line spare for the prompt, one for the cache line classify prints after the table.
    tall = console.is_terminal and len(console.render_lines(table, pad=False)) >= console.height - 1
    if no_style or (tall and _WINDOWS):
        # legacy_windows=False: an old Windows console is otherwise coloured through API calls that ignore
        # color_system. The width keeps the column such a console leaves spare, so full rows don't wrap.
        console = Console(color_system=None, legacy_windows=False, width=console.width)
        table.box = box.SQUARE
    with console.pager(styles=True) if tall else nullcontext():
        console.print(table)
