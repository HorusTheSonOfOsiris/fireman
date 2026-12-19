"""Test how classify and list rules print their table: the pager when it won't fit, and --no-style."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from rich.console import Console
from rich.table import Table

from fireman.command.output import show_table
from fireman.main import cli

if TYPE_CHECKING:
    from pathlib import Path

    from click.testing import CliRunner

YAML = """\
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 1, name: wide, action: accept, sources: [any], destinations: [any], services: [any]}
          - {order_id: 2, name: narrow, action: deny, sources: [10.0.0.0/8], destinations: [any], services: [any]}
"""

COMMANDS = [
    pytest.param(["list", "rules", "--firewall", "edge", "--policy", "inbound", "--expand"], id="list-rules"),
    pytest.param(["classify", "--no-cache"], id="classify"),
]


@pytest.fixture
def paged(cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Load the policy, pretend stdout is a colour terminal and record what goes to the pager."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("TERM", "xterm")
    shown: list[str] = []
    monkeypatch.setattr("pydoc.pager", shown.append)
    return shown


@pytest.mark.parametrize("args", COMMANDS)
def test_table_pages_only_when_taller_than_terminal(
    cli_runner: CliRunner, paged: list[str], monkeypatch: pytest.MonkeyPatch, args: list[str]
):
    """A table that fits prints directly; one taller than the terminal goes to the pager instead."""
    monkeypatch.setenv("LINES", "200")
    fits = cli_runner.invoke(cli, args)
    assert fits.exit_code == 0, fits.output
    assert not paged
    assert "narrow" in fits.output

    monkeypatch.setenv("LINES", "3")
    tall = cli_runner.invoke(cli, args)
    assert tall.exit_code == 0, tall.output
    assert len(paged) == 1
    assert "narrow" in paged[0]
    assert "narrow" not in tall.output


@pytest.mark.parametrize("args", COMMANDS)
def test_no_style_pages_plain_text(
    cli_runner: CliRunner, paged: list[str], monkeypatch: pytest.MonkeyPatch, args: list[str]
):
    """--no-style sends no escape codes to the pager and draws the box with characters cp437 can encode."""
    monkeypatch.setenv("LINES", "3")
    assert cli_runner.invoke(cli, args).exit_code == 0
    assert cli_runner.invoke(cli, [*args, "--no-style"]).exit_code == 0
    styled, plain = paged
    assert "\x1b[" in styled
    assert "\x1b" not in plain
    assert "narrow" in plain
    plain.encode("cp437")


@pytest.mark.parametrize("args", COMMANDS)
def test_windows_pages_plain_text(
    cli_runner: CliRunner, paged: list[str], monkeypatch: pytest.MonkeyPatch, args: list[str]
):
    """On Windows a paged table is plain without --no-style; one printed directly keeps its colours."""
    monkeypatch.setattr("fireman.command.output._WINDOWS", True)
    monkeypatch.setenv("LINES", "200")
    direct = cli_runner.invoke(cli, args)
    assert "\x1b[" in direct.output
    monkeypatch.setenv("LINES", "3")
    assert cli_runner.invoke(cli, args).exit_code == 0
    (text,) = paged
    assert "\x1b" not in text
    text.encode("cp437")


@pytest.mark.parametrize(("spare", "pages"), [(1, True), (2, False)])
def test_pager_leaves_room_for_prompt_and_cache_line(
    paged: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], spare: int, pages: bool
):
    """A table pages unless it leaves two lines free: one for the prompt and one for classify's cache line."""
    table = Table("Name", title="Rules")
    for name in ("a", "b", "c"):
        table.add_row(name)
    height = len(Console(width=80).render_lines(table, pad=False))
    monkeypatch.setenv("LINES", str(height + spare))
    show_table(table, no_style=False)
    assert bool(paged) is pages
    assert ("a" in capsys.readouterr().out) is not pages
