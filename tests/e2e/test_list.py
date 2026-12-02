"""Test the list commands, which read a loaded workspace."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fireman.main import cli

if TYPE_CHECKING:
    from pathlib import Path

    from click.testing import CliRunner

YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 1, name: wide, action: accept, sources: [any], destinations: [any], services: [any]}
          - {order_id: 2, name: narrow, action: deny, sources: [lan], destinations: [any], services: [any]}
      - name: outbound
        rules:
          - {order_id: 1, name: out, action: accept, sources: [lan], destinations: [any], services: [any]}
  - name: dmz
    policies:
      - name: web
        rules:
          - {order_id: 1, name: http, action: accept, sources: [any], destinations: [any], services: [any]}
"""


def test_list_firewalls_and_policies(cli_runner: CliRunner, tmp_path: Path):
    """Firewalls show their policy and rule counts; policies show one row each."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0

    firewalls = cli_runner.invoke(cli, ["list", "firewalls"])
    assert firewalls.exit_code == 0, firewalls.output
    edge = next(line for line in firewalls.output.splitlines() if "edge" in line)
    assert edge.split() == ["│", "edge", "│", "2", "│", "3", "│"]
    dmz = next(line for line in firewalls.output.splitlines() if "dmz" in line)
    assert dmz.split() == ["│", "dmz", "│", "1", "│", "1", "│"]

    policies = cli_runner.invoke(cli, ["list", "policies"])
    assert policies.exit_code == 0, policies.output
    rows = [line.split("│")[1:-1] for line in policies.output.splitlines() if "│" in line]
    cells = [[c.strip() for c in row] for row in rows]
    assert [c for c in cells if c[0] in ("edge", "dmz")] == [
        ["edge", "inbound", "2"],
        ["edge", "outbound", "1"],
        ["dmz", "web", "1"],
    ]


def test_list_unknown_workspace(cli_runner: CliRunner):
    """Listing a workspace that was never loaded exits 2 and says so."""
    for command in ("firewalls", "policies"):
        result = cli_runner.invoke(cli, ["list", command, "--name", "lab"])
        assert result.exit_code == 2
        assert "no workspace 'lab'" in result.output
