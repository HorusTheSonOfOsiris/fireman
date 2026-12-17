"""Run the command lines shown in docs/source/cli against the sample estate."""

from __future__ import annotations

import shlex
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from fireman.main import cli

if TYPE_CHECKING:
    from click.testing import CliRunner

DOCS = Path(__file__).resolve().parents[2] / "docs"
EXAMPLES = DOCS / "examples"
EDGE = "--firewall edge --policy inbound"
HTTPS = "--action accept --src 203.0.113.0/24 --dst web-servers --tcp 443"
PATH = "--path core::from-lan --path edge::outbound"


@pytest.fixture
def docs_dir(cli_runner: CliRunner, tmp_path: Path) -> CliRunner:
    """The sample files and the bad copies the pages use, with estate.yaml loaded."""
    for name in ("estate.yaml", "core.yaml", "requests.yaml"):
        shutil.copy(EXAMPLES / name, tmp_path / name)
    estate = (tmp_path / "estate.yaml").read_text(encoding="utf-8")
    requests = (tmp_path / "requests.yaml").read_text(encoding="utf-8")
    bad = estate.replace("[dmz-hosts]\n            services: [ssh]", "[dmz-host]\n            services: [ssh]")
    (tmp_path / "bad.yaml").write_text(bad.replace("services: [dns]", "services: [dns, ntp]"), encoding="utf-8")
    (tmp_path / "bad-action.yaml").write_text(estate.replace("action: deny", "action: drop"), encoding="utf-8")
    (tmp_path / "bad-requests.yaml").write_text(requests.replace("[lan]", "[lab]"), encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", "estate.yaml"]).exit_code == 0
    return cli_runner


@pytest.mark.parametrize(
    ("line", "code", "fragment"),
    [
        # load.md
        ("load estate.yaml", 0, "Loaded workspace 'default': 1 firewalls, 2 policies, 10 rules, 10 objects."),
        ("load estate.yaml --name lab", 0, "Loaded workspace 'lab'"),
        ("load bad.yaml", 1, "allow-admin-ssh (order_id 60)"),
        ("load bad.yaml", 1, "unknown service name 'ntp'"),
        ("load bad-action.yaml", 1, "block-abusers (order_id 10)"),
        ("load bad-action.yaml", 1, "Input should be 'accept' or 'deny'"),
        ("load", 2, "Give at least one file or --source"),
        ("load missing.yaml", 2, "File 'missing.yaml' does not exist."),
        (
            "load --source sources.py:estate",
            2,
            "Invalid value for '--source': 'sources.py:estate' must look like MODULE.FUNC",
        ),
        ("load --source sources.estate", 2, "Invalid value for '--source': no module named 'sources'"),
        ("load estate.yaml --name ' x'", 2, "'--name': name must not start or end with whitespace"),
        # classify.md and index.md
        ("classify", 0, "generalization"),
        ("classify", 0, "0 of 1 firewall from cache"),
        ("classify --format yaml", 0, "name: allow-partner-api\n    anomaly: redundant"),
        ("classify --format json --no-cache", 0, '"anomaly": "shadowed"'),
        ("classify --name lab", 2, "no workspace 'lab'; run `fireman load` first"),
        ("--bdd-nodes 100 classify --no-cache", 1, "BDD ran out of nodes (100); raise --bdd-nodes"),
        ("--bdd-nodes 268435456 classify", 0, "Findings"),
        # place.md and index.md
        (f"place {EDGE} --action accept --src 198.51.100.0/24 --dst web-servers --tcp 443", 0, "insert after top"),
        (f"place {EDGE} --action accept --src lan --dst dmz --icmp 8 --tcp-range 8000 8080", 0, "before end"),
        (f"place {EDGE} --action accept --src lan --dst dmz --tcp 8080", 0, "default action"),
        (f"place {EDGE} --requests requests.yaml", 0, "none needed"),
        ("place --firewall edge --policy inbund --action accept --src lan --dst dmz --service ssh", 2, "no policy"),
        (f"place {EDGE} --src lan --dst dmz --service ssh", 2, "--action: missing; give accept or deny"),
        (f"place {EDGE} --action accept --src lan --dst dmz", 2, "give --src, --dst and a service"),
        (f"place {EDGE} --requests requests.yaml --src lan", 2, "--requests cannot be combined"),
        (f"place {EDGE} --action accept --src lan --dst dmz --tcp 70000", 2, "--tcp 70000: port 70000 is outside"),
        (f"place {EDGE} --action accept --src lan --dst dmz --service http", 2, "--service: unknown service name"),
        # covered.md and index.md
        (f"covered {EDGE} {HTTPS}", 0, "yes"),
        (
            f"covered {EDGE} --action accept --src 203.0.113.0/24 --dst web-servers --tcp 8443 --src-ports 1024 65535",
            1,
            "tcp 8443 sport 1024-65535",
        ),
        (f"covered {EDGE} {HTTPS} --format json", 0, "tcp 443"),
        (f"covered {EDGE} --action accept --src lan --dst dmz-hosts --service ssh", 0, "allow-admin-ssh"),
        (f"covered {EDGE} --requests requests.yaml", 1, "monitoring-ping"),
        (f"covered {EDGE} --requests bad-requests.yaml", 2, "requests[1].sources: unknown address name"),
        # usage.md and index.md
        ("usage web-servers", 0, "dmz-hosts"),
        ("usage web-servers --firewall edge", 0, "block-abusers"),
        ("usage dmz --format yaml", 0, "name: allow-web-out"),
        ("usage nope", 2, "Invalid value for 'NAME': unknown name 'nope'"),
        ("usage web --firewall core", 2, "Invalid value for '--firewall': unknown firewall 'core'"),
        # cache.md
        ("cache clear --name lab --yes", 2, "Invalid value for '--name': no workspace 'lab'"),
    ],
)
def test_docs_cli_line(docs_dir: CliRunner, line: str, code: int, fragment: str):
    """Each line exits as the pages say, with the message they show."""
    result = docs_dir.invoke(cli, shlex.split(line), env={"COLUMNS": "120"})  # the width the pages use
    assert result.exit_code == code, result.output
    assert fragment in result.output


def test_docs_cache_clear(docs_dir: CliRunner):
    """--name drops one workspace; answering no keeps the rest, yes deletes it and the next command asks for a load."""
    assert docs_dir.invoke(cli, ["load", "estate.yaml", "--name", "lab"]).exit_code == 0
    assert docs_dir.invoke(cli, ["cache", "clear", "--name", "lab", "--yes"]).output == "Workspace 'lab' cleared.\n"
    assert docs_dir.invoke(cli, ["cache", "clear"], input="n\n").exit_code == 1
    result = docs_dir.invoke(cli, ["cache", "clear"], input="y\n")
    assert result.exit_code == 0
    assert "Cache cleared." in result.output
    assert "no workspace 'default'" in docs_dir.invoke(cli, ["classify"]).output


@pytest.mark.parametrize(
    ("page", "line"),
    [
        ("classify.md", "classify --format yaml"),
        ("covered.md", f"covered {EDGE} {HTTPS} --format json"),
        ("usage.md", "usage dmz --format yaml"),
    ],
)
def test_docs_cli_output(docs_dir: CliRunner, page: str, line: str):
    """The JSON and YAML blocks on the pages are the real output, unformatted."""
    result = docs_dir.invoke(cli, shlex.split(line), env={"COLUMNS": "120"})
    assert result.stdout in (DOCS / "source" / "cli" / page).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("line", "code"),
    [
        (f"covered {PATH} --action accept --src lan --dst partner-api --service web", 1),
        (f"covered {PATH} --action deny --src lan --dst partner-api --tcp 22 --tcp 80", 0),
        (f"covered {PATH} --action accept --src lan --dst web-servers --tcp 443", 2),
        ("covered --path core:from-lan --action accept --src lan --dst partner-api --tcp 443", 2),
    ],
)
def test_docs_path(docs_dir: CliRunner, line: str, code: int):
    """With core.yaml loaded too, covered.md shows each line with its whole table and exit code, or its error."""
    assert docs_dir.invoke(cli, ["load", "estate.yaml", "core.yaml"]).exit_code == 0
    result = docs_dir.invoke(cli, shlex.split(line), env={"COLUMNS": "120"})
    assert result.exit_code == code, result.output
    output = "\n".join(text.rstrip() for text in result.output.splitlines())
    shown = output.partition("\n\n")[2] if code == 2 else output  # an error comes after click's usage lines
    assert shown.startswith("Error:") == (code == 2)
    page = (DOCS / "source" / "cli" / "covered.md").read_text(encoding="utf-8")
    assert shown in page
    if code != 2:
        assert f"fireman {line}\necho $?\n```\n\n```text\n{shown}\n{code}\n```" in page.replace(" \\\n  ", " ")
