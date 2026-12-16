"""Load the examples of docs/source/extending through the API and the CLI."""

from __future__ import annotations

import json
import runpy
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from fireman import BDDManager, LoadError, Pipeline
from fireman.main import cli
from fireman.model import Problem

if TYPE_CHECKING:
    from click.testing import CliRunner

EXAMPLES = Path(__file__).resolve().parents[2] / "docs" / "examples"
EXTENDING = EXAMPLES / "extending"

# module, good source, bad source, a finding of the good one, a problem of the bad one, its problem count
CASES = [
    pytest.param(
        EXTENDING / "csv" / "csv_source.py",
        "dc",
        "dc_bad",
        ("dc", "inbound", "allow-partner-db", "shadowed"),
        "dc/inbound/rules[2]: port 'postgres' is not a number",
        3,
        id="csv",
    ),
    pytest.param(
        EXTENDING / "xml" / "xml_source.py",
        "branch",
        "branch_bad",
        ("branch", "wan-in", "block-spam-net", "shadowed"),
        "global/addresses[4]: <host name=\"nas\"> has no 'ip' attribute",
        4,
        id="xml",
    ),
]


def _bdd() -> BDDManager:
    return BDDManager(nodes=1 << 20, cache=1 << 18, threads=1)


@pytest.mark.parametrize(("module", "good", "bad", "finding", "problem", "count"), CASES)
def test_api(module: Path, good: str, bad: str, finding: tuple[str, str, str, str], problem: str, count: int):
    """The source loads and classifies; its bad variant reports exactly the problems its page shows."""
    namespace = runpy.run_path(str(module))
    pipeline = Pipeline()
    report = pipeline.classify(pipeline.load(namespace[good]()), make_bdd=_bdd).policies
    found = {(e.firewall, e.policy, f.rule.name, f.anomaly.value) for e in report for f in e.findings}
    assert finding in found
    with pytest.raises(LoadError) as info:
        pipeline.load(namespace[bad]())
    problems = [str(p) for p in info.value.problems]
    assert problem in problems
    assert len(problems) == count


@pytest.mark.parametrize(("module", "good", "bad", "finding", "problem", "count"), CASES)
def test_cli(
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
    module: Path,
    good: str,
    bad: str,
    finding: tuple[str, ...],
    problem: str,
    count: int,
):
    """`load --source` stores the estate, `classify` reports it, and the bad variant exits 1."""
    monkeypatch.syspath_prepend(str(module.parent))
    assert cli_runner.invoke(cli, ["load", "--source", f"{module.stem}.{good}"]).exit_code == 0
    result = cli_runner.invoke(cli, ["classify", "--format", "json"])
    assert result.exit_code == 0
    assert f'"anomaly": "{finding[3]}"' in result.output
    failed = cli_runner.invoke(cli, ["load", "--format", "json", "--source", f"{module.stem}.{bad}"])
    assert failed.exit_code == 1
    lines = [str(Problem(**p)) for p in json.loads(failed.stdout)]
    assert problem in lines
    assert len(lines) == count
    assert "at least 1 item" not in failed.stdout


@pytest.mark.parametrize(
    ("script", "line"),
    [
        ("resources.py", "global/addresses[3]: unsupported operand type(s) for +: 'NoneType' and 'str'"),
        ("resources.py", "global/addresses[1]: missing key 'ip'"),
        ("resources.py", "global/addresses: [Errno 2] No such file or directory: 'missing.csv'"),
        ("resources.py", "0 {'name': 'berlin-1', 'values': ('10.20.0.0/24', '10.20.8.0/24')}"),
        ("mix.py", "lab/inbound allow-demo-web: shadowed (isolate-bench)"),
        ("csv/classify_csv.py", "dc/inbound allow-partner-https: redundant (allow-web)"),
        ("xml/classify_xml.py", "branch/lan-out allow-hq-print: redundant (allow-hq)"),
    ],
)
def test_scripts(
    script: str, line: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    """Each script runs from a folder holding estate.yaml and prints what its page shows."""
    path = EXTENDING / script
    shutil.copy(EXAMPLES / "estate.yaml", tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(path.parent))
    runpy.run_path(str(path), run_name="__main__")
    assert line in capsys.readouterr().out.splitlines()
