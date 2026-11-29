"""Test ``fireman load --source``: crashes in user code and imports from the current folder."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

import pytest

from fireman.main import cli

if TYPE_CHECKING:
    from pathlib import Path

    from click.testing import CliRunner

OBJECTS = "addresses:\n  - {name: lan, values: [10.0.0.0/8]}\n"


@pytest.fixture(autouse=True)
def _forget_lab():
    """Each test writes its own lab.py, so no cached ``lab`` (the docs have one too) may leak in or out."""
    names = ("lab", "labhelpers")
    for name in names:
        sys.modules.pop(name, None)
    yield
    for name in names:
        sys.modules.pop(name, None)


@pytest.mark.parametrize(
    ("code", "error"),
    [
        ("def lab():\n    raise ValueError('bad thing')\n", "ValueError: bad thing"),
        ("raise ValueError('bad thing')\n\ndef lab():\n    pass\n", "ValueError: bad thing"),
        ("import nosuchthing\n\ndef lab():\n    pass\n", "ModuleNotFoundError: No module named 'nosuchthing'"),
    ],
    ids=["function", "import", "missing-dependency"],
)
def test_source_crash_is_clean_error(cli_runner: CliRunner, tmp_path: Path, code: str, error: str):
    """A crash in the function or on import, a missing import too, is a one-line error, exit 1, no traceback."""
    (tmp_path / "lab.py").write_text(code, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", "--source", "lab.lab"])
    assert result.exit_code == 1
    assert f"Error: --source lab.lab: {error}" in result.output
    assert not isinstance(result.exception, ValueError)


def test_source_load_error_still_reported(cli_runner: CliRunner, tmp_path: Path):
    """A LoadError raised by the source keeps its own handling."""
    (tmp_path / "lab.py").write_text(
        "from fireman import LoadError, Problem\n\n"
        "def lab():\n    raise LoadError((Problem(resource='addresses', index=None, message='nope'),))\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["load", "--source", "lab.lab"])
    assert result.exit_code == 1
    assert "nope" in result.output
    assert "--source" not in result.output


def test_source_imports_sibling_module(cli_runner: CliRunner, tmp_path: Path):
    """The current folder is importable while the source loads, and sys.path is restored."""
    (tmp_path / "labhelpers.py").write_text("NAME = 'lab-rows'\n", encoding="utf-8")
    (tmp_path / "lab.py").write_text(
        "from fireman import source, resource\nimport labhelpers\n\n"
        "@source\ndef lab():\n"
        "    @resource('addresses')\n    def rows():\n"
        "        yield {'name': labhelpers.NAME, 'values': ['10.0.0.0/8']}\n"
        "    return [rows()]\n",
        encoding="utf-8",
    )
    before = list(sys.path)
    result = cli_runner.invoke(cli, ["load", "--source", "lab.lab"])
    assert result.exit_code == 0, result.output
    assert sys.path == before


def test_declared_data_files_are_watched(cli_runner: CliRunner, tmp_path: Path):
    """A file a resource declares with `reads` is recorded, so editing it gives the stale warning."""
    data = tmp_path / "hosts.csv"
    data.write_text("name,ip\nlan,10.0.0.0/8\n", encoding="utf-8")
    module = tmp_path / "lab.py"
    module.write_text(
        "from pathlib import Path\n"
        "from fireman import csv_file, source\n\n"
        "@source\ndef lab():\n"
        "    return [csv_file(Path(__file__).with_name('hosts.csv'), 'addresses')"
        ".add_map(lambda r: {'name': r['name'], 'values': [r['ip']]})]\n",
        encoding="utf-8",
    )
    assert cli_runner.invoke(cli, ["load", "--source", "lab.lab"]).exit_code == 0
    assert "warning" not in cli_runner.invoke(cli, ["usage", "lan"]).output
    data.write_text("name,ip\nlan,10.0.0.0/8\n\n", encoding="utf-8")
    stale = cli_runner.invoke(cli, ["usage", "lan"])
    assert stale.exit_code == 0
    assert str(data.resolve()) in stale.output
    assert str(module.resolve()) not in stale.output


def test_unreadable_declared_file_is_clean_error(cli_runner: CliRunner, tmp_path: Path):
    """A declared file that is never opened but missing at save time fails cleanly and stores nothing."""
    (tmp_path / "lab.py").write_text(
        "from pathlib import Path\n"
        "from fireman import resource, source\n\n"
        "@source\ndef lab():\n"
        "    @resource('addresses')\n    def rows():\n"
        "        yield {'name': 'lan', 'values': ['10.0.0.0/8']}\n"
        "    return [rows().reads(Path('nope.csv'))]\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["load", "--source", "lab.lab"])
    assert result.exit_code == 1
    missing = (tmp_path / "nope.csv").resolve()
    assert f"Error: cannot read recorded file '{missing}': No such file or directory" in result.output
    assert not isinstance(result.exception, OSError)
    assert cli_runner.invoke(cli, ["usage", "lan"]).exit_code == 2
