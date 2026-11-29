"""Pytest configuration module."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from fireman.bdd import BDD


@pytest.fixture
def cli_runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    """Cli runner fixture, run from a scratch folder so the store never lands in the repo."""
    monkeypatch.chdir(tmp_path)
    return CliRunner()


@pytest.fixture(scope="session")
def bdd() -> BDD:
    """One BDD manager shared by all tests; sets from different managers cannot be combined."""
    return BDD(nodes=1 << 20, cache=1 << 18, threads=1)
