"""Run every script in docs/examples/api the way a reader would, next to the sample files."""

from __future__ import annotations

import runpy
import shutil
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[2] / "docs" / "examples"
SCRIPTS = EXAMPLES / "api"

# Key lines of each script's output; the pages show all of it.
EXPECTED = {
    "loading.py": ("firewall branch: own objects ['branch-lan']; policies outbound (3 rules)",),
    "compiling.py": (
        "  shadowed       block-scanners (order_id 40): deny 192.0.2.0/24 -> web-servers : web",
        "                 related: allow-web (order_id 20)\n",
        ': {"protocol":6,"ports":[443,443]}\n',
    ),
    "classify_cache.py": ("second run: cached edge/inbound, edge/outbound, branch/outbound;",),
    "placement.py": (
        "  option: widen block-abusers (order_id 10); overrides allow-web (order_id 20); left nothing",
        "  end to end covered: False, left 10.1.0.0/16 > 203.0.113.50/32 : tcp 80",
    ),
    "traffic_sets.py": ("  order_id 30 shadowed, related ['no-ssh (order_id 10)']",),
    "usage_reports.py": ("  rule edge/outbound/allow-updates via dmz-hosts", '    "cached": false\n'),
}


def test_every_script_is_checked():
    assert sorted(EXPECTED) == sorted(p.name for p in SCRIPTS.glob("*.py"))


@pytest.mark.parametrize("script", sorted(EXPECTED))
def test_script(script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    for name in ("estate.yaml", "core.yaml", "requests.yaml", "api/branch.json"):
        shutil.copy(EXAMPLES / name, tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "120")
    runpy.run_path(str(SCRIPTS / script), run_name="__main__")
    out = capsys.readouterr().out
    for expected in EXPECTED[script]:
        assert expected in out
