"""Tests for the findings store."""

import gc
import hashlib
import json
import os
import sqlite3
import warnings
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import closing
from importlib.metadata import version
from multiprocessing import get_context
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from fireman.model import Anomaly, Finding, Inventory, PolicyFindings, RuleId
from fireman.store import Store
from fireman.store.errors import UnreadableFileError
from fireman.store.store import DATABASE, MIGRATIONS


def rule(name: str) -> dict:
    return {
        "order_id": 1,
        "name": "r",
        "action": "accept",
        "sources": [name],
        "destinations": ["any"],
        "services": ["any"],
    }


def inventory(lan: str = "10.0.0.0/8", b_src: str = "any") -> Inventory:
    return Inventory.model_validate(
        {
            "objects": {"addresses": [{"name": "lan", "values": [lan]}]},
            "firewalls": [
                {"name": "a", "policies": [{"name": "p", "rules": [rule("lan")]}]},
                {"name": "b", "policies": [{"name": "p", "rules": [rule(b_src)]}]},
            ],
        }
    )


def test_save_and_find(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    inv = inventory()
    digest = store.digest(inv, inv.firewalls[0])
    report = (
        PolicyFindings(
            firewall="a",
            policy="p",
            findings=(Finding(rule=RuleId(order_id=2), anomaly=Anomaly.SHADOWED, related=(RuleId(order_id=1),)),),
        ),
        PolicyFindings(firewall="a", policy="clean", findings=()),
    )
    assert store.findings(digest) is None
    store.save({digest: report})
    assert store.findings(digest) == tuple(p.model_copy(update={"cached": True}) for p in report)
    assert store.findings("unknown") is None


def test_save_replaces_same_digest(tmp_path: Path) -> None:
    store = Store(tmp_path)
    found = Finding(rule=RuleId(order_id=2), anomaly=Anomaly.SHADOWED, related=(RuleId(order_id=1),))
    old = (PolicyFindings(firewall="a", policy="p", findings=(found,)),)
    new = (PolicyFindings(firewall="a", policy="p", findings=()),)
    store.save({"d": old})
    store.save({"d": new, "e": old})
    assert store.findings("d") == (new[0].model_copy(update={"cached": True}),)
    assert store.findings("e") == (old[0].model_copy(update={"cached": True}),)


def test_old_shape_row_is_a_miss(tmp_path: Path) -> None:
    """Findings cached with rule numbers no longer validate, so they read as a miss and can be overwritten."""
    store = Store(tmp_path)
    store.findings("x")  # creates the database
    old = '[{"firewall": "a", "policy": "p", "findings": [{"rule": 2, "anomaly": "shadowed", "related": [1]}]}]'
    with closing(sqlite3.connect(tmp_path / DATABASE)) as conn, conn:
        conn.execute("INSERT INTO firewalls (digest, policies) VALUES ('d', ?)", (old,))
    assert store.findings("d") is None
    store.save({"d": ()})
    assert store.findings("d") == ()


def test_clear_removes_file_and_store_recovers(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    store.save({"d": ()})
    assert store.clear_all() is True
    assert not (tmp_path / "s" / "fireman.db").exists()
    assert store.findings("d") is None
    assert (tmp_path / "s" / "fireman.db").is_file()
    assert Store(tmp_path / "fresh").clear_all() is False


def test_saved_rows_are_never_marked_cached(tmp_path: Path) -> None:
    store = Store(tmp_path)
    store.save({"d": (PolicyFindings(firewall="a", policy="p", findings=(), cached=True),)})
    with closing(sqlite3.connect(tmp_path / DATABASE)) as conn, conn:
        [(raw,)] = conn.execute("SELECT policies FROM firewalls").fetchall()
    assert '"cached": false' in raw


def test_old_row_without_cached_field_validates(tmp_path: Path) -> None:
    store = Store(tmp_path)
    store.findings("x")
    with closing(sqlite3.connect(tmp_path / DATABASE)) as conn, conn:
        conn.execute(
            "INSERT INTO firewalls (digest, policies) VALUES ('d', ?)",
            ('[{"firewall": "a", "policy": "p", "findings": []}]',),
        )
    assert store.findings("d") == (PolicyFindings(firewall="a", policy="p", findings=(), cached=True),)


def test_digest_tracks_input(tmp_path: Path) -> None:
    store = Store(tmp_path)
    base = inventory()
    a, b = (store.digest(base, fw) for fw in base.firewalls)
    assert a != b
    other_global = inventory(lan="10.0.0.0/16")
    assert store.digest(other_global, other_global.firewalls[0]) != a
    other_fw = inventory(b_src="lan")
    assert store.digest(other_fw, other_fw.firewalls[1]) != b
    assert store.digest(other_fw, other_fw.firewalls[0]) == a
    fw = base.firewalls[0]
    changed = fw.model_copy(
        update={"policies": tuple(p.model_copy(update={"default_action": "accept"}) for p in fw.policies)}
    )
    assert store.digest(base, changed) != a


def test_digests_equal_the_original_formula(tmp_path: Path) -> None:
    inv = inventory()
    digests = Store(tmp_path).digests(inv)
    for fw in inv.firewalls:
        payload = {
            "version": version("fireman"),
            "objects": inv.objects.model_dump(mode="json"),
            "firewall": fw.model_dump(mode="json"),
        }
        assert digests[fw.name] == hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def test_fresh_store_migrates_to_head(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    store.findings("x")
    head = ScriptDirectory.from_config(
        Config(attributes={}, config_args={"script_location": str(MIGRATIONS)})
    ).get_current_head()
    with closing(sqlite3.connect(tmp_path / "s" / "fireman.db")) as conn, conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchall() == [(head,)]
        tables = {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "firewalls" in tables


def test_workspace_round_trip_and_replace(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    f = tmp_path / "a.yaml"
    f.write_text("one")
    assert store.workspace("w") is None
    store.save_workspace("w", inventory(), [f])
    assert store.workspace("w") == (inventory(), ())
    g = tmp_path / "b.yaml"
    g.write_text("two")
    store.save_workspace("w", inventory(lan="10.0.0.0/16"), [g])
    assert store.workspace("w") == (inventory(lan="10.0.0.0/16"), ())


def test_workspace_reports_changed_and_missing_files(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    kept, changed, gone = (tmp_path / n for n in ("kept", "changed", "gone"))
    for f in (kept, changed, gone):
        f.write_text("x")
    store.save_workspace("w", inventory(), [kept, changed, gone])
    changed.write_text("y")
    gone.unlink()
    loaded = store.workspace("w")
    assert loaded is not None
    assert loaded[1] == (changed.resolve(), gone.resolve())


@pytest.mark.parametrize("bad", ["missing.csv", "folder"])
def test_save_workspace_unreadable_file_stores_nothing(tmp_path: Path, bad: str) -> None:
    store = Store(tmp_path / "s")
    ok = tmp_path / "ok.yaml"
    ok.write_text("x")
    (tmp_path / "folder").mkdir()
    store.save_workspace("w", inventory(), [ok])
    with pytest.raises(UnreadableFileError, match=f"cannot read recorded file '.*{bad}'") as exc:
        store.save_workspace("w", inventory(lan="10.0.0.0/16"), [ok, tmp_path / bad])
    assert exc.value.path == (tmp_path / bad).resolve()
    assert store.workspace("w") == (inventory(), ())


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="root reads any file")
def test_workspace_unreadable_file_is_stale(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    f = tmp_path / "a.yaml"
    f.write_text("x")
    store.save_workspace("w", inventory(), [f])
    f.chmod(0)
    try:
        assert store.workspace("w") == (inventory(), (f.resolve(),))
    finally:
        f.chmod(0o600)


def test_clear_name_keeps_other_workspaces_and_findings(tmp_path: Path) -> None:
    store = Store(tmp_path / "s")
    store.save({"d": ()})
    f = tmp_path / "a.yaml"
    f.write_text("one")
    store.save_workspace("w", inventory(), [f])
    store.save_workspace("other", inventory(), [])
    assert store.clear("w") is True
    assert store.clear("missing") is False
    assert store.workspace("w") is None
    assert store.workspace("other") == (inventory(), ())
    assert store.findings("d") == ()
    with closing(sqlite3.connect(tmp_path / "s" / DATABASE)) as conn, conn:
        assert conn.execute("SELECT count(*) FROM sources").fetchone() == (0,)


def test_old_database_upgrades_in_place(tmp_path: Path) -> None:
    root = tmp_path / "s"
    root.mkdir()
    config = Config(attributes={}, config_args={"script_location": str(MIGRATIONS)})
    config.set_main_option("sqlalchemy.url", f"sqlite:///{root / DATABASE}")
    command.upgrade(config, "0001")
    with closing(sqlite3.connect(root / DATABASE)) as conn, conn:
        conn.execute("INSERT INTO firewalls (digest, policies) VALUES ('d', '[]')")
    store = Store(root)
    assert store.findings("d") == ()
    store.save_workspace("w", inventory(), [])
    assert store.workspace("w") == (inventory(), ())


def test_only_an_outdated_database_is_upgraded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    upgrade = command.upgrade
    monkeypatch.setattr(command, "upgrade", lambda *args: (calls.append(args), upgrade(*args)))
    for _ in range(4):
        assert Store(tmp_path).findings("d") is None
    assert len(calls) == 1


def open_and_save(root: Path) -> tuple[PolicyFindings, ...] | None:
    """Open a new store and use it; at module level so worker processes can import it."""
    store = Store(root)
    store.save({"d": ()})
    return store.findings("d")


@pytest.mark.parametrize("folders", [1, 4], ids=["same-database", "own-database"])
def test_threads_open_new_databases_together(tmp_path: Path, folders: int) -> None:
    """Alembic's module globals are shared by threads, even when their databases are not."""
    roots = [tmp_path / str(i % folders) for i in range(16)]
    with ThreadPoolExecutor(4) as pool:
        assert list(pool.map(open_and_save, roots)) == [()] * len(roots)


def test_processes_open_a_new_database_together(tmp_path: Path) -> None:
    """Several databases in a row, so the workers are warm and meet on the later ones."""
    roots = [tmp_path / str(i // 4) for i in range(40)]
    with ProcessPoolExecutor(4, mp_context=get_context("spawn")) as pool:
        assert list(pool.map(open_and_save, roots)) == [()] * len(roots)


def test_store_leaves_no_connection_open(tmp_path: Path):
    """Each connection closes when its session ends, so a store dropped without cleanup leaks nothing."""
    gc.collect()  # only this test's garbage counts below
    store = Store(tmp_path)
    store.save({"d": ()})
    assert store.findings("d") == ()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        del store
        gc.collect()
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
