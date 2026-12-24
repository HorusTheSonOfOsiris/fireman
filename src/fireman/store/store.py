"""The findings store: a digest per firewall, so unchanged firewalls skip the work."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from functools import cached_property
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

import structlog
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from pydantic import ConfigDict, TypeAdapter, ValidationError
from pydantic.dataclasses import dataclass
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from fireman import model as m
from fireman.store import db as dbm
from fireman.store.errors import UnreadableFileError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


logger = structlog.get_logger()
_VERSION = version("fireman")
_POLICIES = TypeAdapter(tuple[m.PolicyFindings, ...])
DATABASE = "fireman.db"
MIGRATIONS = Path(__file__).with_name("migrations")
# Alembic keeps its running migration in module globals, so only one thread may upgrade at a time.
_UPGRADING = threading.Lock()


@dataclass(frozen=True, config=ConfigDict(extra="forbid"))
class Store:
    """A SQLite cache of findings, one row per firewall digest.

    Attributes:
        root: Folder of the database, created on first use.
    """

    root: Path = Path(".fireman")

    def digest(self, inventory: m.Inventory, firewall: m.Firewall) -> str:
        """Hash everything that decides a firewall's findings: version, global objects, the firewall.

        Args:
            inventory: Inventory that holds the global objects.
            firewall: The firewall to hash.

        Returns:
            The SHA-256 digest, in hex.
        """
        return self.digests(inventory, [firewall])[firewall.name]

    def digests(self, inventory: m.Inventory, firewalls: Iterable[m.Firewall] | None = None) -> dict[str, str]:
        """Hash several firewalls, dumping the global objects once.

        Same hash as hashing ``json.dumps({"firewall", "objects", "version"}, sort_keys=True)``,
        built from the pieces so the shared objects are not dumped per firewall.

        Args:
            inventory: Inventory that holds the global objects.
            firewalls: Firewalls to hash; all of the inventory's if left out.

        Returns:
            Digest by firewall name.
        """
        objects = json.dumps(inventory.objects.model_dump(mode="json"), sort_keys=True)
        shared = f'"objects": {objects}, "version": {json.dumps(_VERSION)}'
        result = {}
        for firewall in inventory.firewalls if firewalls is None else firewalls:
            body = json.dumps(firewall.model_dump(mode="json"), sort_keys=True)
            text = f'{{"firewall": {body}, {shared}}}'
            result[firewall.name] = hashlib.sha256(text.encode()).hexdigest()
        return result

    def findings(self, digest: str) -> tuple[m.PolicyFindings, ...] | None:
        """Look up the findings cached for a digest.

        Args:
            digest: A firewall's digest, from :meth:`digest`.

        Returns:
            The firewall's policies, marked ``cached=True``, or ``None`` if there are none or the row
            no longer validates.
        """
        with Session(self._engine) as session:
            raw = session.scalar(select(dbm.CachedFirewall.policies).where(dbm.CachedFirewall.digest == digest))
        if raw is None:
            return None
        try:
            policies = _POLICIES.validate_python(raw)
        except ValidationError:
            logger.warning("cached findings do not validate, ignored", digest=digest, exc_info=True)
            return None
        return tuple(p.model_copy(update={"cached": True}) for p in policies)

    def save(self, entries: Mapping[str, tuple[m.PolicyFindings, ...]]) -> None:
        """Cache findings, replacing rows already there.

        Args:
            entries: Each firewall's policies by its digest.
        """
        rows = [
            {
                "digest": digest,
                "policies": _POLICIES.dump_python(
                    tuple(p.model_copy(update={"cached": False}) for p in policies), mode="json"
                ),
            }
            for digest, policies in entries.items()
        ]
        if not rows:
            return
        insert_rows = insert(dbm.CachedFirewall).values(rows)
        upsert = insert_rows.on_conflict_do_update(
            index_elements=[dbm.CachedFirewall.digest],
            set_={"policies": insert_rows.excluded.policies},
        )
        with Session(self._engine) as session, session.begin():
            session.execute(upsert)
        logger.debug("findings cached", firewalls=len(rows))

    def save_workspace(self, name: str, inventory: m.Inventory, files: Iterable[Path]) -> None:
        """Store an inventory with its files' hashes, replacing any earlier load of that name.

        Args:
            name: Workspace to store it as.
            inventory: The validated inventory.
            files: Files it was loaded from.

        Raises:
            UnreadableFileError: A file is missing, a folder or unreadable; nothing is stored.
        """
        sources = []
        for path in (Path(f).resolve() for f in files):
            try:
                digest = _sha256(path)
            except OSError as exc:
                raise UnreadableFileError(path, exc.strerror or str(exc)) from exc
            sources.append(dbm.Source(path=str(path), sha256=digest))
        workspace = dbm.Workspace(
            name=name,
            loaded_at=datetime.now(UTC),
            fireman_version=_VERSION,
            inventory=inventory.model_dump(mode="json"),
            sources=sources,
        )
        with Session(self._engine) as session, session.begin():
            old = session.scalar(select(dbm.Workspace).where(dbm.Workspace.name == name))
            if old is not None:
                session.delete(old)
                session.flush()
            session.add(workspace)
        logger.info("workspace saved", name=name, files=len(sources))

    def workspace(self, name: str) -> tuple[m.Inventory, tuple[Path, ...]] | None:
        """Read a stored workspace.

        Args:
            name: Workspace to read.

        Returns:
            The inventory and the recorded files that changed, vanished or can't be read since, or
            ``None`` if there is no such workspace.

        Raises:
            pydantic.ValidationError: If the stored inventory no longer validates, say after a fireman upgrade.
        """
        with Session(self._engine) as session:
            found = session.scalar(select(dbm.Workspace).where(dbm.Workspace.name == name))
            if found is None:
                return None
            raw = found.inventory
            recorded = [(Path(source.path), source.sha256) for source in found.sources]
        stale = tuple(path for path, digest in recorded if _current_sha256(path) != digest)
        logger.info("workspace read", name=name, stale=len(stale))
        return m.Inventory.model_validate(raw), stale

    def clear(self, name: str) -> bool:
        """Forget one workspace; cached findings and other workspaces stay.

        Args:
            name: Workspace to forget.

        Returns:
            Whether the workspace existed.
        """
        with Session(self._engine) as session, session.begin():
            found = session.scalar(select(dbm.Workspace).where(dbm.Workspace.name == name))
            if found is not None:
                session.delete(found)
        logger.info("workspace cleared", name=name, existed=found is not None)
        return found is not None

    def clear_all(self) -> bool:
        """Delete the database file: cached findings and every workspace.

        Returns:
            Whether there was a database to delete.
        """
        if "_engine" in self.__dict__:
            self._engine.dispose()
            del self.__dict__["_engine"]
        database = self.root / DATABASE
        existed = database.is_file()
        database.unlink(missing_ok=True)
        logger.info("store cleared", database=str(database), existed=existed)
        return existed

    @cached_property
    def _engine(self) -> Engine:
        """The database engine, with the schema brought up to date once per store."""
        self.root.mkdir(parents=True, exist_ok=True)
        # No pool: each connection closes when its session ends, as a store is never closed itself.
        engine = create_engine(f"sqlite:///{self.root / DATABASE}", poolclass=NullPool)
        self._upgrade(engine)
        logger.debug("store opened", database=str(self.root / DATABASE))
        return engine

    def _upgrade(self, engine: Engine) -> None:
        """Bring the schema up to date, if it isn't already.

        Args:
            engine: Engine of the database to upgrade.
        """
        config = Config()
        config.set_main_option("script_location", str(MIGRATIONS))
        with _UPGRADING, engine.connect() as connection:
            current = MigrationContext.configure(connection).get_current_revision()
            connection.rollback()
            if current == ScriptDirectory.from_config(config).get_current_head():
                return
            # Take SQLite's write lock first, so other processes wait their turn.
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
            connection.commit()
        logger.info("store upgraded", database=str(self.root / DATABASE))


def _sha256(path: Path) -> str:
    """Hash of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _current_sha256(path: Path) -> str | None:
    """Hash of a file's bytes, or ``None`` if it is gone, a folder or unreadable."""
    try:
        return _sha256(path)
    except OSError:
        return None
