"""The findings store: a digest per firewall, so unchanged firewalls skip the work."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import cached_property
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

import structlog
from alembic import command
from alembic.config import Config
from pydantic import ConfigDict, TypeAdapter, ValidationError
from pydantic.dataclasses import dataclass
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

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


@dataclass(frozen=True, config=ConfigDict(extra="forbid"))
class Store:
    """A SQLite cache of findings, one row per firewall digest.

    Attributes:
        root: Folder of the database, created on first use.
    """

    root: Path = Path(".fireman")

    def digest(self, inventory: m.Inventory, firewall: m.Firewall, implicit_deny: bool) -> str:
        """Hash everything that decides a firewall's findings: version, settings, global objects, the firewall."""
        return self.digests(inventory, implicit_deny, [firewall])[firewall.name]

    def digests(
        self, inventory: m.Inventory, implicit_deny: bool, firewalls: Iterable[m.Firewall] | None = None
    ) -> dict[str, str]:
        """Digest of each firewall (all by default), dumping the global objects once.

        Same hash as hashing ``json.dumps({"firewall", "implicit_deny", "objects", "version"}, sort_keys=True)``,
        built from the pieces so the shared objects are not dumped per firewall.
        """
        objects = json.dumps(inventory.objects.model_dump(mode="json"), sort_keys=True)
        settings = (
            f'"implicit_deny": {json.dumps(implicit_deny)}, "objects": {objects}, "version": {json.dumps(_VERSION)}'
        )
        result = {}
        for firewall in inventory.firewalls if firewalls is None else firewalls:
            body = json.dumps(firewall.model_dump(mode="json"), sort_keys=True)
            text = f'{{"firewall": {body}, {settings}}}'
            result[firewall.name] = hashlib.sha256(text.encode()).hexdigest()
        return result

    def findings(self, digest: str) -> tuple[m.PolicyFindings, ...] | None:
        """Policies cached for this digest, or ``None`` if there are none or the row no longer validates.

        Rows are saved fresh, so the policies come back marked ``cached=True``.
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
        """Cache each firewall's policies by digest, replacing rows already there."""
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
        """Store an inventory under a name with its files' hashes, replacing any earlier load of that name.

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
        """A stored inventory and the recorded files that changed, vanished or can't be read since, or ``None``."""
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
        engine = create_engine(f"sqlite:///{self.root / DATABASE}")
        config = Config()
        config.set_main_option("script_location", str(MIGRATIONS))
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        logger.info("store opened", database=str(self.root / DATABASE))
        return engine


def _sha256(path: Path) -> str:
    """Hash of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _current_sha256(path: Path) -> str | None:
    """Hash of a file's bytes, or ``None`` if it is gone, a folder or unreadable."""
    try:
        return _sha256(path)
    except OSError:
        return None
