"""Tables of the store: cached findings and loaded workspaces."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, MetaData
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

__all__ = ("Base", "CachedFirewall", "Source", "Workspace")


class Base(DeclarativeBase):
    """Base of the store tables: an integer ``id`` key and stable constraint names for migrations."""

    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )

    id: Mapped[int] = mapped_column(primary_key=True)


class CachedFirewall(Base):
    """One firewall's findings, found again by the digest of its input."""

    __tablename__ = "firewalls"

    digest: Mapped[str] = mapped_column(unique=True)
    policies: Mapped[list[Any]] = mapped_column(JSON)


class Workspace(Base):
    """A named, validated inventory as loaded, with the files it came from."""

    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(unique=True)
    loaded_at: Mapped[datetime] = mapped_column(DateTime)
    fireman_version: Mapped[str]
    inventory: Mapped[dict[str, Any]] = mapped_column(JSON)
    sources: Mapped[list[Source]] = relationship(
        back_populates="workspace", cascade="all, delete-orphan", order_by="Source.id"
    )


class Source(Base):
    """A file a workspace was loaded from, with its hash at load time."""

    __tablename__ = "sources"

    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    path: Mapped[str]
    sha256: Mapped[str]
    workspace: Mapped[Workspace] = relationship(back_populates="sources")
