"""Alembic environment: reuses the connection ``Store`` hands over, else connects to the configured URL."""

from alembic import context
from sqlalchemy import Connection, create_engine
from sqlalchemy.pool import NullPool

from fireman.store import db as dbm

config = context.config


def run_migrations() -> None:
    """Migrate on the given connection, or on a new one for the command line."""
    connection = config.attributes.get("connection")
    if connection is None:
        url = config.get_main_option("sqlalchemy.url") or ""
        with create_engine(url, poolclass=NullPool).connect() as connection:
            run_migrations_on(connection)
    else:
        run_migrations_on(connection)


def run_migrations_on(connection: Connection) -> None:
    """Apply the migrations in one transaction."""
    context.configure(connection=connection, target_metadata=dbm.Base.metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


run_migrations()
