"""Alembic environment. Database URL is supplied only through the environment."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine, pool

from fortiwatch.db import Base

config = context.config
target_metadata = Base.metadata


def database_url() -> str:
    url = os.environ.get("FORTIWATCH_DATABASE_URL")
    if not url or not url.startswith("postgresql+psycopg://"):
        raise RuntimeError("FORTIWATCH_DATABASE_URL must use postgresql+psycopg")
    return url


def run_migrations_offline() -> None:
    context.configure(url=database_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(database_url(), poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=target_metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
