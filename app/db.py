"""Database engine and session management.

The engine is created lazily from :func:`app.config.get_settings`. Tests can call
:func:`configure_engine` to point at an isolated database (e.g. an in-memory
SQLite instance).
"""

from __future__ import annotations

import threading
from collections.abc import Iterator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_lock = threading.Lock()


def _build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine, applying SQLite-specific options when needed."""
    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {"pool_pre_ping": True, "future": True}
    if database_url.startswith("sqlite"):
        # SQLite is used for local development and tests only.
        connect_args["check_same_thread"] = False
        if ":memory:" in database_url:
            # Share a single in-memory database across connections/threads.
            engine_kwargs["poolclass"] = StaticPool
    return create_engine(database_url, connect_args=connect_args, **engine_kwargs)


def configure_engine(database_url: str) -> Engine:
    """(Re)create the global engine and session factory for ``database_url``."""
    global _engine, _session_factory
    with _lock:
        _engine = _build_engine(database_url)
        _session_factory = sessionmaker(
            bind=_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
            class_=Session,
        )
        return _engine


def get_engine() -> Engine:
    """Return the process-wide engine, creating it on first use."""
    global _engine
    if _engine is None:
        configure_engine(get_settings().database_url)
    if _engine is None:  # pragma: no cover - defensive
        raise RuntimeError("Database engine could not be configured.")
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the process-wide session factory."""
    if _session_factory is None:
        configure_engine(get_settings().database_url)
    if _session_factory is None:  # pragma: no cover - defensive
        raise RuntimeError("Database session factory could not be configured.")
    return _session_factory


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields a database session."""
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


def create_all() -> None:
    """Create all tables. Convenience for dev/tests; production uses Alembic."""
    from . import models  # noqa: F401  (ensure models are registered)

    Base.metadata.create_all(get_engine())


def schema_problems() -> list[str]:
    """Return a list of ways the live schema differs from the ORM models.

    Used at startup to warn when a database is out of date (e.g. created by an
    older version before a migration was applied). An empty list means the
    schema matches.
    """
    from sqlalchemy import inspect

    from . import models  # noqa: F401  (ensure models are registered)

    inspector = inspect(get_engine())
    existing_tables = set(inspector.get_table_names())
    problems: list[str] = []
    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            problems.append(f"missing table '{table.name}'")
            continue
        db_columns = {column["name"] for column in inspector.get_columns(table.name)}
        model_columns = {column.name for column in table.columns}
        missing = model_columns - db_columns
        if missing:
            problems.append(
                f"table '{table.name}' is missing column(s): {', '.join(sorted(missing))}"
            )
    return problems


def reset_engine() -> None:
    """Dispose of the current engine (used by tests)."""
    global _engine, _session_factory
    with _lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _session_factory = None
