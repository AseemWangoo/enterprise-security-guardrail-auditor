"""Schema check and additive upgrades for existing databases (the db layer only).

``Base.metadata.create_all`` creates missing tables but never alters existing ones, so a
database created by an older version can lack columns the ORM now expects and would fail later
with "no such column". ``ensure_schema`` runs right after ``create_all``:

1. inspect the live tables;
2. for every missing column that has a known additive upgrade, back up the SQLite file once and
   add the column with ``ALTER TABLE ... ADD COLUMN`` and its default, all in one transaction;
3. compare every ORM table and column with the live schema again. Anything still missing (or a
   missing table) raises ``SchemaMismatchError`` without changing anything else;
4. record the schema version in ``PRAGMA user_version`` so later upgrades can be ordered.

Tables are never dropped or recreated and rows are never deleted.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import Engine, inspect, text

from guardrail_auditor.db.models import Base

logger = logging.getLogger("guardrail_auditor.db.schema")

SCHEMA_VERSION = 1


class SchemaMismatchError(RuntimeError):
    """The database schema does not match the models and cannot be upgraded automatically."""


@dataclass(frozen=True)
class AdditiveColumn:
    """A column added in a later version, with the definition used to add it to old tables."""

    version: int
    table: str
    column: str
    definition: str


# Ordered by version. Only additive, nullable-safe definitions (NOT NULL needs a DEFAULT).
KNOWN_UPGRADES: tuple[AdditiveColumn, ...] = (
    AdditiveColumn(1, "findings", "source", "TEXT NOT NULL DEFAULT 'deterministic'"),
    AdditiveColumn(1, "scans", "llm_resource_count", "INTEGER NOT NULL DEFAULT 0"),
)


def sqlite_path(engine: Engine) -> Path | None:
    """The file behind a SQLite engine, or None for in-memory and non-SQLite databases."""
    url = engine.url
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return None
    return Path(url.database)


def _live_columns(engine: Engine) -> dict[str, set[str]]:
    inspector = inspect(engine)
    return {
        table: {column["name"] for column in inspector.get_columns(table)}
        for table in inspector.get_table_names()
    }


def _missing(live: dict[str, set[str]]) -> tuple[list[str], list[tuple[str, str]]]:
    tables = [name for name in Base.metadata.tables if name not in live]
    columns = [
        (table.name, column.name)
        for table in Base.metadata.sorted_tables
        if table.name in live
        for column in table.columns
        if column.name not in live[table.name]
    ]
    return tables, columns


def _backup(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = path.with_name(f"{path.name}.bak-{stamp}")
    counter = 1
    while target.exists():
        target = path.with_name(f"{path.name}.bak-{stamp}-{counter}")
        counter += 1
    source = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        destination = sqlite3.connect(target)
        try:
            source.backup(destination)  # consistent copy, even with a journal or WAL
        finally:
            destination.close()
    finally:
        source.close()
    return target


def _user_version(engine: Engine) -> int:
    with engine.connect() as connection:
        return int(connection.execute(text("PRAGMA user_version")).scalar() or 0)


def _raise_mismatch(
    location: str, tables: list[str], columns: list[tuple[str, str]], version: int
) -> None:
    problems = [f"missing table {name}" for name in tables]
    problems += [f"missing column {table}.{column}" for table, column in columns]
    if version > SCHEMA_VERSION:
        problems.append(
            f"schema version {version} is newer than this version supports ({SCHEMA_VERSION})"
        )
    raise SchemaMismatchError(
        f"Database schema mismatch in {location}: {'; '.join(problems)}. "
        "The database was not modified. Either back up and delete this database file "
        "(it is recreated on the next start), or point GA_DATABASE_URL at a new file."
    )


def ensure_schema(engine: Engine) -> list[str]:
    """Upgrade known missing columns and verify the schema. Returns the columns added."""
    path = sqlite_path(engine)
    location = str(path) if path is not None else engine.url.render_as_string(hide_password=True)
    live = _live_columns(engine)
    tables, missing = _missing(live)
    known = {(u.table, u.column): u for u in KNOWN_UPGRADES}
    version = _user_version(engine)
    # Decide before writing anything: if something missing has no known upgrade, or the file
    # comes from a newer version, refuse and leave the database untouched.
    unfixable = [item for item in missing if item not in known]
    if unfixable or version > SCHEMA_VERSION:
        _raise_mismatch(location, tables, unfixable, version)
    upgrades = sorted(
        (known[item] for item in missing if item in known), key=lambda u: (u.version, u.table)
    )

    added: list[str] = []
    if upgrades:
        backup = _backup(path) if path is not None and path.exists() else None
        with engine.begin() as connection:
            for upgrade in upgrades:
                connection.execute(
                    text(
                        f'ALTER TABLE "{upgrade.table}" ADD COLUMN "{upgrade.column}" '
                        f"{upgrade.definition}"
                    )
                )
                added.append(f"{upgrade.table}.{upgrade.column}")
        logger.info(
            "database schema upgraded",
            extra={
                "database": location,
                "added_columns": added,
                "backup": str(backup) if backup else None,
            },
        )

    tables, missing = _missing(_live_columns(engine))
    if tables or missing:
        _raise_mismatch(location, tables, missing, _user_version(engine))
    if version < SCHEMA_VERSION:
        with engine.begin() as connection:
            connection.execute(text(f"PRAGMA user_version = {SCHEMA_VERSION}"))
    return added
