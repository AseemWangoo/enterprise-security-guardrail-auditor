"""Startup schema check: old databases upgrade automatically, unknown mismatches fail clearly."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from guardrail_auditor import cli
from guardrail_auditor.config import Settings
from guardrail_auditor.db.schema import SchemaMismatchError
from guardrail_auditor.db.session import create_db_engine
from guardrail_auditor.main import create_app

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
REAL_DB = Path(__file__).resolve().parents[1] / "data" / "guardrail.db"
HEADERS = {"X-API-Key": "test-key"}

# The schema as created by main at dffaed1 (before findings.source and scans.llm_resource_count).
OLD_SCHEMA = """
CREATE TABLE scans (
    id INTEGER NOT NULL, name VARCHAR(200) NOT NULL, created_at DATETIME NOT NULL,
    risk_score INTEGER NOT NULL, grade VARCHAR(1) NOT NULL, risk_points INTEGER NOT NULL,
    resource_count INTEGER NOT NULL, finding_count INTEGER NOT NULL,
    severity_counts JSON NOT NULL, files JSON NOT NULL, errors JSON NOT NULL, PRIMARY KEY (id)
);
CREATE INDEX ix_scans_created_at ON scans (created_at);
CREATE TABLE findings (
    id INTEGER NOT NULL, scan_id INTEGER NOT NULL, rule_id VARCHAR(32) NOT NULL,
    title VARCHAR(200) NOT NULL, severity VARCHAR(16) NOT NULL,
    resource_type VARCHAR(200) NOT NULL, resource_name VARCHAR(200) NOT NULL,
    source_file VARCHAR(255) NOT NULL, line INTEGER, message TEXT NOT NULL,
    remediation TEXT NOT NULL, frameworks JSON NOT NULL, PRIMARY KEY (id),
    FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_findings_scan_id ON findings (scan_id);
CREATE INDEX ix_findings_severity ON findings (severity);
CREATE INDEX ix_findings_rule_id ON findings (rule_id);
"""


def _old_database(path: Path) -> None:
    with sqlite3.connect(path) as conn:
        conn.executescript(OLD_SCHEMA)
        conn.execute(
            "INSERT INTO scans VALUES (1, 'old scan', '2026-12-16 10:00:00', 33, 'D', 10, 1, 1, "
            '\'{"CRITICAL": 1}\', \'[{"filename": "a.tf", "format": "terraform", "resource_count": 1}]\', \'[]\')'
        )
        conn.execute(
            "INSERT INTO findings VALUES (1, 1, 'GA-S3-001', 'Public bucket', 'CRITICAL', "
            "'aws_s3_bucket', 'logs', 'a.tf', 1, 'public', 'make private', '[\"CIS\"]')"
        )


def _columns(path: Path, table: str) -> set[str]:
    with sqlite3.connect(path) as conn:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _app(path: Path) -> TestClient:
    settings = Settings(
        database_url=f"sqlite:///{path}",
        api_key="test-key",
        rate_limit_per_minute=1000,
        seed_demo=False,
        samples_dir=SAMPLES,
    )
    return TestClient(create_app(settings))


def test_old_database_is_upgraded_and_rows_survive(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    _old_database(db)
    with _app(db) as client:
        detail = client.get("/api/v1/scans/1", headers=HEADERS)
        assert detail.status_code == 200
        body = detail.json()
        assert (body["name"], body["risk_score"], body["grade"]) == ("old scan", 33, "D")
        assert body["llm_resource_count"] == 0
        assert [f["source"] for f in body["findings"]] == ["deterministic"]
        assert client.get("/dashboard", follow_redirects=True).status_code == 200
        new = {"files": [{"filename": "secure.tf", "content": 'resource "aws_vpc" "v" {}\n'}]}
        assert client.post("/api/v1/scans", json=new, headers=HEADERS).status_code == 201
    assert "source" in _columns(db, "findings")
    assert "llm_resource_count" in _columns(db, "scans")
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT id, name FROM scans WHERE id = 1").fetchone() == (1, "old scan")
        assert conn.execute("SELECT source FROM findings WHERE id = 1").fetchone() == (
            "deterministic",
        )
        assert conn.execute("PRAGMA user_version").fetchone() == (1,)
    backups = list(tmp_path.glob("old.db.bak-*"))
    assert len(backups) == 1
    assert "source" not in _columns(backups[0], "findings")  # backup is the pre-upgrade file


def test_running_the_upgrade_twice_is_harmless(tmp_path: Path) -> None:
    db = tmp_path / "twice.db"
    _old_database(db)
    engine = create_db_engine(f"sqlite:///{db}")
    engine.dispose()
    after_first = _digest(db)
    engine = create_db_engine(f"sqlite:///{db}")
    engine.dispose()
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM findings").fetchone() == (1,)
        assert conn.execute("SELECT llm_resource_count FROM scans").fetchone() == (0,)
    assert _digest(db) == after_first
    assert len(list(tmp_path.glob("twice.db.bak-*"))) == 1


def test_fresh_database_works_without_backup(tmp_path: Path) -> None:
    db = tmp_path / "fresh.db"
    with _app(db) as client:
        body = {
            "files": [{"filename": "insecure.tf", "content": (SAMPLES / "insecure.tf").read_text()}]
        }
        created = client.post("/api/v1/scans", json=body, headers=HEADERS).json()
        assert (created["risk_score"], created["grade"]) == (99, "F")
        assert {f["source"] for f in created["findings"]} == {"deterministic"}
    engine = create_db_engine(f"sqlite:///{db}")
    assert "source" in {c["name"] for c in inspect(engine).get_columns("findings")}
    engine.dispose()
    assert list(tmp_path.glob("fresh.db.bak-*")) == []
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (1,)


def _unknown_missing_column(path: Path) -> None:
    _old_database(path)
    with sqlite3.connect(path) as conn:
        conn.execute("ALTER TABLE scans RENAME COLUMN risk_points TO risk_points_old")


def test_unknown_missing_column_fails_clearly_and_leaves_file_untouched(tmp_path: Path) -> None:
    db = tmp_path / "broken.db"
    _unknown_missing_column(db)
    before = (_digest(db), db.stat().st_mtime_ns)
    with pytest.raises(SchemaMismatchError) as exc:
        create_db_engine(f"sqlite:///{db}")
    message = str(exc.value)
    assert str(db) in message
    assert "missing column scans.risk_points" in message
    assert "GA_DATABASE_URL" in message and "delete" in message
    assert (_digest(db), db.stat().st_mtime_ns) == before
    assert list(tmp_path.glob("broken.db.bak-*")) == []
    # the known columns were not added either: nothing is half-upgraded
    assert "source" not in _columns(db, "findings")
    with pytest.raises(SchemaMismatchError):
        _app(db)


def test_missing_table_is_recreated_by_create_all_not_an_error(tmp_path: Path) -> None:
    db = tmp_path / "notable.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE unrelated (id INTEGER)")
    engine = create_db_engine(f"sqlite:///{db}")
    engine.dispose()
    assert "source" in _columns(db, "findings")


def test_newer_schema_version_is_refused(tmp_path: Path) -> None:
    db = tmp_path / "newer.db"
    engine = create_db_engine(f"sqlite:///{db}")
    engine.dispose()
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA user_version = 99")
    with pytest.raises(SchemaMismatchError, match="newer than this version supports"):
        create_db_engine(f"sqlite:///{db}")


def test_cli_serve_exits_cleanly_on_schema_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "broken.db"
    _unknown_missing_column(db)
    monkeypatch.setenv("GA_DATABASE_URL", f"sqlite:///{db}")

    def no_server(*args: object, **kwargs: object) -> None:
        raise AssertionError("uvicorn must not start")

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", no_server)
    assert cli.main(["serve"]) == 3
    err = capsys.readouterr().err
    assert "Cannot start: Database schema mismatch" in err
    assert "missing column scans.risk_points" in err
    assert "Traceback" not in err


def test_cli_serve_starts_after_upgrading_old_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "old.db"
    _old_database(db)
    monkeypatch.setenv("GA_DATABASE_URL", f"sqlite:///{db}")
    started: list[str] = []
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append("yes"))
    assert cli.main(["serve"]) == 0
    assert started == ["yes"]
    assert "source" in _columns(db, "findings")


def test_in_memory_database_is_supported() -> None:
    engine = create_db_engine("sqlite:///:memory:")
    assert "llm_resource_count" in {c["name"] for c in inspect(engine).get_columns("scans")}
    engine.dispose()


needs_real_db = pytest.mark.skipif(not REAL_DB.exists(), reason="data/guardrail.db not present")


@needs_real_db
def test_copy_of_real_database_upgrades(tmp_path: Path) -> None:
    original = (_digest(REAL_DB), REAL_DB.stat().st_mtime_ns)
    db = tmp_path / "guardrail.db"
    shutil.copy2(REAL_DB, db)
    with sqlite3.connect(db) as conn:
        scans_before = conn.execute(
            "SELECT id, name, risk_score, grade FROM scans ORDER BY id"
        ).fetchall()
        findings_before = conn.execute("SELECT count(*) FROM findings").fetchone()
    with _app(db) as client:
        listing = client.get("/api/v1/scans?limit=200", headers=HEADERS)
        assert listing.status_code == 200
        assert len(listing.json()) == len(scans_before)
        for scan_id, _, score, grade in scans_before:
            detail = client.get(f"/api/v1/scans/{scan_id}", headers=HEADERS).json()
            assert (detail["risk_score"], detail["grade"]) == (score, grade)
            assert detail["llm_resource_count"] == 0
            assert all(f["source"] == "deterministic" for f in detail["findings"])
    with sqlite3.connect(db) as conn:
        assert (
            conn.execute("SELECT id, name, risk_score, grade FROM scans ORDER BY id").fetchall()
            == scans_before
        )
        assert conn.execute("SELECT count(*) FROM findings").fetchone() == findings_before
    assert (_digest(REAL_DB), REAL_DB.stat().st_mtime_ns) == original


def test_backup_never_overwrites_an_existing_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import datetime as real_datetime

    from guardrail_auditor.db import schema

    class FrozenDatetime(real_datetime):
        @classmethod
        def now(cls, tz: object = None) -> FrozenDatetime:
            return cls(2026, 12, 17, 1, 0, 0)

    monkeypatch.setattr(schema, "datetime", FrozenDatetime)
    db = tmp_path / "old.db"
    _old_database(db)
    existing = tmp_path / "old.db.bak-20261217-010000"
    existing.write_bytes(b"keep me")
    engine = create_db_engine(f"sqlite:///{db}")
    engine.dispose()
    assert existing.read_bytes() == b"keep me"
    assert (tmp_path / "old.db.bak-20261217-010000-1").exists()


def test_sqlite_path_for_memory_and_other_backends() -> None:
    from sqlalchemy import create_engine

    from guardrail_auditor.db.schema import sqlite_path

    memory = create_engine("sqlite:///:memory:")
    assert sqlite_path(memory) is None
    memory.dispose()
