"""Fixtures for the integrated platform (``arp``) tests.

Every test works on a temporary copy of the project's lab runs and rule files,
with its own database, so the real database and results are never touched.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from arp import analysis, catalog, db  # noqa: E402
from arp.__main__ import bootstrap  # noqa: E402
from arp.paths import Paths  # noqa: E402

RUN1, RUN2, RUN3 = "run_20261026_051911", "run_20261026_053512", "run_20261026_054313"


def make_root(dst: Path) -> Paths:
    shutil.copytree(REPO / "results" / "amsi-research-output", dst / "results" / "amsi-research-output")
    shutil.copytree(REPO / "detection-rules" / "sigma", dst / "detection-rules" / "sigma")
    shutil.copytree(REPO / "config", dst / "config")
    (dst / "tests" / "fixtures").mkdir(parents=True)
    shutil.copy2(REPO / "tests" / "fixtures" / "labelled_rule_events.json", dst / "tests" / "fixtures")
    (dst / "scripts" / "lab").mkdir(parents=True)
    shutil.copy2(REPO / "scripts" / "lab" / "lab_run_v2.ps1", dst / "scripts" / "lab")
    return Paths(dst)


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    """A fully bootstrapped platform over a copy of the real lab runs (read-only for tests)."""
    paths = make_root(tmp_path_factory.mktemp("arp_root"))
    conn = db.connect(paths)
    info = bootstrap(conn, paths, say=lambda _m: None)
    yield {"paths": paths, "conn": conn, "info": info, "engine": analysis.get_engine(conn, paths)}
    conn.close()


@pytest.fixture()
def fresh(tmp_path):
    """An un-bootstrapped copy for tests that mutate files or the database."""
    paths = make_root(tmp_path / "root")
    conn = db.connect(paths)
    db.init_db(conn)
    catalog.seed(conn)
    yield {"paths": paths, "conn": conn}
    conn.close()


@pytest.fixture(scope="session")
def client(env):
    from dashboard.app import create_app
    app = create_app(env["paths"], auto_bootstrap=False)
    app.testing = True
    return app.test_client()


def ev(uid, sensor, ts, activity="other", **kw):
    """Build a minimal normalised event for engine tests."""
    base = {"event_uid": uid, "sensor_id": sensor, "ts_utc": ts, "activity": activity, "pid": None, "ppid": None,
            "process_name": None, "parent_process_name": None, "process_guid": None, "execution_id": "x:1",
            "event_code": None, "provenance": "observed", "record_id": None, "channel": sensor, "fields": {}}
    base.update(kw)
    return base
