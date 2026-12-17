"""Fixtures shared by the server and transport tests."""

import pytest
from fastapi.testclient import TestClient

from common.signing import ADMIN_HEADER
from server.config import Settings
from server.main import create_app

ENROLL_KEY = "test-enroll-key-" + "0" * 32
ADMIN_KEY = "test-admin-key-" + "0" * 32


@pytest.fixture
def app(tmp_path):
    url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    app = create_app(Settings(enroll_key=ENROLL_KEY, admin_key=ADMIN_KEY, database_url=url))
    yield app
    app.state.engine.dispose()


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def admin(app):
    return TestClient(app, headers={ADMIN_HEADER: ADMIN_KEY})


def make_event(host_id="lab", **data):
    from common.schema import new_event

    values = {"path": "C:\\a.txt", "action": "create", "sha256": None, "size": 1}
    return new_event("file", host_id, "0.1.0", {**values, "process_name": None, **data})
