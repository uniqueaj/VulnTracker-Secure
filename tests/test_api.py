import os
import sys
from datetime import datetime, timedelta, timezone

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-with-at-least-32-bytes")
os.environ.setdefault("SHARE_BASE_URL", "http://localhost:8000")
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from database import Base, get_db  # noqa: E402
import auth as auth_module  # noqa: E402
import main as main_module  # noqa: E402
from main import app  # noqa: E402
import models  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
# Notifications are integration-tested separately; keep API unit tests deterministic.
main_module._fire_notify = lambda *args, **kwargs: None
# Lower-cost Argon2 parameters keep unit tests fast; production uses argon2-cffi defaults.
auth_module.password_hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def register_and_login(username="alice", email="alice@example.com", password="StrongPass123!"):
    response = client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert response.status_code == 201, response.text
    login = client.post("/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def create_scan(token, title="Test finding", severity="low"):
    response = client.post(
        "/scans",
        json={"title": title, "severity": severity, "affected_component": "test component"},
        headers=auth_headers(token),
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_register_user():
    response = client.post("/auth/register", json={
        "username": "bob", "email": "bob@example.com", "password": "StrongPass123!"
    })
    assert response.status_code == 201
    assert response.json()["username"] == "bob"


def test_register_rejects_weak_password():
    response = client.post("/auth/register", json={
        "username": "bob", "email": "bob@example.com", "password": "secret"
    })
    assert response.status_code == 422


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "StrongPass123!"}
    client.post("/auth/register", json=payload)
    response = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert response.status_code == 400


def test_login_success():
    register_and_login()
    response = client.post("/auth/login", json={
        "username": "alice", "password": "StrongPass123!"
    })
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_login_wrong_password():
    register_and_login()
    response = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert response.status_code == 401


def test_create_and_list_scans():
    token = register_and_login()
    create_scan(token, title="Reflected XSS", severity="high")
    response = client.get("/scans", headers=auth_headers(token))
    assert response.status_code == 200
    assert len(response.json()) == 1


def test_search_scans_is_parameterized_and_owner_scoped():
    alice = register_and_login()
    bob = register_and_login("bob", "bob@example.com")
    create_scan(alice, title="SQL Injection via login", severity="critical")
    create_scan(bob, title="SQL Injection in Bob's app", severity="high")

    response = client.get("/scans/search?q=SQL", headers=auth_headers(alice))
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["results"][0]["title"] == "SQL Injection via login"

    injection = client.get(
        "/scans/search?q=%25%27%20OR%201%3D1--",
        headers=auth_headers(alice),
    )
    assert injection.status_code == 200
    assert injection.json()["count"] == 0


def test_user_cannot_read_another_users_scan():
    alice = register_and_login()
    bob = register_and_login("bob", "bob@example.com")
    scan = create_scan(alice)
    response = client.get(f"/scans/{scan['id']}", headers=auth_headers(bob))
    assert response.status_code == 404


def test_user_cannot_update_or_delete_another_users_scan():
    alice = register_and_login()
    bob = register_and_login("bob", "bob@example.com")
    scan = create_scan(alice)
    update = client.patch(
        f"/scans/{scan['id']}", json={"status": "resolved"}, headers=auth_headers(bob)
    )
    delete = client.delete(f"/scans/{scan['id']}", headers=auth_headers(bob))
    assert update.status_code == 404
    assert delete.status_code == 404


def test_update_scan_status():
    token = register_and_login()
    scan = create_scan(token)
    response = client.patch(
        f"/scans/{scan['id']}", json={"status": "in_progress"}, headers=auth_headers(token)
    )
    assert response.status_code == 200
    assert response.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan = create_scan(token)
    response = client.delete(f"/scans/{scan['id']}", headers=auth_headers(token))
    assert response.status_code == 204


def test_share_link_without_password_expires_after_24_hours():
    token = register_and_login()
    scan = create_scan(token, title="Shared finding")
    response = client.post(f"/scans/{scan['id']}/share", headers=auth_headers(token))
    assert response.status_code == 200
    share_url = response.json()["share_url"]
    raw_token = share_url.rsplit("/", 1)[1]

    public_response = client.get(f"/share/{raw_token}")
    assert public_response.status_code == 200
    assert public_response.json()["title"] == "Shared finding"
    assert "owner_id" not in public_response.json()
    assert public_response.headers["cache-control"] == "no-store"
    assert public_response.headers["referrer-policy"] == "no-referrer"

    db = TestingSessionLocal()
    try:
        share = db.query(models.ShareLink).one()
        assert share.token_hash != raw_token
        assert share.expires_at - share.created_at == timedelta(hours=24)
        share.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    expired = client.get(f"/share/{raw_token}")
    assert expired.status_code == 410


def test_password_protected_share_link_requires_password():
    token = register_and_login()
    scan = create_scan(token)
    response = client.post(
        f"/scans/{scan['id']}/share",
        json={"password": "SharePassword123!"},
        headers=auth_headers(token),
    )
    assert response.status_code == 200
    raw_token = response.json()["share_url"].rsplit("/", 1)[1]

    assert client.get(f"/share/{raw_token}").status_code == 401
    assert client.get(f"/share/{raw_token}?password=incorrect").status_code == 401
    assert client.get(f"/share/{raw_token}?password=SharePassword123!").status_code == 200


def test_only_owner_can_create_share_link():
    alice = register_and_login()
    bob = register_and_login("bob", "bob@example.com")
    scan = create_scan(alice)
    response = client.post(f"/scans/{scan['id']}/share", headers=auth_headers(bob))
    assert response.status_code == 404


def test_share_password_must_be_strong():
    token = register_and_login()
    scan = create_scan(token)
    response = client.post(
        f"/scans/{scan['id']}/share",
        json={"password": "short"},
        headers=auth_headers(token),
    )
    assert response.status_code == 422


def test_login_does_not_reflect_password_in_error():
    register_and_login()
    response = client.post("/auth/login", json={
        "username": "alice", "password": "NeverLogThisSecret123!"
    })
    assert response.status_code == 401
    assert "NeverLogThisSecret123!" not in response.text



def test_config_reads_secret_from_file(monkeypatch, tmp_path):
    from config import _read_secret

    secret_file = tmp_path / "service-secret"
    secret_file.write_text("mounted-secret-value\n", encoding="utf-8")
    monkeypatch.setenv("SERVICE_KEY", "environment-secret")
    monkeypatch.setenv("SERVICE_KEY_FILE", str(secret_file))
    assert _read_secret("SERVICE_KEY") == "mounted-secret-value"


def test_config_secret_file_missing_fails_closed(monkeypatch, tmp_path):
    from config import _read_secret

    monkeypatch.delenv("SERVICE_KEY", raising=False)
    monkeypatch.setenv("SERVICE_KEY_FILE", str(tmp_path / "missing-secret"))
    with pytest.raises(RuntimeError, match="SERVICE_KEY_FILE could not be read"):
        _read_secret("SERVICE_KEY")
