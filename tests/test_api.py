import os
import sys
from datetime import timedelta

import pytest
import jwt
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from database import Base, get_db  # noqa: E402
import models  # noqa: E402
from main import app  # noqa: E402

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
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_unsecured_jwt_algorithm_is_rejected():
    token = jwt.encode({"sub": "alice"}, key="", algorithm="none")
    response = client.get("/scans", headers=auth_headers(token))
    assert response.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["count"] == 1


def test_search_scans_is_parameterized_and_owner_scoped():
    alice = register_and_login()
    bob = register_and_login("bob", "bob@example.com")
    for token, title in ((alice, "Alice finding"), (bob, "Bob finding")):
        client.post(
            "/scans",
            json={"title": title, "affected_component": "test"},
            headers=auth_headers(token),
        )

    resp = client.get("/scans/search?q=%27%20OR%201%3D1--", headers=auth_headers(alice))
    assert resp.status_code == 200
    assert resp.json()["count"] == 0

    resp = client.get("/scans/search?q=finding", headers=auth_headers(alice))
    assert [item["title"] for item in resp.json()["results"]] == ["Alice finding"]


def test_users_cannot_read_each_others_scans():
    owner = register_and_login()
    other_user = register_and_login("bob", "bob@example.com")
    scan_id = client.post(
        "/scans",
        json={"title": "Private finding", "affected_component": "test"},
        headers=auth_headers(owner),
    ).json()["id"]

    resp = client.get(f"/scans/{scan_id}", headers=auth_headers(other_user))
    assert resp.status_code == 404


def test_share_link_without_password_and_expires_after_24_hours():
    token = register_and_login()
    scan_id = client.post(
        "/scans",
        json={"title": "Shared finding", "affected_component": "test"},
        headers=auth_headers(token),
    ).json()["id"]
    response = client.post(f"/scans/{scan_id}/share", headers=auth_headers(token))
    assert response.status_code == 201
    url = response.json()["share_url"]
    share_token = url.rsplit("/", 1)[1]

    response = client.get(f"/share/{share_token}")
    assert response.status_code == 200
    assert response.json()["title"] == "Shared finding"

    db = TestingSessionLocal()
    try:
        link = db.query(models.ShareLink).first()
        assert link.expires_at - link.created_at == timedelta(hours=24)
        link.expires_at = link.created_at
        db.commit()
    finally:
        db.close()
    assert client.get(f"/share/{share_token}").status_code == 404


def test_password_protected_share_link():
    token = register_and_login()
    scan_id = client.post(
        "/scans",
        json={"title": "Protected finding", "affected_component": "test"},
        headers=auth_headers(token),
    ).json()["id"]
    response = client.post(
        f"/scans/{scan_id}/share",
        json={"password": "a-strong-share-password"},
        headers=auth_headers(token),
    )
    assert response.status_code == 201
    share_token = response.json()["share_url"].rsplit("/", 1)[1]

    assert client.get(f"/share/{share_token}").status_code == 401
    assert client.get(f"/share/{share_token}?password=incorrect-password").status_code == 401
    response = client.get(f"/share/{share_token}?password=a-strong-share-password")
    assert response.status_code == 200
    assert response.json()["title"] == "Protected finding"


def test_cannot_share_another_users_scan():
    owner = register_and_login()
    other_user = register_and_login("bob", "bob@example.com")
    scan_id = client.post(
        "/scans",
        json={"title": "Private finding", "affected_component": "test"},
        headers=auth_headers(owner),
    ).json()["id"]

    response = client.post(
        f"/scans/{scan_id}/share",
        headers=auth_headers(other_user),
    )
    assert response.status_code == 404


def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204
