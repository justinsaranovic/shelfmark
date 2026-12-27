"""Tests for Sign in with Plex (``/api/auth/plex/*``) under Local authentication.

plex.tv is never contacted: the module's plex.tv helpers are replaced, or ``requests`` is.
Every token, id and server identifier here is made up.
"""

from __future__ import annotations

import importlib
import sqlite3
from unittest.mock import MagicMock, patch

import pytest
import requests

from shelfmark.core import plex_auth_routes

SERVER_ID = "fake-server-machine-id"


class _Config:
    def __init__(self, **values):
        self.values = values

    def get(self, key, default=None, user_id=None):
        return self.values.get(key, default)


@pytest.fixture(scope="module")
def main_module():
    """Import `shelfmark.main` with background startup disabled."""
    with patch("shelfmark.download.orchestrator.start"):
        import shelfmark.main as main

        importlib.reload(main)
        return main


@pytest.fixture
def user_db(tmp_path, main_module, monkeypatch):
    from shelfmark.core.user_db import UserDB

    db = UserDB(str(tmp_path / "users.db"))
    db.initialize()
    db.create_user(username="admin", password_hash="x", role="admin", email="admin@home.test")
    monkeypatch.setattr(main_module, "user_db", db)
    return db


@pytest.fixture
def client(main_module, monkeypatch):
    plex_auth_routes.reset_rate_limits()
    monkeypatch.setattr(plex_auth_routes, "PIN_CHECK_INTERVAL_SECONDS", 0.0)
    try:
        yield main_module.app.test_client()
    finally:
        plex_auth_routes.reset_rate_limits()


@pytest.fixture
def mode(main_module):
    with patch.object(main_module, "get_auth_mode", return_value="builtin") as mocked:
        yield mocked


class _FakePlex:
    """Stand-in for plex.tv: one PIN, approved or not, and one account."""

    def __init__(self, monkeypatch):
        self.approved = False
        self.account = {
            "id": 4242,
            "username": "bookworm",
            "title": "Book Worm",
            "email": "bookworm@family.test",
        }
        self.access: str | None = "shared"
        self.pins_created = 0
        self.unreachable = False
        monkeypatch.setattr(plex_auth_routes, "create_pin", self.create_pin)
        monkeypatch.setattr(plex_auth_routes, "check_pin", self.check_pin)
        monkeypatch.setattr(plex_auth_routes, "fetch_account", self.fetch_account)
        monkeypatch.setattr(plex_auth_routes, "fetch_server_access", self.fetch_server_access)

    def create_pin(self):
        if self.unreachable:
            raise plex_auth_routes.PlexError("down")
        self.pins_created += 1
        return 777, "fake-pin-code"

    def check_pin(self, pin_id, code):
        assert (pin_id, code) == (777, "fake-pin-code")
        return "fake-plex-token" if self.approved else None

    def fetch_account(self, token):
        assert token == "fake-plex-token"
        return dict(self.account)

    def fetch_server_access(self, token, server_id):
        assert token == "fake-plex-token"
        assert server_id == SERVER_ID
        return self.access


@pytest.fixture
def plex(monkeypatch):
    return _FakePlex(monkeypatch)


def _settings(monkeypatch, **values):
    values.setdefault("PLEX_LOGIN_ENABLED", True)
    values.setdefault("PLEX_LOGIN_SERVER_ID", SERVER_ID)
    monkeypatch.setattr(plex_auth_routes, "app_config", _Config(**values))


def _sign_in(client, plex):
    start = client.post("/api/auth/plex/start", json={"remember_me": True})
    assert start.status_code == 200, start.json
    plex.approved = True
    return client.post("/api/auth/plex/poll")


class TestAvailability:
    def test_off_by_default(self, client, user_db, mode, plex, monkeypatch):
        monkeypatch.setattr(plex_auth_routes, "app_config", _Config())

        assert client.post("/api/auth/plex/start").status_code == 404
        assert client.get("/api/auth/check").json.get("plex_login_enabled") is None
        assert plex.pins_created == 0

    def test_needs_a_server_id(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch, PLEX_LOGIN_SERVER_ID="  ")

        assert client.post("/api/auth/plex/start").status_code == 404
        assert plex.pins_created == 0

    @pytest.mark.parametrize("auth_mode", ["none", "proxy", "cwa", "oidc"])
    def test_only_under_local_auth(
        self, client, user_db, main_module, plex, monkeypatch, auth_mode
    ):
        _settings(monkeypatch)

        with patch.object(main_module, "get_auth_mode", return_value=auth_mode):
            assert client.post("/api/auth/plex/start").status_code == 404

    def test_not_while_local_auth_is_disabled(
        self, client, user_db, main_module, plex, monkeypatch
    ):
        _settings(monkeypatch)

        with patch.object(main_module, "DISABLE_LOCAL_AUTH", True):
            assert client.post("/api/auth/plex/start").status_code == 404

    def test_auth_check_advertises_it_to_signed_out_visitors(
        self, client, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)

        assert client.get("/api/auth/check").json["plex_login_enabled"] is True


class TestFlow:
    def test_start_returns_the_plex_approval_url(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)

        resp = client.post("/api/auth/plex/start")

        assert resp.status_code == 200
        url = resp.json["auth_url"]
        assert url.startswith("https://app.plex.tv/auth#?")
        assert "code=fake-pin-code" in url
        assert "fake-plex-token" not in url

    def test_pending_until_approved(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        client.post("/api/auth/plex/start")

        resp = client.post("/api/auth/plex/poll")

        assert resp.json == {"status": "pending"}
        assert client.get("/api/auth/check").json["authenticated"] is False

    def test_poll_without_start(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)

        assert client.post("/api/auth/plex/poll").status_code == 400

    def test_pin_expires(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        client.post("/api/auth/plex/start")
        later = plex_auth_routes._now() + plex_auth_routes.PIN_LIFETIME_SECONDS + 1
        monkeypatch.setattr(plex_auth_routes, "_now", lambda: later)
        plex.approved = True

        assert client.post("/api/auth/plex/poll").status_code == 410
        assert user_db.get_user(plex_id="4242") is None

    def test_poll_is_throttled(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        monkeypatch.setattr(plex_auth_routes, "PIN_CHECK_INTERVAL_SECONDS", 60.0)
        client.post("/api/auth/plex/start")
        assert client.post("/api/auth/plex/poll").json == {"status": "pending"}
        plex.approved = True

        # Asked again inside the interval: plex.tv is not asked, so still pending.
        assert client.post("/api/auth/plex/poll").json == {"status": "pending"}

    def test_pin_is_bound_to_the_session_that_started_it(
        self, client, main_module, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)
        client.post("/api/auth/plex/start")
        plex.approved = True

        other = main_module.app.test_client()
        assert other.post("/api/auth/plex/poll").status_code == 400
        assert client.post("/api/auth/plex/poll").json == {"status": "signed_in"}

    def test_plex_unreachable_on_start(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        plex.unreachable = True

        assert client.post("/api/auth/plex/start").status_code == 502

    def test_start_is_rate_limited_per_ip(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        for _ in range(plex_auth_routes.PLEX_STARTS_PER_IP):
            assert client.post("/api/auth/plex/start").status_code == 200

        assert client.post("/api/auth/plex/start").status_code == 429


class TestSignIn:
    def test_shared_user_gets_a_new_user_account(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)

        resp = _sign_in(client, plex)

        assert resp.json == {"status": "signed_in"}
        user = user_db.get_user(plex_id="4242")
        assert user["username"] == "bookworm"
        assert user["role"] == "user"
        assert user["auth_source"] == "builtin"
        assert user["email"] == "bookworm@family.test"
        assert user["display_name"] == "Book Worm"
        assert not user["password_hash"]
        check = client.get("/api/auth/check").json
        assert check["authenticated"] is True
        assert check["username"] == "bookworm"
        assert check["is_admin"] is False

    def test_account_without_server_access_is_refused(
        self, client, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)
        plex.access = None

        assert _sign_in(client, plex).status_code == 403
        assert user_db.get_user(plex_id="4242") is None
        assert client.get("/api/auth/check").json["authenticated"] is False

    def test_second_sign_in_reuses_the_account(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        _sign_in(client, plex)
        client.post("/api/auth/logout")
        plex.approved = False
        plex.account["username"] = "renamed"

        assert _sign_in(client, plex).json == {"status": "signed_in"}
        assert len([u for u in user_db.list_users() if u.get("plex_id") == "4242"]) == 1
        assert client.get("/api/auth/check").json["username"] == "bookworm"

    def test_access_is_checked_on_every_sign_in(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        _sign_in(client, plex)
        client.post("/api/auth/logout")
        plex.approved = False
        plex.access = None

        assert _sign_in(client, plex).status_code == 403

    def test_links_an_existing_local_user_by_email(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        existing = user_db.create_user(username="reader", email="BookWorm@family.test")

        _sign_in(client, plex)

        assert user_db.get_user(user_id=existing["id"])["plex_id"] == "4242"
        assert client.get("/api/auth/check").json["username"] == "reader"
        assert user_db.get_user(username="bookworm") is None

    def test_never_links_a_shared_user_to_an_admin(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        plex.account["email"] = "admin@home.test"

        assert _sign_in(client, plex).status_code == 409
        assert user_db.get_user(username="admin")["plex_id"] is None
        assert client.get("/api/auth/check").json["authenticated"] is False

    def test_server_owner_links_to_the_admin(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        plex.account["email"] = "admin@home.test"
        plex.access = "owner"

        assert _sign_in(client, plex).json == {"status": "signed_in"}
        check = client.get("/api/auth/check").json
        assert check["username"] == "admin"
        assert check["is_admin"] is True

    def test_server_owner_without_a_matching_email_is_a_plain_user(
        self, client, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)
        plex.access = "owner"

        _sign_in(client, plex)

        assert user_db.get_user(plex_id="4242")["role"] == "user"

    def test_never_links_a_non_local_account(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        user_db.create_user(
            username="sso", email="bookworm@family.test", auth_source="oidc", oidc_subject="s"
        )

        assert _sign_in(client, plex).status_code == 409
        assert user_db.get_user(plex_id="4242") is None

    def test_never_relinks_an_account_linked_to_another_plex_user(
        self, client, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)
        user_db.create_user(username="reader", email="bookworm@family.test", plex_id="9999")

        assert _sign_in(client, plex).status_code == 409
        assert user_db.get_user(username="reader")["plex_id"] == "9999"

    def test_ambiguous_email_is_not_guessed(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        user_db.create_user(username="one", email="bookworm@family.test")
        user_db.create_user(username="two", email="bookworm@family.test")

        assert _sign_in(client, plex).status_code == 409
        assert user_db.get_user(plex_id="4242") is None

    def test_username_collision_gets_a_suffix(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        user_db.create_user(username="BookWorm", email="someone-else@family.test")

        _sign_in(client, plex)

        assert user_db.get_user(plex_id="4242")["username"] == "bookworm_1"

    @pytest.mark.parametrize(
        ("username", "title", "expected"),
        [
            ("book worm!", "", "bookworm"),
            ("", "Jane Reader", "JaneReader"),
            ("", "", "plex4242"),
            ("x", "", "plex4242"),
        ],
    )
    def test_username_is_cleaned(
        self, client, user_db, mode, plex, monkeypatch, username, title, expected
    ):
        _settings(monkeypatch)
        plex.account.update(username=username, title=title, email="")

        _sign_in(client, plex)

        assert user_db.get_user(plex_id="4242")["username"] == expected

    def test_no_admin_means_no_sign_in(self, client, user_db, mode, plex, monkeypatch):
        _settings(monkeypatch)
        admin = user_db.get_user(username="admin")
        user_db.update_user(admin["id"], role="user")

        assert _sign_in(client, plex).status_code == 404
        assert user_db.get_user(plex_id="4242") is None

    def test_plex_user_cannot_sign_in_with_a_password(
        self, client, user_db, mode, plex, monkeypatch
    ):
        _settings(monkeypatch)
        _sign_in(client, plex)
        client.post("/api/auth/logout")

        resp = client.post(
            "/api/auth/login", json={"username": "bookworm", "password": "fake-guess-1"}
        )

        assert resp.status_code == 401


class TestPlexApi:
    """The plex.tv helpers, with ``requests`` replaced."""

    @staticmethod
    def _response(payload):
        response = MagicMock()
        response.json.return_value = payload
        response.raise_for_status.return_value = None
        return response

    @pytest.fixture
    def app_context(self, main_module):
        with main_module.app.app_context():
            yield

    def test_resources_owner_and_shared(self, app_context, monkeypatch):
        resources = [
            {"provides": "client,player", "clientIdentifier": SERVER_ID, "owned": True},
            {"provides": "server", "clientIdentifier": "another-server", "owned": True},
            {"provides": "server", "clientIdentifier": SERVER_ID, "owned": False},
        ]
        monkeypatch.setattr(
            plex_auth_routes.requests, "request", lambda *a, **k: self._response(resources)
        )

        assert plex_auth_routes.fetch_server_access("t", SERVER_ID) == "shared"
        resources[2]["owned"] = True
        assert plex_auth_routes.fetch_server_access("t", SERVER_ID) == "owner"
        assert plex_auth_routes.fetch_server_access("t", "unknown") is None

    def test_requests_carry_the_token_and_a_stable_client_id(self, app_context, monkeypatch):
        calls = []

        def fake_request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return self._response({"id": 1, "username": "u"})

        monkeypatch.setattr(plex_auth_routes.requests, "request", fake_request)

        plex_auth_routes.fetch_account("fake-token")
        plex_auth_routes.fetch_account("fake-token")

        method, url, kwargs = calls[0]
        assert (method, url) == ("GET", "https://plex.tv/api/v2/user")
        assert kwargs["headers"]["X-Plex-Token"] == "fake-token"
        assert kwargs["timeout"] == plex_auth_routes.PLEX_HTTP_TIMEOUT_SECONDS
        client_ids = {call[2]["headers"]["X-Plex-Client-Identifier"] for call in calls}
        assert len(client_ids) == 1
        assert len(next(iter(client_ids))) == 32

    def test_network_errors_become_plex_errors(self, app_context, monkeypatch):
        def boom(*args, **kwargs):
            raise requests.ConnectionError("down")

        monkeypatch.setattr(plex_auth_routes.requests, "request", boom)

        with pytest.raises(plex_auth_routes.PlexError):
            plex_auth_routes.create_pin()

    @pytest.mark.parametrize("payload", [{}, {"id": "x", "code": "c"}, {"id": 1, "code": ""}, []])
    def test_unexpected_pin_payload(self, app_context, monkeypatch, payload):
        monkeypatch.setattr(
            plex_auth_routes.requests, "request", lambda *a, **k: self._response(payload)
        )

        with pytest.raises(plex_auth_routes.PlexError):
            plex_auth_routes.create_pin()

    def test_check_pin(self, app_context, monkeypatch):
        payloads = [{"authToken": None}, {"authToken": "fake-token"}]
        monkeypatch.setattr(
            plex_auth_routes.requests, "request", lambda *a, **k: self._response(payloads.pop(0))
        )

        assert plex_auth_routes.check_pin(1, "c") is None
        assert plex_auth_routes.check_pin(1, "c") == "fake-token"


class TestUserDbPlexId:
    def test_migrates_an_existing_database(self, tmp_path):
        from shelfmark.core.user_db import UserDB

        path = tmp_path / "old.db"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE "
            "NOT NULL, email TEXT, display_name TEXT, password_hash TEXT, oidc_subject TEXT "
            "UNIQUE, role TEXT NOT NULL DEFAULT 'user', created_at TIMESTAMP)"
        )
        conn.execute("INSERT INTO users (username) VALUES ('old')")
        conn.commit()
        conn.close()

        db = UserDB(str(path))
        db.initialize()
        db.initialize()

        old = db.get_user(username="old")
        assert old["plex_id"] is None
        db.update_user(old["id"], plex_id="1")
        assert db.get_user(plex_id="1")["username"] == "old"

    def test_plex_id_is_unique(self, tmp_path):
        from shelfmark.core.user_db import UserDB

        db = UserDB(str(tmp_path / "users.db"))
        db.initialize()
        db.create_user(username="a", plex_id="1")
        db.create_user(username="b")
        db.create_user(username="c")

        with pytest.raises(ValueError, match="already exists"):
            db.create_user(username="d", plex_id="1")
