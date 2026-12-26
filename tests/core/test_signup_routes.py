"""Tests for self sign-up (``POST /api/auth/register``) under Local authentication.

Every credential and invite code here is made up.
"""

from __future__ import annotations

import importlib
from unittest.mock import patch

import pytest
from werkzeug.security import check_password_hash

from shelfmark.core import signup_routes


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
def client(main_module):
    signup_routes.reset_rate_limits()
    try:
        yield main_module.app.test_client()
    finally:
        signup_routes.reset_rate_limits()


@pytest.fixture
def mode(main_module):
    with patch.object(main_module, "get_auth_mode", return_value="builtin") as mocked:
        yield mocked


def _settings(monkeypatch, **values):
    values.setdefault("SELF_SIGNUP_ENABLED", True)
    monkeypatch.setattr(signup_routes, "app_config", _Config(**values))


def _register(client, **overrides):
    payload = {
        "username": "reader",
        "password": "fake-pass-1",
        "email": "reader@family.test",
        "invite_code": "fake-invite",
    }
    payload.update(overrides)
    return client.post("/api/auth/register", json=payload)


class TestAvailability:
    def test_off_by_default(self, client, user_db, mode, monkeypatch):
        monkeypatch.setattr(signup_routes, "app_config", _Config())

        assert _register(client).status_code == 404
        assert client.get("/api/auth/check").json.get("signup_enabled") is None
        assert user_db.get_user(username="reader") is None

    def test_toggle_without_any_gate_stays_closed(self, client, user_db, mode, monkeypatch):
        """Turning it on without a code or allowlist must not open the instance."""
        _settings(monkeypatch)

        assert _register(client).status_code == 404
        assert user_db.get_user(username="reader") is None

    @pytest.mark.parametrize("auth_mode", ["none", "proxy", "cwa", "oidc"])
    def test_only_under_local_auth(self, client, user_db, main_module, monkeypatch, auth_mode):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        with patch.object(main_module, "get_auth_mode", return_value=auth_mode):
            resp = _register(client)

        assert resp.status_code == 404
        assert user_db.get_user(username="reader") is None

    def test_not_while_local_auth_is_disabled(self, client, user_db, main_module, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        with patch.object(main_module, "DISABLE_LOCAL_AUTH", True):
            assert _register(client).status_code == 404

    def test_auth_check_advertises_it_to_signed_out_visitors(
        self, client, user_db, mode, monkeypatch
    ):
        _settings(
            monkeypatch,
            SELF_SIGNUP_INVITE_CODE="fake-invite",
            SELF_SIGNUP_ALLOWED_EMAILS=["@family.test"],
        )

        body = client.get("/api/auth/check").json

        assert body["signup_enabled"] is True
        assert body["signup_requires_invite_code"] is True
        assert body["signup_requires_email"] is True

    def test_without_an_admin_nobody_can_sign_up(
        self, client, tmp_path, main_module, mode, monkeypatch
    ):
        """A half-set-up instance must not get its first account from a stranger."""
        from shelfmark.core.user_db import UserDB

        db = UserDB(str(tmp_path / "empty.db"))
        db.initialize()
        monkeypatch.setattr(main_module, "user_db", db)
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        assert _register(client).status_code == 404
        assert db.list_users() == []


class TestInviteCode:
    def test_right_code_creates_a_user_and_signs_them_in(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        resp = _register(client, display_name="Reader")

        assert resp.status_code == 201
        user = user_db.get_user(username="reader")
        assert user["role"] == "user"
        assert user["auth_source"] == "builtin"
        assert user["email"] == "reader@family.test"
        assert user["display_name"] == "Reader"
        assert check_password_hash(user["password_hash"], "fake-pass-1")
        check = client.get("/api/auth/check").json
        assert check["authenticated"] is True
        assert check["username"] == "reader"
        assert check["is_admin"] is False
        assert "signup_enabled" not in check

    def test_a_role_in_the_payload_is_ignored(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        assert _register(client, role="admin").status_code == 201
        assert user_db.get_user(username="reader")["role"] == "user"

    @pytest.mark.parametrize("code", ["", "wrong", "fake-invite-extra", "FAKE-INVITE"])
    def test_wrong_code_is_refused(self, client, user_db, mode, monkeypatch, code):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        assert _register(client, invite_code=code).status_code == 403
        assert user_db.get_user(username="reader") is None

    def test_email_is_optional_with_only_a_code(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        assert _register(client, email="").status_code == 201
        assert user_db.get_user(username="reader")["email"] is None


class TestAllowlist:
    @pytest.mark.parametrize(
        ("email", "status"),
        [
            ("reader@family.test", 201),
            ("Reader@Family.Test", 201),
            ("friend@pals.test", 201),
            ("other@pals.test", 403),
            ("reader@evil.test", 403),
            ("reader@family.test.evil.test", 403),
        ],
    )
    def test_addresses_and_domains(self, client, user_db, mode, monkeypatch, email, status):
        _settings(monkeypatch, SELF_SIGNUP_ALLOWED_EMAILS=["@family.test", "friend@pals.test"])

        assert _register(client, email=email, invite_code="").status_code == status

    def test_email_is_required(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_ALLOWED_EMAILS=["@family.test"])

        assert _register(client, email="", invite_code="").status_code == 400

    def test_both_gates_must_pass(self, client, user_db, mode, monkeypatch):
        _settings(
            monkeypatch,
            SELF_SIGNUP_INVITE_CODE="fake-invite",
            SELF_SIGNUP_ALLOWED_EMAILS=["@family.test"],
        )

        assert _register(client, invite_code="wrong").status_code == 403
        assert _register(client, email="reader@evil.test").status_code == 403
        assert _register(client).status_code == 201


class TestValidation:
    @pytest.fixture(autouse=True)
    def _open(self, monkeypatch, mode):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

    @pytest.mark.parametrize("username", ["", "a", " ", "-lead", "has space", "x" * 65, "ünï"])
    def test_bad_usernames(self, client, user_db, username):
        assert _register(client, username=username).status_code == 400

    def test_short_password(self, client, user_db):
        assert _register(client, password="short").status_code == 400

    def test_bad_email(self, client, user_db):
        assert _register(client, email="not-an-email").status_code == 400

    def test_username_taken_in_any_case(self, client, user_db):
        assert _register(client, username="Admin", email="").status_code == 409

    def test_email_taken(self, client, user_db):
        assert _register(client, email="ADMIN@home.test").status_code == 409

    def test_no_body(self, client, user_db):
        assert client.post("/api/auth/register", data="x").status_code == 400


class TestRateLimit:
    def test_attempts_per_ip_are_limited(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")

        for _ in range(signup_routes.SIGNUP_ATTEMPTS_PER_IP):
            assert _register(client, invite_code="wrong").status_code == 403
        # Even the right code is refused once the IP is over the limit.
        assert _register(client).status_code == 429
        assert user_db.get_user(username="reader") is None

    def test_limit_is_per_ip(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")
        for _ in range(signup_routes.SIGNUP_ATTEMPTS_PER_IP):
            _register(client, invite_code="wrong")

        resp = client.post(
            "/api/auth/register",
            json={"username": "reader", "password": "fake-pass-1", "invite_code": "fake-invite"},
            headers={"X-Forwarded-For": "198.51.100.7"},
        )

        assert resp.status_code == 201

    def test_window_expires(self, client, user_db, mode, monkeypatch):
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")
        clock = [1000.0]
        monkeypatch.setattr(signup_routes, "_now", lambda: clock[0])
        for _ in range(signup_routes.SIGNUP_ATTEMPTS_PER_IP):
            _register(client, invite_code="wrong")
        assert _register(client).status_code == 429

        clock[0] += signup_routes.SIGNUP_WINDOW_SECONDS

        assert _register(client).status_code == 201

    def test_instance_wide_cap_on_new_accounts(self, client, user_db, mode, monkeypatch):
        """A client rotating X-Forwarded-For still cannot create accounts without bound."""
        _settings(monkeypatch, SELF_SIGNUP_INVITE_CODE="fake-invite")
        monkeypatch.setattr(signup_routes, "SIGNUP_ACCOUNTS_PER_WINDOW", 2)

        statuses = [
            client.post(
                "/api/auth/register",
                json={
                    "username": f"reader{index}",
                    "password": "fake-pass-1",
                    "invite_code": "fake-invite",
                },
                headers={"X-Forwarded-For": f"198.51.100.{index}"},
            ).status_code
            for index in range(3)
        ]

        assert statuses == [201, 201, 429]
        assert user_db.get_user(username="reader2") is None
