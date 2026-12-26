"""Self sign-up for Local (builtin) authentication: ``POST /api/auth/register``.

Off by default. An admin turns it on in Settings -> Security and gates it with an invite
code, an email allowlist, or both; with neither set nobody can register, so turning the
toggle on alone never opens the instance to the internet. New accounts always get the
``user`` role and are signed in straight away.

Attempts are rate limited per client IP, and successful sign-ups instance-wide, both in
memory: the per-IP limit slows guessing the invite code, and the instance-wide cap bounds
what a client can do by sending a different ``X-Forwarded-For`` with every request.
"""

from __future__ import annotations

import hmac
import re
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from flask import jsonify, request, session
from werkzeug.security import generate_password_hash

from shelfmark.core.auth_modes import AUTH_SOURCE_BUILTIN
from shelfmark.core.config import config as app_config
from shelfmark.core.logger import setup_logger
from shelfmark.core.request_helpers import coerce_bool
from shelfmark.core.session_auth import stamp_session_nonce

if TYPE_CHECKING:
    from collections.abc import Callable

    from flask import Flask
    from werkzeug.wrappers import Response

    from shelfmark.core.user_db import UserDB

logger = setup_logger(__name__)

SIGNUP_ENABLED_SETTING = "SELF_SIGNUP_ENABLED"
SIGNUP_INVITE_CODE_SETTING = "SELF_SIGNUP_INVITE_CODE"
SIGNUP_ALLOWED_EMAILS_SETTING = "SELF_SIGNUP_ALLOWED_EMAILS"

MIN_SIGNUP_PASSWORD_LENGTH = 8
MAX_SIGNUP_PASSWORD_LENGTH = 256
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MAX_DISPLAY_NAME_LENGTH = 100

# Attempts one client IP may make in the window, whatever their outcome.
SIGNUP_ATTEMPTS_PER_IP = 5
# Accounts the whole instance may create in the window.
SIGNUP_ACCOUNTS_PER_WINDOW = 20
SIGNUP_WINDOW_SECONDS = 3600.0

_rate_lock = threading.Lock()
_attempts_by_ip: dict[str, deque[float]] = {}
_accounts_created: deque[float] = deque()


def _now() -> float:
    return time.monotonic()


def _prune(times: deque[float], now: float) -> None:
    while times and now - times[0] >= SIGNUP_WINDOW_SECONDS:
        times.popleft()


def _take_attempt(ip_address: str) -> bool:
    """Record an attempt from ``ip_address``; False when it is over the limit."""
    now = _now()
    with _rate_lock:
        for key in [key for key, times in _attempts_by_ip.items() if key != ip_address]:
            _prune(_attempts_by_ip[key], now)
            if not _attempts_by_ip[key]:
                del _attempts_by_ip[key]
        times = _attempts_by_ip.setdefault(ip_address, deque())
        _prune(times, now)
        if len(times) >= SIGNUP_ATTEMPTS_PER_IP:
            return False
        times.append(now)
        return True


def _instance_cap_reached() -> bool:
    with _rate_lock:
        _prune(_accounts_created, _now())
        return len(_accounts_created) >= SIGNUP_ACCOUNTS_PER_WINDOW


def _record_account_created() -> None:
    with _rate_lock:
        _accounts_created.append(_now())


def reset_rate_limits() -> None:
    """Forget every recorded attempt (tests, and nothing else)."""
    with _rate_lock:
        _attempts_by_ip.clear()
        _accounts_created.clear()


def _invite_code() -> str:
    return str(app_config.get(SIGNUP_INVITE_CODE_SETTING, "") or "").strip()


def _allowed_emails() -> list[str]:
    """The allowlist, lower-cased: full addresses, or ``@domain`` for a whole domain."""
    raw = app_config.get(SIGNUP_ALLOWED_EMAILS_SETTING, []) or []
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        return []
    return [entry for entry in (str(item).strip().lower() for item in raw) if entry]


def _email_allowed(email: str, allowlist: list[str]) -> bool:
    email = email.lower()
    domain = email.rsplit("@", 1)[-1]
    return any(entry == email or entry in (f"@{domain}", domain) for entry in allowlist)


def signup_status(auth_mode: str, *, disable_local_auth: bool) -> dict[str, bool]:
    """What the login page needs to offer sign-up; empty when sign-up is unavailable.

    Sign-up needs Local authentication, local sign-in left on, the toggle on, and at least
    one gate (invite code or allowlist) configured.
    """
    if auth_mode != "builtin" or disable_local_auth:
        return {}
    if not coerce_bool(app_config.get(SIGNUP_ENABLED_SETTING, False), default=False):
        return {}
    requires_code = bool(_invite_code())
    requires_email = bool(_allowed_emails())
    if not (requires_code or requires_email):
        return {}
    return {
        "signup_enabled": True,
        "signup_requires_invite_code": requires_code,
        "signup_requires_email": requires_email,
    }


def _text(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""


def register_signup_routes(
    app: Flask,
    *,
    get_user_db: Callable[[], UserDB | None],
    resolve_auth_mode: Callable[[], str],
    get_client_ip: Callable[[], str],
    disable_local_auth: Callable[[], bool],
) -> None:
    """Register ``POST /api/auth/register``."""

    @app.route("/api/auth/register", methods=["POST"])
    def api_register() -> Response | tuple[Response, int]:
        """Create a ``user`` account for someone with the invite code or an allowed email."""
        status = signup_status(resolve_auth_mode(), disable_local_auth=disable_local_auth())
        if not status:
            return jsonify({"error": "Sign-up is not available"}), 404

        ip_address = get_client_ip()
        if not _take_attempt(ip_address):
            logger.warning("Sign-up rate limit reached for IP %s", ip_address)
            return jsonify({"error": "Too many sign-up attempts. Try again later."}), 429

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "No data provided"}), 400

        username = _text(data, "username")
        raw_password = data.get("password")
        password = raw_password if isinstance(raw_password, str) else ""
        email = _text(data, "email")
        display_name = _text(data, "display_name")[:_MAX_DISPLAY_NAME_LENGTH] or None
        invite_code = _text(data, "invite_code")

        if status["signup_requires_invite_code"]:
            expected = _invite_code()
            if not invite_code or not hmac.compare_digest(
                invite_code.encode("utf-8"), expected.encode("utf-8")
            ):
                logger.warning("Sign-up with a wrong invite code from IP %s", ip_address)
                return jsonify({"error": "That invite code is not valid."}), 403

        if not _USERNAME_PATTERN.match(username):
            return jsonify(
                {
                    "error": (
                        "Username must be 2-64 characters: letters, numbers, and . _ @ -, "
                        "starting with a letter or number."
                    )
                }
            ), 400
        if not MIN_SIGNUP_PASSWORD_LENGTH <= len(password) <= MAX_SIGNUP_PASSWORD_LENGTH:
            return jsonify(
                {"error": f"Password must be at least {MIN_SIGNUP_PASSWORD_LENGTH} characters."}
            ), 400
        if status["signup_requires_email"] and not email:
            return jsonify({"error": "An email address is required."}), 400
        if email and not _EMAIL_PATTERN.match(email):
            return jsonify({"error": "That email address is not valid."}), 400
        if status["signup_requires_email"] and not _email_allowed(email, _allowed_emails()):
            logger.warning("Sign-up with an email not on the allowlist from IP %s", ip_address)
            return jsonify({"error": "That email address is not allowed to sign up."}), 403

        user_db = get_user_db()
        if user_db is None:
            return jsonify({"error": "Sign-up is unavailable"}), 503

        existing = user_db.list_users()
        if not any(user.get("role") == "admin" for user in existing):
            # Local auth always has an admin; without one this is a half-set-up instance and
            # the first account must not come from a stranger.
            return jsonify({"error": "Sign-up is not available"}), 404
        lowered = username.lower()
        if any(str(user.get("username") or "").lower() == lowered for user in existing):
            return jsonify({"error": "That username is taken."}), 409
        if email and any(
            str(user.get("email") or "").lower() == email.lower() for user in existing
        ):
            return jsonify({"error": "An account with that email already exists."}), 409
        if _instance_cap_reached():
            logger.warning(
                "Sign-up refused: %d accounts already created in the last hour",
                SIGNUP_ACCOUNTS_PER_WINDOW,
            )
            return jsonify({"error": "Too many sign-ups right now. Try again later."}), 429

        try:
            user = user_db.create_user(
                username=username,
                password_hash=generate_password_hash(password),
                email=email or None,
                display_name=display_name,
                auth_source=AUTH_SOURCE_BUILTIN,
                role="user",
            )
        except ValueError:
            return jsonify({"error": "That username is taken."}), 409
        _record_account_created()

        session.clear()
        session["user_id"] = user["username"]
        session["db_user_id"] = user["id"]
        session["is_admin"] = False
        stamp_session_nonce(session, user)
        session.permanent = coerce_bool(data.get("remember_me"), default=False)
        logger.info(
            "Shelfmark user created (source=self_signup, username=%s, role=user, ip=%s)",
            username,
            ip_address,
        )
        return jsonify({"success": True}), 201
