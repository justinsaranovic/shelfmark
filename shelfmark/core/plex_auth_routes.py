"""Sign in with Plex for Local (builtin) authentication.

Off by default. An admin turns it on in Settings -> Security and names their Plex server by
its machine identifier. The login flow is Plex's PIN flow, run on the server so the Plex
token never reaches the browser:

1. ``POST /api/auth/plex/start`` creates a PIN at plex.tv, keeps it in the session, and
   returns the app.plex.tv URL the browser opens in a popup.
2. The browser polls ``POST /api/auth/plex/poll``. Once the person has approved the PIN,
   plex.tv hands this server their token; it reads their account and the servers they can
   reach, and signs them in only if the configured server is among them.

The first time, a Plex account is linked to an existing local user with the same email
(never to an admin unless the Plex account owns the server) or gets a new ``user`` account.
Accounts are local (``builtin``) users with ``plex_id`` set, so an admin can still manage
them, give them a password, or remove them like any other user.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlencode

import requests
from flask import current_app, jsonify, request, session

from shelfmark.core.auth_modes import AUTH_SOURCE_BUILTIN, normalize_auth_source
from shelfmark.core.config import config as app_config
from shelfmark.core.external_user_linking import find_unique_user_by_email
from shelfmark.core.logger import setup_logger
from shelfmark.core.request_helpers import coerce_bool
from shelfmark.core.session_auth import stamp_session_nonce
from shelfmark.download.network import get_proxies

if TYPE_CHECKING:
    from collections.abc import Callable

    from flask import Flask
    from werkzeug.wrappers import Response

    from shelfmark.core.user_db import UserDB

logger = setup_logger(__name__)

PLEX_LOGIN_ENABLED_SETTING = "PLEX_LOGIN_ENABLED"
PLEX_SERVER_ID_SETTING = "PLEX_LOGIN_SERVER_ID"

PLEX_TV_URL = "https://plex.tv"
PLEX_AUTH_APP_URL = "https://app.plex.tv/auth"
PLEX_PRODUCT = "Shelfmark"
PLEX_HTTP_TIMEOUT_SECONDS = 10

# How long a started sign-in stays valid in the session.
PIN_LIFETIME_SECONDS = 600.0
# The browser polls about every two seconds; ask plex.tv at most this often per session.
PIN_CHECK_INTERVAL_SECONDS = 1.5
# Sign-ins one client IP may start in the window.
PLEX_STARTS_PER_IP = 10
PLEX_START_WINDOW_SECONDS = 600.0

_SESSION_PIN_KEY = "plex_login_pin"
_USERNAME_CLEANUP = re.compile(r"[^A-Za-z0-9._@-]+")
_MAX_USERNAME_LENGTH = 64

PlexAccess = Literal["owner", "shared"]

_rate_lock = threading.Lock()
_starts_by_ip: dict[str, deque[float]] = {}


class PlexError(Exception):
    """plex.tv could not be reached or answered unexpectedly."""


def _now() -> float:
    return time.time()


def _take_start(ip_address: str) -> bool:
    """Record a sign-in start from ``ip_address``; False when it is over the limit."""
    now = _now()
    with _rate_lock:
        for key in [key for key in _starts_by_ip if key != ip_address]:
            times = _starts_by_ip[key]
            while times and now - times[0] >= PLEX_START_WINDOW_SECONDS:
                times.popleft()
            if not times:
                del _starts_by_ip[key]
        times = _starts_by_ip.setdefault(ip_address, deque())
        while times and now - times[0] >= PLEX_START_WINDOW_SECONDS:
            times.popleft()
        if len(times) >= PLEX_STARTS_PER_IP:
            return False
        times.append(now)
        return True


def reset_rate_limits() -> None:
    """Forget recorded sign-in starts (for tests)."""
    with _rate_lock:
        _starts_by_ip.clear()


def _server_id() -> str:
    return str(app_config.get(PLEX_SERVER_ID_SETTING, "") or "").strip()


def plex_login_status(auth_mode: str, *, disable_local_auth: bool) -> dict[str, bool]:
    """Return the ``/api/auth/check`` field that offers Plex sign-in, or ``{}``."""
    if auth_mode != AUTH_SOURCE_BUILTIN or disable_local_auth:
        return {}
    if not coerce_bool(app_config.get(PLEX_LOGIN_ENABLED_SETTING, False), default=False):
        return {}
    if not _server_id():
        return {}
    return {"plex_login_enabled": True}


def _client_identifier() -> str:
    """Return a stable Plex client id for this instance, without revealing the secret key."""
    secret = current_app.secret_key or ""
    secret_bytes = secret if isinstance(secret, bytes) else str(secret).encode("utf-8")
    return hashlib.sha256(b"shelfmark-plex-login:" + secret_bytes).hexdigest()[:32]


def _plex_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "X-Plex-Product": PLEX_PRODUCT,
        "X-Plex-Client-Identifier": _client_identifier(),
        "X-Plex-Device-Name": PLEX_PRODUCT,
        "X-Plex-Platform": "Web",
    }
    if token:
        headers["X-Plex-Token"] = token
    return headers


def _plex_request(
    method: str,
    path: str,
    *,
    token: str | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    url = f"{PLEX_TV_URL}{path}"
    try:
        response = requests.request(
            method,
            url,
            headers=_plex_headers(token),
            params=params,
            timeout=PLEX_HTTP_TIMEOUT_SECONDS,
            proxies=get_proxies(url),
        )
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError) as exc:
        msg = f"plex.tv request failed: {method} {path}"
        raise PlexError(msg) from exc


def create_pin() -> tuple[int, str]:
    """Create a Plex sign-in PIN; returns ``(id, code)``."""
    data = _plex_request("POST", "/api/v2/pins", params={"strong": "true"})
    if not isinstance(data, dict):
        msg = "plex.tv returned no PIN"
        raise PlexError(msg)
    pin_id, code = data.get("id"), data.get("code")
    if not isinstance(pin_id, int) or not isinstance(code, str) or not code:
        msg = "plex.tv returned an unexpected PIN"
        raise PlexError(msg)
    return pin_id, code


def check_pin(pin_id: int, code: str) -> str | None:
    """Return the Plex token once the PIN has been approved, else None."""
    data = _plex_request("GET", f"/api/v2/pins/{pin_id}", params={"code": code})
    token = data.get("authToken") if isinstance(data, dict) else None
    return token if isinstance(token, str) and token else None


def fetch_account(token: str) -> dict[str, Any]:
    """Return the Plex account behind ``token``."""
    data = _plex_request("GET", "/api/v2/user", token=token)
    if not isinstance(data, dict) or data.get("id") in (None, ""):
        msg = "plex.tv returned no account"
        raise PlexError(msg)
    return data


def fetch_server_access(token: str, server_id: str) -> PlexAccess | None:
    """Return how the account behind ``token`` reaches ``server_id``, or None if it cannot."""
    data = _plex_request("GET", "/api/v2/resources", token=token)
    if not isinstance(data, list):
        msg = "plex.tv returned no resources"
        raise PlexError(msg)
    for resource in data:
        if not isinstance(resource, dict):
            continue
        provides = str(resource.get("provides") or "").split(",")
        if "server" not in provides or resource.get("clientIdentifier") != server_id:
            continue
        return "owner" if resource.get("owned") else "shared"
    return None


def auth_url_for(code: str) -> str:
    """Return the app.plex.tv URL that asks the person to approve PIN ``code``."""
    query = urlencode(
        {
            "clientID": _client_identifier(),
            "code": code,
            "context[device][product]": PLEX_PRODUCT,
        }
    )
    return f"{PLEX_AUTH_APP_URL}#?{query}"


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _base_username(account: dict[str, Any]) -> str:
    for candidate in (account.get("username"), account.get("title")):
        cleaned = _USERNAME_CLEANUP.sub("", _text(candidate)).strip("._@-")
        if len(cleaned) >= 2:
            return cleaned[:_MAX_USERNAME_LENGTH]
    return f"plex{account['id']}"


def _free_username(user_db: UserDB, base: str) -> str:
    taken = {str(user.get("username") or "").lower() for user in user_db.list_users()}
    candidate = base
    suffix = 1
    while candidate.lower() in taken:
        tail = f"_{suffix}"
        candidate = f"{base[: _MAX_USERNAME_LENGTH - len(tail)]}{tail}"
        suffix += 1
    return candidate


class PlexLinkRefusedError(Exception):
    """The Plex account matches a local user it must not be linked to."""


def provision_plex_user(
    user_db: UserDB, account: dict[str, Any], access: PlexAccess
) -> tuple[dict[str, Any], str]:
    """Find, link or create the local user for a Plex account; returns ``(user, action)``.

    Matching: the linked ``plex_id`` first, then a unique local user with the same email.
    An email match is only linked when that user signs in locally (``builtin``), is not
    linked to another Plex account, and is not an admin, unless the Plex account owns the
    server. Otherwise a new ``user`` account is created.
    """
    plex_id = str(account["id"])
    linked = user_db.get_user(plex_id=plex_id)
    if linked is not None:
        return linked, "matched"

    email = _text(account.get("email")) or None
    display_name = _text(account.get("title")) or _text(account.get("username")) or None
    by_email = find_unique_user_by_email(user_db, email) if email else None
    if by_email is not None:
        source = normalize_auth_source(by_email.get("auth_source"), by_email.get("oidc_subject"))
        if source != AUTH_SOURCE_BUILTIN or by_email.get("plex_id"):
            msg = "email belongs to an account that cannot be linked to Plex"
            raise PlexLinkRefusedError(msg)
        if by_email.get("role") == "admin" and access != "owner":
            msg = "email belongs to an admin and the Plex account does not own the server"
            raise PlexLinkRefusedError(msg)
        user_db.update_user(by_email["id"], plex_id=plex_id)
        return user_db.get_user(user_id=by_email["id"]) or by_email, "linked"

    if email and any(
        _text(user.get("email")).lower() == email.lower() for user in user_db.list_users()
    ):
        # More than one local user has this email; linking any of them would be a guess.
        msg = "email matches more than one account"
        raise PlexLinkRefusedError(msg)

    created = user_db.create_user(
        username=_free_username(user_db, _base_username(account)),
        email=email,
        display_name=display_name,
        auth_source=AUTH_SOURCE_BUILTIN,
        role="user",
        plex_id=plex_id,
    )
    return created, "created"


def _pending_pin() -> dict[str, Any] | None:
    pin = session.get(_SESSION_PIN_KEY)
    if not isinstance(pin, dict):
        return None
    if not isinstance(pin.get("id"), int) or not isinstance(pin.get("code"), str):
        return None
    return pin


def register_plex_auth_routes(
    app: Flask,
    *,
    get_user_db: Callable[[], UserDB | None],
    resolve_auth_mode: Callable[[], str],
    get_client_ip: Callable[[], str],
    disable_local_auth: Callable[[], bool],
) -> None:
    """Register ``POST /api/auth/plex/start`` and ``POST /api/auth/plex/poll``."""

    def _available() -> bool:
        return bool(plex_login_status(resolve_auth_mode(), disable_local_auth=disable_local_auth()))

    @app.route("/api/auth/plex/start", methods=["POST"])
    def api_plex_start() -> Response | tuple[Response, int]:
        """Create a Plex PIN for this session and return the URL to approve it."""
        if not _available():
            return jsonify({"error": "Sign in with Plex is not available"}), 404

        ip_address = get_client_ip()
        if not _take_start(ip_address):
            logger.warning("Plex sign-in rate limit reached for IP %s", ip_address)
            return jsonify({"error": "Too many sign-in attempts. Try again later."}), 429

        try:
            pin_id, code = create_pin()
        except PlexError:
            logger.exception("Could not start a Plex sign-in")
            return jsonify({"error": "Could not reach Plex. Try again shortly."}), 502

        data = request.get_json(silent=True)
        remember_me = (
            coerce_bool(data.get("remember_me"), default=False) if isinstance(data, dict) else False
        )
        session[_SESSION_PIN_KEY] = {
            "id": pin_id,
            "code": code,
            "started": _now(),
            "checked": 0.0,
            "remember_me": remember_me,
        }
        return jsonify({"auth_url": auth_url_for(code)})

    @app.route("/api/auth/plex/poll", methods=["POST"])
    def api_plex_poll() -> Response | tuple[Response, int]:
        """Sign the session in once its Plex PIN is approved; ``pending`` until then."""
        if not _available():
            session.pop(_SESSION_PIN_KEY, None)
            return jsonify({"error": "Sign in with Plex is not available"}), 404

        pin = _pending_pin()
        if pin is None:
            return jsonify({"error": "No Plex sign-in in progress. Start again."}), 400

        now = _now()
        if now - float(pin.get("started") or 0) > PIN_LIFETIME_SECONDS:
            session.pop(_SESSION_PIN_KEY, None)
            return jsonify({"error": "The Plex sign-in timed out. Start again."}), 410
        if now - float(pin.get("checked") or 0) < PIN_CHECK_INTERVAL_SECONDS:
            return jsonify({"status": "pending"})
        session[_SESSION_PIN_KEY] = {**pin, "checked": now}

        try:
            token = check_pin(pin["id"], pin["code"])
        except PlexError:
            logger.warning("Could not check a Plex sign-in PIN", exc_info=True)
            return jsonify({"status": "pending"})
        if token is None:
            return jsonify({"status": "pending"})
        session.pop(_SESSION_PIN_KEY, None)

        ip_address = get_client_ip()
        try:
            account = fetch_account(token)
            access = fetch_server_access(token, _server_id())
        except PlexError:
            logger.exception("Could not read the Plex account after sign-in")
            return jsonify({"error": "Could not reach Plex. Try again shortly."}), 502

        plex_name = _text(account.get("username")) or _text(account.get("title"))
        if access is None:
            logger.warning(
                "Plex sign-in refused: account %s (%s) has no access to the server (ip=%s)",
                account.get("id"),
                plex_name,
                ip_address,
            )
            return jsonify({"error": "Your Plex account doesn't have access to this server."}), 403

        user_db = get_user_db()
        if user_db is None:
            return jsonify({"error": "Sign-in is unavailable"}), 503
        if not any(user.get("role") == "admin" for user in user_db.list_users()):
            # Without an admin this is a half-set-up instance; nobody signs in from outside.
            return jsonify({"error": "Sign in with Plex is not available"}), 404

        try:
            user, action = provision_plex_user(user_db, account, access)
        except PlexLinkRefusedError as exc:
            logger.warning(
                "Plex sign-in refused for account %s (%s): %s (ip=%s)",
                account.get("id"),
                plex_name,
                exc,
                ip_address,
            )
            return jsonify(
                {
                    "error": (
                        "An account with your Plex email already exists and can't be linked "
                        "automatically. Ask the admin."
                    )
                }
            ), 409
        except ValueError:
            logger.exception("Could not create a user for Plex account %s", account.get("id"))
            return jsonify({"error": "Could not create your account. Try again."}), 409

        is_admin = user.get("role") == "admin"
        session.clear()
        session["user_id"] = user["username"]
        session["db_user_id"] = user["id"]
        session["is_admin"] = is_admin
        stamp_session_nonce(session, user)
        session.permanent = bool(pin.get("remember_me"))
        logger.info(
            "Login successful for user '%s' from IP %s (plex, %s, plex_account=%s, is_admin=%s)",
            user["username"],
            ip_address,
            action,
            account.get("id"),
            is_admin,
        )
        return jsonify({"status": "signed_in"})
