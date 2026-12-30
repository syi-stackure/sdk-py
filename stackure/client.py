"""HTTP layer for the Stackure SDK. Standard library only."""

import http.client
import io
import json
import socket
import time
import urllib.parse
from collections.abc import Callable, Sequence
from typing import Any

from .config import (
    DIRECTORY_TEAMS_PATH,
    DIRECTORY_USERS_PATH,
    EXCHANGE_PATH,
    MAGIC_LINK_PATH,
    MAX_CHECK_OUTAGE_S,
    MAX_OUTAGE_GAP_S,
    MAX_RETRIES,
    PLATFORM_COOKIE,
    REQUEST_TIMEOUT_S,
    RETRY_DELAY_S,
    SESSION_COOKIE,
    SIGN_IN_PAGE,
    SIGN_OUT_PATH,
    VALIDATE_PATH,
    app_id,
    app_secret,
    app_secret_if_set,
    required_base_url,
)
from .errors import StackureError
from .types import DirectoryPage, DirectoryUser, MagicLinkResponse, Request, Session, Team, User
from .validation import is_uuid, validate_email


_kept: list[http.client.HTTPConnection] = []
_outage: tuple[float, float] | None = None
_answered = False


def note_failed_check() -> bool:
    global _outage, _answered
    now = time.monotonic()
    since, last_failure = _outage or (now, now)
    if _answered and now - last_failure > MAX_OUTAGE_GAP_S:
        since = now
    _outage, _answered = (since, now), False
    return now - since > MAX_CHECK_OUTAGE_S


def _note_answered_check() -> None:
    global _answered
    _answered = True


def drop_kept() -> None:
    """Close the open connections, as a forked child must not share them."""
    while conn := _take_kept():
        conn.close()


def _take_kept() -> http.client.HTTPConnection | None:
    try:
        return _kept.pop()
    except IndexError:
        return None


def _timeout() -> StackureError:
    return StackureError("timeout", f"request timed out after {REQUEST_TIMEOUT_S}s")


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


class _Raw(socket.SocketIO):
    def __init__(self, sock: Any, deadline: float) -> None:
        super().__init__(sock, "rb")
        sock._io_refs += 1
        self.deadline = deadline

    def readinto(self, b: Any) -> int | None:
        self._sock.settimeout(_left(self.deadline))
        return super().readinto(b)


def _response(deadline: float) -> type[http.client.HTTPResponse]:
    class R(http.client.HTTPResponse):
        def __init__(self, sock: Any, *a: Any, **kw: Any) -> None:
            super().__init__(sock, *a, **kw)
            self.fp.close()
            self.fp = io.BufferedReader(_Raw(sock, deadline))

    return R


def _read(resp: Any) -> bytes:
    try:
        return resp.read()
    except (OSError, http.client.HTTPException):
        raise
    except Exception as exc:
        raise StackureError("network", "failed to read response body", resp.status) from exc


def _handle_response(status: int, raw: bytes, parse: bool) -> Any:
    text = raw.decode("utf-8", "replace")
    if not 200 <= status < 300:
        body = text or "unknown error"
        if status == 401:
            raise StackureError("auth", body, 401)
        if status == 403:
            raise StackureError("forbidden", body, 403)
        raise StackureError("network", f"api error ({status}): {body}", status)
    if not parse:
        return None
    try:
        return json.loads(text)
    except ValueError as exc:
        raise StackureError("network", "invalid JSON response from server", status) from exc


def _request(
    method: str,
    path: str,
    *,
    body: Any = None,
    query: dict[str, str] | list[tuple[str, str]] | None = None,
    token: str = "",
    bearer: str = "",
    credential: str = "",
    ua: str = "",
    ip: str = "",
    parse: bool = True,
    got: dict[str, str] | None = None,
) -> Any:
    base = urllib.parse.urlsplit(required_base_url())
    target = base.path + path
    if query:
        target += "?" + urllib.parse.urlencode(query)

    data = json.dumps(body).encode() if body is not None else None
    secret = app_secret_if_set() if bearer else app_secret()
    headers = {"X-App-Secret": secret} if secret else {}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if credential:
        headers["Authorization"] = f"Bearer {credential}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    if ua:
        headers["User-Agent"] = ua
    if ip:
        headers["Stackure-Client-IP"] = ip
    if token:
        headers["Cookie"] = f"{PLATFORM_COOKIE}={token}"

    cls = http.client.HTTPSConnection if base.scheme == "https" else http.client.HTTPConnection
    deadline = time.monotonic() + REQUEST_TIMEOUT_S
    delay = 0.0
    for attempt in range(MAX_RETRIES + 1):
        time.sleep(delay)
        delay = RETRY_DELAY_S
        has_retry = method == "GET" and attempt < MAX_RETRIES
        tries = MAX_RETRIES - attempt + 1 if has_retry else 1
        conn = _take_kept() if has_retry else None
        was_kept = conn is not None
        try:
            try_deadline = time.monotonic() + _left(deadline) / tries
            conn = conn or cls(base.netloc, timeout=_left(try_deadline))
            conn.response_class = _response(try_deadline)
            if not was_kept:
                conn.connect()
            conn.sock.settimeout(_left(try_deadline))
            conn.request(method, target, body=data, headers=headers)
            resp = conn.getresponse()
            if got is not None:
                got.clear()
                got.update((k.lower(), v) for k, v in resp.getheaders())
            status, payload = resp.status, _read(resp) if parse else b""
            if method == "GET" and status < 500 and conn.sock:
                _kept.append(conn)
                conn = None
        except TimeoutError as exc:
            drop_kept()
            if not has_retry:
                raise _timeout() from exc
            delay = 0.0
            continue
        except (OSError, http.client.HTTPException) as exc:
            drop_kept()
            if was_kept:
                delay = 0.0
                continue
            if not has_retry or deadline - time.monotonic() <= RETRY_DELAY_S:
                raise StackureError("network", f"network request failed: {exc}") from exc
            continue
        finally:
            if conn:
                conn.close()
        if status >= 500 and has_retry and deadline - time.monotonic() > RETRY_DELAY_S:
            continue
        return _handle_response(status, payload, parse)


def client_ip(request: Request) -> str:
    """The client's address: first ``X-Forwarded-For`` entry, else the peer."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def is_https(request: Request) -> bool:
    """Whether the browser's connection is secure, by its scheme or ``X-Forwarded-Proto``."""
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    schemes = (request.scheme, proto)
    return "https" in schemes or "wss" in schemes


def cookie_name(request: Request, name: str) -> str:
    """``name`` as the browser keeps it, with ``__Host-`` over https."""
    return f"__Host-{name}" if is_https(request) else name


def cookie(request: Request, name: str) -> str:
    """Read a single cookie off ``request``, or ``""`` if absent."""
    name = cookie_name(request, name)
    for part in request.headers.get("cookie", "").split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip(" \t") == name:
            value = value.strip(" \t")
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            return value
    return ""


def session_token(request: Request) -> str:
    """The session token from the app's session cookie."""
    return cookie(request, SESSION_COOKIE)


def _user(data: Any) -> User | None:
    if not data:
        return None
    try:
        return User(
            user_id=data["user_id"],
            account_id=data["account_id"],
            user_email=data["user_email"],
            user_first_name=data["user_first_name"],
            user_last_name=data["user_last_name"],
            user_is_app_admin=data.get("user_is_app_admin") is True,
            user_teams=_teams(data.get("user_teams")),
        )
    except (KeyError, TypeError) as exc:
        raise StackureError("network", "unexpected user payload format") from exc


def _team(t: Any) -> Team:
    return Team(team_id=t["team_id"], team_name=t["team_name"])


def _teams(data: Any) -> tuple[Team, ...]:
    return tuple(_team(t) for t in data or ())


def _directory_user(u: Any) -> DirectoryUser:
    return DirectoryUser(
        user_id=u["user_id"],
        user_email=u["user_email"],
        user_first_name=u["user_first_name"],
        user_last_name=u["user_last_name"],
    )


def send_magic_link(email: str) -> MagicLinkResponse:
    """Send a passwordless sign-in email.

    Args:
        email: Recipient's email address.

    Returns:
        The API's confirmation message.

    Raises:
        StackureError: ``code`` is one of ``"validation"``, ``"auth"``,
            ``"forbidden"``, ``"timeout"``, ``"network"``.

    Example:
        >>> send_magic_link("user@example.com").message
        'Magic link sent'
    """
    validate_email(email)
    body = {"user_email": email, "app_id": app_id()}
    data = _request("POST", MAGIC_LINK_PATH, body=body)
    try:
        return MagicLinkResponse(message=data["message"])
    except (KeyError, TypeError) as exc:
        raise StackureError("network", "unexpected API response format") from exc


def validate_token(
    token: str, request: Request, dev: dict[str, str] | None = None
) -> tuple[Session, int, bool]:
    """Validate an explicit session ``token`` for ``request``'s browser.

    ``dev`` holds the ``return`` and ``challenge`` query values of a localhost
    sign-in. With it the call is made even without a well-formed token, so
    Stackure can build that sign-in URL.

    Returns the session, the ``events_waiting`` count and whether the call
    renewed the session.
    """
    app = app_id()

    if not is_uuid(token) and not dev:
        session = Session(
            authenticated=False,
            sign_in_url=f"{required_base_url()}{SIGN_IN_PAGE}?app_id={app}",
        )
        return session, 0, False

    data = _get_with_session(
        VALIDATE_PATH,
        {"app_id": app, **(dev or {})},
        token if is_uuid(token) else "",
        request,
    )
    session = Session(
        authenticated=bool(data.get("authenticated")),
        user=_user(data.get("user")),
        sign_in_url=data.get("sign_in_url") or "",
    )
    _note_answered_check()
    return session, _events_waiting(data), data.get("renewed") is True


def _events_waiting(data: Any) -> int:
    waiting = data.get("events_waiting")
    return waiting if isinstance(waiting, int) else 0


def exchange_code(code: str, verifier: str, request: Request) -> str:
    """Swap a localhost sign-in ``code`` and its ``verifier`` for an app session token.

    Never retried: a code works once, and using it again ends the session it
    was swapped for.

    Raises:
        StackureError: On any transport or API failure, or a response without
            a well-formed token.
    """
    data = _request(
        "POST",
        EXCHANGE_PATH,
        body={"app_id": app_id(), "code": code, "verifier": verifier},
        ua=request.headers.get("user-agent", ""),
        ip=client_ip(request),
    )
    token = data.get("session_token") if isinstance(data, dict) else None
    if not isinstance(token, str) or not is_uuid(token):
        raise StackureError("network", "invalid exchange response")
    return token


def fetch_directory_users(
    request: Request, query: str, cursor: str, limit: int | None, ids: Sequence[str]
) -> DirectoryPage[DirectoryUser]:
    """One page of the users in the caller's organization who can open the app."""
    return _fetch_directory(
        DIRECTORY_USERS_PATH, _directory_user, request, query, cursor, limit, ids
    )


def fetch_directory_teams(
    request: Request, query: str, cursor: str, limit: int | None, ids: Sequence[str]
) -> DirectoryPage[Team]:
    """One page of the teams in the caller's organization that have the app."""
    return _fetch_directory(
        DIRECTORY_TEAMS_PATH, _team, request, query, cursor, limit, ids
    )


def _fetch_directory[T](
    path: str,
    item: Callable[[Any], T],
    request: Request,
    query: str,
    cursor: str,
    limit: int | None,
    ids: Sequence[str],
) -> DirectoryPage[T]:
    """Fetch one directory page, decoding each entry with ``item``.

    A request without a well-formed session token raises ``"auth"`` without a
    Stackure call.

    Raises:
        StackureError: On invalid input, or any transport or API failure.
    """
    q = [("app_id", app_id())]
    token = session_token(request)
    if not is_uuid(token):
        raise StackureError("auth", "invalid session")
    if query:
        q.append(("q", query))
    if cursor:
        q.append(("cursor", cursor))
    if limit:
        q.append(("limit", str(limit)))
    q += [("id", i) for i in ids]

    got: dict[str, str] = {}
    data = _get_with_session(path, q, token, request, got)
    total = got.get("x-total-count", "")
    try:
        return DirectoryPage(
            items=tuple(item(x) for x in data),
            next_cursor=got.get("x-next-cursor") or None,
            total=int(total) if total.isdecimal() else None,
        )
    except (KeyError, TypeError) as exc:
        raise StackureError("network", "unexpected API response format") from exc


def _get_with_session(
    path: str,
    query: dict[str, str] | list[tuple[str, str]],
    token: str,
    request: Request,
    got: dict[str, str] | None = None,
) -> Any:
    return _request(
        "GET",
        path,
        query=query,
        token=token,
        ua=request.headers.get("user-agent", ""),
        ip=client_ip(request),
        got=got,
    )


def validate_mcp(url: str, token: str, request: Request) -> tuple[User | None, str, int]:
    """Validate an MCP bearer ``token`` for the MCP endpoint at ``url``.

    Returns the user when authenticated, else ``None``, with the
    ``WWW-Authenticate`` value to answer with and the ``events_waiting``
    count. A token that is not well formed is never sent; the call is still
    made, without it.

    Raises:
        StackureError: On invalid input, or any transport or API failure.
    """
    data = _request(
        "GET",
        VALIDATE_PATH,
        query={"app_id": app_id(), "mcp": url},
        credential=token if is_uuid(token) else "",
        ua=request.headers.get("user-agent", ""),
        ip=client_ip(request),
    )
    user = _user(data.get("user")) if data.get("authenticated") else None
    _note_answered_check()
    return user, data.get("www_authenticate") or "Bearer", _events_waiting(data)


def sign_out(token: str, request: Request) -> None:
    """End the user's access everywhere, authorized by the app session ``token``.

    The app secret is sent too when it's set; without it the call still goes
    out. A token that is not well formed is never sent. Any 2xx status is success;
    the response body is neither read nor parsed.

    Raises:
        StackureError: On any transport failure or non-2xx status.
    """
    if not is_uuid(token):
        return
    _request(
        "POST",
        SIGN_OUT_PATH,
        bearer=token,
        ua=request.headers.get("user-agent", ""),
        ip=client_ip(request),
        parse=False,
    )
