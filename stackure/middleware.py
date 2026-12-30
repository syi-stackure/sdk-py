"""Session verification and the ASGI/WSGI authentication middleware."""

import asyncio
import base64
import functools
import hashlib
import io
import json
import logging
import posixpath
import re
import secrets
import urllib.parse
from collections.abc import Callable, Sequence
from http import HTTPStatus
from inspect import iscoroutinefunction
from typing import Any

from .client import (
    cookie,
    cookie_name,
    exchange_code,
    fetch_directory_teams,
    fetch_directory_users,
    is_https,
    note_failed_check,
    session_token,
    sign_out,
    validate_mcp,
    validate_token,
)
from .config import (
    CODE_COOKIE,
    CODE_MAX_AGE,
    CODE_PARAM,
    HOME_PAGE,
    MAX_HANDOFF_BODY,
    MAX_RETURN,
    RETURN_COOKIE,
    RETURN_MAX_AGE,
    SESSION_COOKIE,
    SESSION_COOKIE_MAX_AGE,
    SIGN_IN_PAGE,
    SIGN_OUT_PAGE,
    TOKEN_PARAM,
    USER_KEY,
    VERIFIER_BYTES,
    VERIFIER_COOKIE,
    VERIFIER_MAX_AGE,
    base_url,
    origin,
)
from .errors import StackureError
from .events import knock_status, knock_status_async, note_events, note_loop
from .types import (
    DirectoryPage,
    DirectoryUser,
    Redirect,
    Request,
    Session,
    Team,
    User,
    VerifyError,
    VerifyResult,
)
from .validation import is_loopback_host

_logger = logging.getLogger(__name__)
_CODE_RE = re.compile(r"^[0-9a-f]{64}$")
_RETURN_RE = re.compile(r"/(?![/\\])[\x21-\x7e]*")

_HEADER_MESSAGES = ("http.response.start", "websocket.accept", "websocket.http.response.start")

type _Reply = tuple[int, list[tuple[str, str]], bytes]


def _wsgi_text(value: str) -> str:
    return value.encode("latin-1", "replace").decode("utf-8", "replace")


def _from_wsgi(environ: dict[str, Any]) -> Request:
    headers = {
        key[5:].lower().replace("_", "-"): value
        for key, value in environ.items()
        if key.startswith("HTTP_") and isinstance(value, str)
    }
    for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
        if environ.get(key):
            headers[name] = environ[key]
    return Request(
        method=(environ.get("REQUEST_METHOD") or "GET").upper(),
        path=_wsgi_text(environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")) or "/",
        query=environ.get("QUERY_STRING", ""),
        headers=headers,
        remote_addr=environ.get("REMOTE_ADDR", ""),
        scheme=environ.get("wsgi.url_scheme", "http"),
    )


def _from_asgi(scope: dict[str, Any]) -> Request:
    headers: dict[str, str] = {}
    for key, value in scope.get("headers") or []:
        name, text = key.decode("latin-1").lower(), value.decode("latin-1")
        if name in headers:
            text = headers[name] + ("; " if name == "cookie" else ",") + text
        headers[name] = text
    client = scope.get("client") or ("", 0)
    return Request(
        method=(scope.get("method") or "GET").upper(),
        path=scope.get("path") or "/",
        query=(scope.get("query_string") or b"").decode("latin-1"),
        headers=headers,
        remote_addr=client[0] or "",
        scheme=scope.get("scheme") or "http",
    )


def to_request(source: Any) -> Request:
    """Normalize a WSGI ``environ``, an ASGI ``scope`` or a framework request.

    Accepts anything exposing ``.scope`` (Starlette, FastAPI), ``.environ``
    (Flask, Werkzeug) or ``.META`` (Django).
    """
    if isinstance(source, Request):
        return source
    if not isinstance(source, dict):
        for attr in ("scope", "environ", "META"):
            found = getattr(source, attr, None)
            if isinstance(found, dict):
                source = found
                break
    if isinstance(source, dict):
        if "REQUEST_METHOD" in source:
            return _from_wsgi(source)
        if "type" in source or "headers" in source:
            return _from_asgi(source)
    raise TypeError(f"cannot read an HTTP request from {type(source).__name__}")


def _is_loopback(request: Request) -> bool:
    return is_loopback_host(request.headers.get("host", ""))


def verify(request: Any) -> VerifyResult:
    """Verify a request without raising.

    Callers inspect ``authenticated`` and decide how to respond. Transport and
    API failures come back as a 500 result.

    Args:
        request: A WSGI ``environ``, ASGI ``scope`` or framework request.

    Example:
        >>> result = verify(request)
        >>> if not result.authenticated:
        ...     return result.error.message, result.error.code
    """
    return _check(request)[0]


def _check(request: Any, dev: dict[str, str] | None = None) -> tuple[VerifyResult, bool]:
    try:
        normalised = to_request(request)
        session, renewed = _validate(session_token(normalised), normalised, dev)
    except Exception as exc:
        return VerifyResult(error=_verify_failed(exc)), False

    user = session.user
    if not session.authenticated or user is None:
        error = VerifyError(401, "Valid authentication required", session.sign_in_url)
        return VerifyResult(error=error), False

    return VerifyResult(authenticated=True, user=user), renewed


def validate_session(request: Any) -> Session:
    """Validate ``request``'s session against Stackure.

    A request without a well-formed session token gets the sign-in URL
    without a Stackure call.

    Most callers want :func:`~stackure.verify` or :func:`~stackure.auth`.

    Args:
        request: A WSGI ``environ``, ASGI ``scope`` or framework request.

    Raises:
        StackureError: On invalid input, or any transport or API failure.
    """
    normalised = to_request(request)
    return _validate(session_token(normalised), normalised)[0]


def _validate(
    token: str, request: Request, dev: dict[str, str] | None = None
) -> tuple[Session, bool]:
    session, waiting, renewed = validate_token(token, request, dev)
    note_events(waiting)
    return session, renewed


def _log_failed_call(what: str, exc: Exception) -> None:
    refused = not isinstance(exc, StackureError) or exc.code == "validation" or (exc.status_code or 0) // 100 == 4
    level = logging.ERROR if refused or note_failed_check() else logging.INFO
    _logger.log(level, "stackure: %s: %s", what, exc)


def _verify_failed(exc: Exception) -> VerifyError:
    _log_failed_call("verification error", exc)
    return VerifyError(500, "Authentication verification failed")


def directory_users(
    request: Any,
    *,
    query: str = "",
    cursor: str = "",
    limit: int | None = None,
    ids: Sequence[str] = (),
) -> DirectoryPage[DirectoryUser]:
    """List the users in the caller's Stackure organization who can open the app.

    For pickers and sharing. Returns one page, sorted by first name, then last
    name. Authenticated by the request's session cookie, so call it from a
    route behind :func:`auth`; MCP bearer tokens are not accepted. Synchronous,
    like :func:`verify`.

    Args:
        request: A WSGI ``environ``, ASGI ``scope`` or framework request.
        query: Search text, matching name, email and job title.
        cursor: ``next_cursor`` from the previous page.
        limit: Page size: 100 by default, 200 at most.
        ids: Only these IDs that can open the app, up to 200, to check or
            name people you already store.

    Raises:
        StackureError: ``"auth"`` when there is no valid session, or any
            other transport or API failure.

    Example:
        >>> page = directory_users(request, query="ada")
        >>> emails = [u.user_email for u in page.items]
        >>> if page.next_cursor:
        ...     page = directory_users(request, query="ada", cursor=page.next_cursor)
    """
    return fetch_directory_users(to_request(request), query, cursor, limit, ids)


def directory_teams(
    request: Any,
    *,
    query: str = "",
    cursor: str = "",
    limit: int | None = None,
    ids: Sequence[str] = (),
) -> DirectoryPage[Team]:
    """List the teams in the caller's Stackure organization that have the app.

    Every team when the app is available to everyone, otherwise the teams it's
    shared with. Returns one page, sorted by name. Authenticated and called
    like :func:`directory_users`; ``query`` matches the team name.

    Raises:
        StackureError: ``"auth"`` when there is no valid session, or any
            other transport or API failure.

    Example:
        >>> names = [t.team_name for t in directory_teams(request, limit=50).items]
    """
    return fetch_directory_teams(to_request(request), query, cursor, limit, ids)


def user_from_request(source: Any) -> User | None:
    """The user attached by :func:`auth`, or ``None`` if not authenticated."""
    if not isinstance(source, dict):
        for attr in ("scope", "environ", "META"):
            found = getattr(source, attr, None)
            if isinstance(found, dict):
                source = found
                break
    return source.get(USER_KEY) if isinstance(source, dict) else None


def _cookie_header(
    request: Request, name: str, value: str, max_age: int
) -> tuple[str, str]:
    parts = [f"{cookie_name(request, name)}={value}", "Path=/", "HttpOnly", "SameSite=Lax"]
    if is_https(request):
        parts.append("Secure")
    parts.append(f"Max-Age={max_age}")
    return ("Set-Cookie", "; ".join(parts))


def _self_url(request: Request) -> str:
    path = request.path
    if not path.startswith("/") or path.startswith(("//", "/\\")):
        return "/"
    path = urllib.parse.quote(path, safe="/:@!$&'()*+,;=")
    return path + (f"?{request.query}" if request.query else "")


def _wants_form(request: Request, origins: tuple[str, ...]) -> bool:
    return (
        request.method == "POST"
        and request.headers.get("origin", "") in origins
        and request.headers.get("content-type", "").startswith(
            "application/x-www-form-urlencoded"
        )
    )


def _same_origin_post(request: Request) -> bool:
    if request.method != "POST":
        return False
    site, sent, host = (request.headers.get(k) for k in ("sec-fetch-site", "origin", "host"))
    if any(v and "," in v for v in (site, sent, host)):
        return False
    if site is not None:
        return site == "same-origin"
    if not sent or not host:
        return False
    scheme, _, authority = sent.lower().partition("://")
    return authority == host.lower() and (scheme == "https" or not is_https(request))


def _form_origins(request: Request) -> tuple[str, ...]:
    return ("null", origin()) if _is_loopback(request) else (origin(),)


def _form(raw: bytes) -> dict[str, str]:
    parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
    return {key: values[0] for key, values in parsed.items()}


def _error_body(error: VerifyError) -> bytes:
    label = "Unauthorized" if error.code == 401 else "Error"
    return json.dumps(
        {"error": label, "message": error.message, "sign_in_url": error.sign_in_url}
    ).encode()


def _accepts_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


def _is_page_visit(request: Request) -> bool:
    dest = request.headers.get("sec-fetch-dest", "document")
    return request.method == "GET" and _accepts_html(request) and dest == "document"


def _return_path(url: str) -> str:
    path, _, query = url.partition("?")
    query = "&".join(p for p in query.split("&") if not p.startswith(f"{TOKEN_PARAM}="))
    to = f"{path}?{query}" if query else path
    fits = len(urllib.parse.quote(to, safe="")) <= MAX_RETURN
    return to if fits and _RETURN_RE.fullmatch(to) else ""


def _keep_return(request: Request) -> tuple[str, str]:
    to = _return_path(_self_url(request))
    value, age = urllib.parse.quote(to, safe=""), RETURN_MAX_AGE if to else 0
    return _cookie_header(request, RETURN_COOKIE, value, age)


def _take_return(request: Request) -> tuple[str, list[tuple[str, str]]]:
    kept = cookie(request, RETURN_COOKIE)
    if not kept or not _is_page_visit(request):
        return "", []
    to = _return_path(urllib.parse.unquote(kept))
    cleared = _cookie_header(request, RETURN_COOKIE, "", 0)
    return "" if to == _return_path(_self_url(request)) else to, [cleared]


def _failure_page(message: str) -> str:
    return f"{base_url()}{SIGN_IN_PAGE}?state=error&message={message}"


def _refuse(request: Request, error: VerifyError) -> _Reply:
    if error.code == 500 and _accepts_html(request):
        return 303, [("Location", _failure_page("appUnavailable"))], b""
    return error.code, [("Content-Type", "application/json")], _error_body(error)


class _Chain(io.RawIOBase):
    def __init__(self, head: bytes, tail: Any) -> None:
        self.head, self.tail = io.BytesIO(head), tail

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        n = self.head.readinto(b)
        if n:
            return n
        d = self.tail.read(len(b))
        b[: len(d)] = d
        return len(d)


def _handoff_wsgi(environ: dict[str, Any], request: Request) -> dict[str, str]:
    if not _wants_form(request, _form_origins(request)):
        return {}
    stream = environ["wsgi.input"]
    if environ.get("CONTENT_LENGTH") is None:
        raw = stream.read(MAX_HANDOFF_BODY + 1)
        if len(raw) > MAX_HANDOFF_BODY:
            environ["wsgi.input"] = io.BufferedReader(_Chain(raw, stream))
            return {}
        environ["wsgi.input"] = io.BytesIO(raw)
        return _form(raw)
    try:
        length = int(environ["CONTENT_LENGTH"] or 0)
    except ValueError:
        return {}
    if length > MAX_HANDOFF_BODY:
        return {}
    raw = stream.read(length) if length > 0 else b""
    environ["wsgi.input"] = io.BytesIO(raw)
    return _form(raw)


async def _handoff_asgi(
    receive: Callable[[], Any], request: Request
) -> tuple[dict[str, str], Callable[[], Any]]:
    if not _wants_form(request, _form_origins(request)):
        return {}, receive

    seen: list[dict[str, Any]] = []
    size = 0
    over = False
    while True:
        message = await receive()
        seen.append(message)
        if message["type"] != "http.request":
            break
        size += len(message.get("body", b""))
        over = size > MAX_HANDOFF_BODY
        if over or not message.get("more_body"):
            break
    raw = b"".join(m.get("body", b"") for m in seen if m["type"] == "http.request")

    async def replay() -> dict[str, Any]:
        return seen.pop(0) if seen else await receive()

    return {} if over else _form(raw), replay


def _adopt(request: Request, form: dict[str, str]) -> _Reply | None:
    token = form.get(TOKEN_PARAM, "") if _wants_form(request, (origin(),)) else ""
    if not token:
        return None
    try:
        adopted = _validate(token, request)[0].authenticated
    except Exception as exc:
        return _refuse(request, _verify_failed(exc))
    if not adopted:
        return None
    session = _cookie_header(request, SESSION_COOKIE, token, SESSION_COOKIE_MAX_AGE)
    return 303, [("Location", _self_url(request)), session], b""


def _dev_sign_in(request: Request, verifier: str) -> dict[str, str]:
    scheme = "https" if is_https(request) else "http"
    digest = hashlib.sha256(verifier.encode()).digest()
    return {
        "return": f"{scheme}://{request.headers.get('host', '')}{_self_url(request)}",
        "challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
    }


def _stash(request: Request, form: dict[str, str]) -> _Reply | None:
    code = form.get(CODE_PARAM, "") if _wants_form(request, ("null", origin())) else ""
    if not _CODE_RE.fullmatch(code):
        return None
    stash = _cookie_header(request, CODE_COOKIE, code, CODE_MAX_AGE)
    return 303, [("Location", _self_url(request)), stash], b""


def _redeem(request: Request) -> _Reply | None:
    code = cookie(request, CODE_COOKIE)
    if not code:
        return None
    clear = [_cookie_header(request, name, "", 0) for name in (CODE_COOKIE, VERIFIER_COOKIE)]

    try:
        token = exchange_code(code, cookie(request, VERIFIER_COOKIE), request)
    except Exception as exc:
        _logger.info("stackure: localhost sign-in failed: %s", exc)
        if _accepts_html(request):
            return 303, [("Location", _failure_page("localhostFailed")), *clear], b""
        return (
            401,
            [*clear, ("Content-Type", "application/json")],
            b'{"error":"localhost sign-in failed, reload to try again"}',
        )

    session = _cookie_header(request, SESSION_COOKIE, token, SESSION_COOKIE_MAX_AGE)
    return 303, [("Location", _self_url(request)), *clear, session], b""


def _auth_verify(
    request: Request, form: dict[str, str]
) -> tuple[User | None | _Reply, list[tuple[str, str]]]:
    local = _is_loopback(request)
    reply = _adopt(request, form)
    if local and not reply:
        reply = _stash(request, form) or _redeem(request)
    if reply:
        return reply, []

    verifier = secrets.token_urlsafe(VERIFIER_BYTES) if local else ""
    result, renewed = _check(request, _dev_sign_in(request, verifier) if local else None)
    error = result.error
    if not result.authenticated and error:
        if error.code == 401 and _accepts_html(request) and error.sign_in_url:
            headers = [("Location", error.sign_in_url)]
            if local:
                headers.append(
                    _cookie_header(request, VERIFIER_COOKIE, verifier, VERIFIER_MAX_AGE)
                )
            elif _is_page_visit(request):
                headers.append(_keep_return(request))
            return (302, headers, b""), []
        return _refuse(request, error), []

    token = session_token(request)
    to, cookies = _take_return(request)
    if renewed:
        cookies.append(_cookie_header(request, SESSION_COOKIE, token, SESSION_COOKIE_MAX_AGE))
    if to:
        return (303, [("Location", to), *cookies], b""), []
    return result.user, cookies


def _is_knock(request: Request) -> bool:
    return request.method == "POST" and "stackure-signature" in request.headers


def _knock_reply(status: int) -> _Reply:
    if status == 204:
        return status, [], b""
    error = b"invalid signature" if status == 401 else b"closed organizations not deleted yet"
    return status, [("Content-Type", "application/json")], b'{"error":"' + error + b'"}'


def _length(status: int, body: bytes) -> list[tuple[str, str]]:
    return [] if status == 204 else [("Content-Length", str(len(body)))]


def _send_wsgi(
    start_response: Callable[..., Any],
    status: int,
    headers: list[tuple[str, str]],
    body: bytes = b"",
) -> list[bytes]:
    start_response(
        f"{status} {HTTPStatus(status).phrase}",
        [*headers, *_length(status, body)],
    )
    return [body]


def _needs_check(scope: dict[str, Any]) -> bool:
    kind = scope.get("type")
    if kind not in ("http", "websocket", "lifespan"):
        raise ValueError(f"stackure: cannot check ASGI scope type {kind!r}")
    return kind != "lifespan"


async def _send_asgi(
    scope: dict[str, Any],
    send: Callable[[dict[str, Any]], Any],
    status: int,
    headers: list[tuple[str, str]],
    body: bytes = b"",
) -> None:
    kind = "http.response"
    if scope["type"] == "websocket":
        kind = "websocket.http.response"
        if kind not in (scope.get("extensions") or {}):
            return await send({"type": "websocket.close", "code": 1008})
    await send(
        {
            "type": f"{kind}.start",
            "status": status,
            "headers": [
                (key.lower().encode("latin-1"), value.encode("latin-1"))
                for key, value in [*headers, *_length(status, body)]
            ],
        }
    )
    await send({"type": f"{kind}.body", "body": body})


def _is_asgi(app: Any) -> bool:
    while isinstance(app, functools.partial):
        app = app.func
    return iscoroutinefunction(app) or (
        callable(app) and iscoroutinefunction(app.__call__)
    )


def _normal_path(path: str) -> str:
    return posixpath.normpath("/" + path.lstrip("/"))


def _prefixes(paths: tuple[str, ...]) -> tuple[str, ...]:
    for path in paths:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError(f"stackure: auth paths must start with '/': {path!r}")
    return tuple(_normal_path(path).rstrip("/").casefold() for path in paths)


def _covers(prefixes: tuple[str, ...], path: str, root: str, app_root: str = "") -> bool:
    if not prefixes or not path.startswith("/"):
        return True
    path = path.rstrip("\n")
    views = {path, root + path, app_root + path}
    for mount in filter(None, (root, app_root)):
        views.add(path.split(mount, 1)[-1])
        views.add(_normal_path(path).removeprefix(_normal_path(mount)))
    seen = {form.casefold() for view in views for form in ("/" + view.lstrip("/"), _normal_path(view))}
    return any(
        prefix == "" or candidate == prefix or candidate.startswith(prefix + "/")
        for prefix in prefixes
        for candidate in seen
    )


def auth(*paths: str) -> Callable[[Any], Any]:
    """Middleware that enforces authentication, for ASGI or WSGI apps.

    Completes Stackure's sign-in handoff by validating the POSTed
    ``session_token`` and storing it as a ``stackure_session`` cookie on your
    domain, ``__Host-stackure_session`` over https. On success the user is
    attached to the request (read it back with :func:`user_from_request`).
    Browser requests get redirected to sign-in on 401, and to a Stackure page
    that says sign-in couldn't be confirmed when the check fails; API requests
    get JSON.

    With no paths, every request is checked, and so is every ASGI WebSocket as
    it opens: one that isn't signed in is refused before your app sees it.
    Lifespan events pass through; any other ASGI scope type raises
    ``ValueError``.

    Pass paths to check only those routes and everything under them, such as
    ``auth("/admin")``; other requests reach your app unchecked, with no user
    attached. A path matches with or without the prefix the app is served
    under, its ASGI ``root_path`` or WSGI ``SCRIPT_NAME``. When an ASGI app
    sets its own prefix, pass the path with that prefix too, such as with
    Django's ``FORCE_SCRIPT_NAME``, or FastAPI's ``root_path`` when another
    middleware sits between it and :func:`auth`. Matching ignores case,
    repeated slashes and dot segments. An ASGI path that doesn't start with
    ``/`` is always checked. Include the path of the app's registered URL,
    since that's where Stackure posts the sign-in handoff.

    A page on a sibling subdomain sends the session cookie too, so check
    ``Origin`` before your app accepts a WebSocket.

    On localhost or 127.0.0.1 with the app's development secret, sign-in
    returns to the page that asked for it: Stackure posts a one-time code
    there, and the middleware swaps it for a session using the secret and a
    check value it keeps in a cookie. Only app admins of the organization that
    added the app can sign in this way.

    The app you wrap decides the protocol: an awaitable callable yields ASGI
    middleware, anything else yields WSGI middleware.

    Raises:
        ValueError: A path that doesn't start with ``/``.

    Example:
        >>> app = auth()(app)  # ASGI
        >>> app = auth("/admin")(app)  # only /admin and below
        >>> flask_app.wsgi_app = auth()(flask_app.wsgi_app)
    """
    prefixes = _prefixes(paths)

    def factory(app: Any) -> Any:
        if _is_asgi(app):
            app_root = "" if hasattr(app, "import_name") else getattr(app, "root_path", None) or ""

            async def asgi(scope: dict[str, Any], receive: Any, send: Any) -> Any:
                path, root = scope.get("path") or "/", scope.get("root_path") or ""
                if not _needs_check(scope):
                    return await app(scope, receive, send)

                request = _from_asgi(scope)
                if _is_knock(request):
                    note_loop()
                    return await _send_asgi(scope, send, *_knock_reply(await knock_status_async(request.headers["stackure-signature"], receive)))
                if not _covers(prefixes, path, root, app_root):
                    return await app(scope, receive, send)

                form, receive = await _handoff_asgi(receive, request)
                note_loop()
                result, renewal = await asyncio.to_thread(_auth_verify, request, form)
                if isinstance(result, tuple):
                    return await _send_asgi(scope, send, *result)

                async def renewing(message: dict[str, Any]) -> None:
                    if message["type"] in _HEADER_MESSAGES:
                        cookies = [(b"set-cookie", value.encode("latin-1")) for _, value in renewal]
                        message = {**message, "headers": [*(message.get("headers") or []), *cookies]}
                    await send(message)

                scope[USER_KEY] = result
                return await app(scope, receive, renewing if renewal else send)

            return asgi

        def wsgi(environ: dict[str, Any], start_response: Any) -> Any:
            request = _from_wsgi(environ)
            if _is_knock(request):
                return _send_wsgi(start_response, *_knock_reply(knock_status(request.headers["stackure-signature"])))
            if not _covers(prefixes, request.path, _wsgi_text(environ.get("SCRIPT_NAME", ""))):
                return app(environ, start_response)

            result, renewal = _auth_verify(request, _handoff_wsgi(environ, request))
            if isinstance(result, tuple):
                return _send_wsgi(start_response, *result)

            def renewing(status: str, headers: list[tuple[str, str]], *rest: Any) -> Any:
                return start_response(status, [*headers, *renewal], *rest)

            environ[USER_KEY] = result
            return app(environ, renewing)

        return wsgi

    return factory


def _mcp_url(request: Request) -> str:
    scheme = "https" if is_https(request) else "http"
    path = urllib.parse.quote(request.path, safe="/:@!$&'()*+,;=")
    return f"{scheme}://{request.headers.get('host', '')}{path}"


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _mcp_verify(request: Request) -> User | tuple[int, list[tuple[str, str]], bytes]:
    json_type = ("Content-Type", "application/json")
    try:
        user, challenge, waiting = validate_mcp(_mcp_url(request), _bearer(request), request)
    except Exception as exc:
        _log_failed_call("verification error", exc)
        return 503, [json_type], b'{"error":"unavailable"}'
    note_events(waiting)

    if user is None:
        return 401, [("WWW-Authenticate", challenge), json_type], b'{"error":"unauthorized"}'

    return user


def mcp() -> Callable[[Any], Any]:
    """Middleware that enforces authentication on an MCP endpoint, for ASGI or WSGI apps.

    AI clients sign users in through Stackure and send the credential it
    issues as ``Authorization: Bearer``. Every MCP request, and every ASGI
    WebSocket as it opens, is checked against Stackure in real time with the
    same app secret as :func:`auth`; cookies are ignored. On success the
    user is attached to the request (read it back with
    :func:`user_from_request`).

    Never redirects and never touches cookies. A request that is not signed in
    gets a 401 with the ``WWW-Authenticate`` header AI clients follow to sign
    in and a failed check a 503, each as JSON.

    The MCP endpoint must be served from the same site as the app's registered
    URL unless an MCP URL is set for the app in Stackure.

    Example:
        >>> app.mount("/mcp", mcp()(mcp_app))  # ASGI
        >>> mcp_wsgi_app = mcp()(mcp_wsgi_app)
    """

    def factory(app: Any) -> Any:
        if _is_asgi(app):

            async def asgi(scope: dict[str, Any], receive: Any, send: Any) -> Any:
                if not _needs_check(scope):
                    return await app(scope, receive, send)

                note_loop()
                request = _from_asgi(scope)
                if _is_knock(request):
                    return await _send_asgi(scope, send, *_knock_reply(await knock_status_async(request.headers["stackure-signature"], receive)))
                result = await asyncio.to_thread(_mcp_verify, request)
                if not isinstance(result, User):
                    return await _send_asgi(scope, send, *result)

                scope[USER_KEY] = result
                return await app(scope, receive, send)

            return asgi

        def wsgi(environ: dict[str, Any], start_response: Any) -> Any:
            request = _from_wsgi(environ)
            if _is_knock(request):
                return _send_wsgi(start_response, *_knock_reply(knock_status(request.headers["stackure-signature"])))
            result = _mcp_verify(request)
            if not isinstance(result, User):
                return _send_wsgi(start_response, *result)

            environ[USER_KEY] = result
            return app(environ, start_response)

        return wsgi

    return factory


def logout(request: Any) -> Redirect:
    """Sign the user out of Stackure everywhere and clear the app's session cookie.

    Mount it for every method on the sign-out path. Trigger it with a form or
    button that POSTs from the app's own page; a link or any other request is
    sent to Stackure's sign-out page, where the user confirms.

    A same-origin POST makes one server-side call to Stackure with the app
    session token, and the app secret when it's set, clears the cookie and
    redirects to Stackure. If that call
    fails, the redirect goes to Stackure's sign-out page instead, where the
    user can finish signing out.

    Synchronous and never raises. Returns a :class:`Redirect`, the status and
    headers to send; your framework builds the response.

    Example:
        >>> methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        >>> @flask_app.route("/logout", methods=methods)
        ... def sign_out():
        ...     r = logout(flask.request.environ)
        ...     return "", r.status, r.headers
    """
    path = SIGN_OUT_PAGE
    clear: list[tuple[str, str]] = []
    try:
        normalised = to_request(request)
        if _same_origin_post(normalised):
            clear = [_cookie_header(normalised, SESSION_COOKIE, "", 0)]
            sign_out(session_token(normalised), normalised)
            path = HOME_PAGE
    except Exception as exc:
        _log_failed_call("sign-out error", exc)
    return Redirect(303, [("Location", base_url() + path), *clear])
