"""Closed organizations: the ``org.closed`` events Stackure queues for the app."""

import asyncio
import concurrent.futures
import contextlib
import hashlib
import hmac
import inspect
import logging
import os
import queue
import re
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any

from . import client
from .config import (
    DELETE_WAIT_S,
    EVENTS_PATH,
    KNOCK_WAIT_S,
    LOOP_CHECK_S,
    MAX_EVENTS,
    MAX_KNOCK_AGE_S,
    app_id,
    app_secret,
)
from .errors import StackureError

_logger = logging.getLogger(__name__)

type _OrgClosed = Callable[[str], object]

_org_closed: _OrgClosed | None = None
_loop: asyncio.AbstractEventLoop | None = None
_draining = threading.Lock()
_waiting: set[Callable[[], object]] = set()  # what wakes the knocks waiting for a drain to end
_deleting: set[str] = set()
_warned = threading.Lock()


def on_org_closed[F: Callable[[str], object]](fn: F) -> F:
    """Register the function that deletes what the app stores for a closed organization.

    ``fn`` gets the closed organization's ``account_id``, the same value as
    ``User.account_id``. Stackure tells the app at once with a signed POST
    that :func:`auth` and :func:`mcp` check and answer. The SDK also checks
    once now, and Stackure reports waiting closures on the session checks the
    SDK already makes. The SDK runs ``fn`` in a thread, once for each closed
    organization, and tells Stackure each one is done when ``fn`` returns.

    An ``async`` function runs on the app's event loop when there is one: the
    loop serving the latest request through :func:`auth` or :func:`mcp`, or
    before that the loop ``on_org_closed`` was called from. Registered with
    no running loop, such as at import, it waits for the first session
    check. With no loop serving requests, it runs in that thread with
    :func:`asyncio.run`.

    ``fn`` must be safe to repeat and to overlap, and also succeed when there
    is nothing left to delete. When it raises, or the app's event loop
    stops before it finishes, the SDK logs it, goes on to the next
    organization, and tries that one again when Stackure next tells it or on
    a later check, at least 5 minutes later.

    Registering again replaces the earlier function. Never raises. Returns
    ``fn``, so it also works as a decorator.

    Example:
        >>> @on_org_closed
        ... def delete_org(account_id):
        ...     db.delete_org(account_id)
    """
    global _org_closed
    _org_closed = fn
    note_loop()
    if _loop is not None or not inspect.iscoroutinefunction(fn):
        _drain_events()
    return fn


def note_loop() -> None:
    """Keep the running event loop, if there is one, for ``async`` functions."""
    global _loop
    with contextlib.suppress(RuntimeError):
        _loop = asyncio.get_running_loop()


def note_events(waiting: int) -> None:
    """Act on the ``events_waiting`` count from a session check. Never raises."""
    if waiting > 0 and _handled():
        _drain_events()


def _handled() -> bool:
    if _org_closed is None and _warned.acquire(blocking=False):
        _logger.warning(
            "stackure: closed organizations are waiting for this app to delete their data. "
            "Register stackure.on_org_closed to delete it."
        )
    return _org_closed is not None


def _drain_events() -> None:
    if _org_closed is not None and _draining.acquire(blocking=False):
        _start_drain(lambda done: None)


def _start_drain(ended: Callable[[bool], object]) -> None:
    """Drain in a thread of its own, then call ``ended``. The caller holds ``_draining``."""
    fn = _org_closed

    def drain() -> None:
        done = False
        try:
            done = fn is not None and _process_events(fn)
        except Exception as exc:
            _log_failure(exc)
        finally:
            _end_drain()
            ended(done)

    try:
        threading.Thread(target=drain, name="stackure-events", daemon=True).start()
    except Exception as exc:
        _log_failure(exc)
        _end_drain()
        ended(False)


def _end_drain() -> None:
    _draining.release()
    for wake in list(_waiting):
        wake()


def _refusal(signature: str) -> int:
    if not _signed_now(signature):
        return 401
    return 0 if _handled() else 503


def knock_status(signature: str) -> int:
    """Answer a knock, Stackure saying that events wait: 204, 401 or 503.

    A drain already running may have missed them, so it runs another. A WSGI
    server such as gunicorn ends a worker whose request takes too long, so the
    request waits only for ``KNOCK_WAIT_S`` and the drain carries on without
    it. Never raises.
    """
    if refusal := _refusal(signature):
        return refusal
    until = time.monotonic() + KNOCK_WAIT_S
    if not _draining.acquire(timeout=KNOCK_WAIT_S):
        return 503
    results: queue.SimpleQueue[bool] = queue.SimpleQueue()
    _start_drain(results.put)
    try:
        return 204 if results.get(timeout=max(0.0, until - time.monotonic())) else 503
    except queue.Empty:
        return 503


async def knock_status_async(signature: str, receive: Callable[[], Awaitable[Any]]) -> int:
    """As :func:`knock_status`, for ASGI: the request waits until the drain ends.

    It stops waiting for a drain already running when the sender hangs up.
    Once started, the drain carries on without the sender.
    """
    if refusal := _refusal(signature):
        return refusal
    loop = asyncio.get_running_loop()
    woken = asyncio.Event()

    def wake() -> None:
        with contextlib.suppress(RuntimeError):  # the loop has closed
            loop.call_soon_threadsafe(woken.set)

    async def hang_up() -> None:
        nonlocal gone
        while (await receive())["type"] != "http.disconnect":
            pass
        gone = True
        woken.set()

    gone = False
    watching = asyncio.create_task(hang_up())
    _waiting.add(wake)
    try:
        while not (held := _draining.acquire(blocking=False)) and not gone:
            await woken.wait()
            woken.clear()
    finally:
        _waiting.discard(wake)
        watching.cancel()
    if not held:
        return 503
    results: asyncio.Future[bool] = loop.create_future()

    def answer(done: bool) -> None:
        if not results.done():
            results.set_result(done)

    def ended(done: bool) -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(answer, done)

    _start_drain(ended)
    return 204 if await results else 503


def _signed_now(signature: str) -> bool:
    sent, *signatures = signature.split(",")
    at = sent.removeprefix("t=")
    if at == sent or not re.fullmatch(r"[0-9]{1,12}", at) or abs(time.time() - int(at)) > MAX_KNOCK_AGE_S:
        return False
    try:
        signed, secret = f"{at}.{app_id()}", app_secret()
    except StackureError:
        return False
    key = hashlib.sha256(secret.encode()).hexdigest().encode()
    want = b"v1=" + hmac.new(key, signed.encode(), hashlib.sha256).hexdigest().encode()
    return any(hmac.compare_digest(one.encode("utf-8", "replace"), want) for one in signatures)


def _log_failure(exc: Exception) -> bool:
    _logger.error("stackure: closed organizations not deleted yet: %s", exc)
    return False


def _process_events(fn: _OrgClosed) -> bool:
    """Whether all that waited is deleted. One that fails or never ends keeps no other waiting."""
    ack: list[str] = []
    done = True
    while True:
        events, more = _take_events(ack, MAX_EVENTS)
        ack = []
        page = True
        for event_id, kind, account_id in events:
            if kind != "org.closed":
                continue
            try:
                _delete_org(fn, event_id, account_id)
            except Exception as exc:
                page = _log_failure(exc)
                continue
            ack.append(event_id)
        done = done and page
        if more and (page or ack):
            continue
        if ack:
            _take_events(ack, 0)
        return done


def _delete_org(fn: _OrgClosed, event_id: str, account_id: str) -> None:
    """Delete one organization, waiting ``DELETE_WAIT_S`` for it.

    One still running then is left to finish on its own, and to be acknowledged
    then. Meanwhile it isn't started again.
    """
    if account_id in _deleting:
        raise RuntimeError(f"deleting organization {account_id} still runs")
    ended: concurrent.futures.Future[None] = concurrent.futures.Future()

    def delete() -> None:
        failed: Exception | None = None
        try:
            _run_org_closed(fn, account_id)
        except Exception as exc:
            failed = exc
        _deleting.discard(account_id)
        if failed is None:
            ended.set_result(None)
        else:
            ended.set_exception(failed)

    def acknowledge(ended: concurrent.futures.Future[None]) -> None:
        try:
            ended.result()
            _take_events([event_id], 0)
        except Exception as exc:
            _log_failure(exc)

    thread = threading.Thread(target=delete, name="stackure-delete", daemon=True)
    _deleting.add(account_id)
    try:
        thread.start()
    except Exception:
        _deleting.discard(account_id)
        raise
    try:
        ended.result(DELETE_WAIT_S)
    except TimeoutError:
        ended.add_done_callback(acknowledge)
        raise RuntimeError(
            f"deleting organization {account_id} still runs after {DELETE_WAIT_S / 60:g} minutes"
        ) from None


def _run_org_closed(fn: _OrgClosed, account_id: str) -> None:
    try:
        result = fn(account_id)
        if inspect.iscoroutine(result):
            _await(result)
    except BaseException as exc:
        raise RuntimeError(f"deleting organization {account_id}: {exc}") from exc


def _await(coro: Coroutine[Any, Any, object]) -> None:
    """Run ``coro`` on the app's event loop while it runs, else with :func:`asyncio.run`."""
    loop = _loop
    if loop is None or not loop.is_running():
        asyncio.run(coro)
        return
    future = asyncio.run_coroutine_threadsafe(coro, loop)
    while loop.is_running() and not future.done():
        concurrent.futures.wait([future], LOOP_CHECK_S)
    if future.cancelled():
        raise RuntimeError("cancelled on the app's event loop")
    if not future.done():
        raise RuntimeError("the app's event loop stopped")
    future.result()


def _take_events(ack: list[str], max_events: int) -> tuple[list[tuple[str, str, str]], bool]:
    """Acknowledge ``ack`` and claim up to ``max_events`` more of the app's events.

    Returns each claimed event's ID, type and account ID, and whether more
    are waiting.

    Raises:
        StackureError: On invalid input, or any transport or API failure.
    """
    data = client._request(
        "POST",
        EVENTS_PATH,
        body={"app_id": app_id(), "ack": ack or None, "max_events": max_events},
    )
    try:
        events = [
            (e["id"], e["type"], (e.get("data") or {}).get("account_id", ""))
            for e in data.get("events") or ()
        ]
        return events, data.get("more") is True
    except (AttributeError, KeyError, TypeError) as exc:
        raise StackureError("network", "unexpected API response format") from exc


def _after_fork() -> None:
    global _draining, _loop
    _draining = threading.Lock()
    _waiting.clear()
    _deleting.clear()
    _loop = None
    client.drop_kept()


if sys.platform != "win32":
    os.register_at_fork(after_in_child=_after_fork)
