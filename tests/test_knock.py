import asyncio
import hashlib
import hmac
import json
import queue
import threading
import time
import unittest
from unittest import mock

from stub import TOKEN, stub

import stackure
from stackure import config, events


def sign(secret: str, at: int, app: str = TOKEN) -> str:
    key = hashlib.sha256(secret.encode()).hexdigest().encode()
    return hmac.new(key, f"{at}.{app}".encode(), hashlib.sha256).hexdigest()


def knock(*secrets: str, shift: int = 0) -> str:
    at = int(time.time()) + shift
    return ",".join([f"t={at}", *(f"v1={sign(s, at)}" for s in secrets)])


def wsgi(middleware):
    def send(signature: str) -> int:
        sent: list[str] = []
        environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/", "HTTP_HOST": "app.example.com", "HTTP_STACKURE_SIGNATURE": signature}
        middleware(lambda *_: unreached())(environ, lambda status, headers: sent.append(status[:3]))
        return int(sent[0])

    return send


def asgi(middleware, hang_up: threading.Event | None = None):
    async def app(scope, receive, send):
        unreached()

    def send(signature: str) -> int:
        sent: list[dict] = []

        async def keep(message):
            sent.append(message)

        async def receive():
            while hang_up is None or not hang_up.is_set():
                await asyncio.sleep(0.01)
            return {"type": "http.disconnect"}

        headers = [(b"host", b"app.example.com"), (b"stackure-signature", signature.encode())]
        asyncio.run(middleware(app)({"type": "http", "method": "POST", "path": "/", "headers": headers}, receive, keep))
        return sent[0]["status"]

    return send


def unreached() -> None:
    raise AssertionError("a knock reached the app")


class KnockTest(unittest.TestCase):
    def setUp(self) -> None:
        stub.reset({"events": [], "more": False})
        stub.act = self.queue
        self.left: list[str] = []
        with events._draining:
            events._org_closed = None
        self.addCleanup(self.forget)

    def forget(self) -> None:
        with events._draining:
            events._org_closed = None
        stub.reset()

    def queue(self, handler) -> None:
        """Holds the organizations until they are acknowledged, as Stackure does."""
        sent = json.loads(stub.calls[-1][2])
        self.left = [org for org in self.left if org not in (sent["ack"] or [])]
        take = self.left if sent["max_events"] else []
        stub.body = {"events": [{"id": o, "type": "org.closed", "data": {"account_id": o}} for o in take]}

    def senders(self):
        for middleware in (stackure.auth(), stackure.auth("/admin"), stackure.mcp()):
            yield wsgi(middleware)
            yield asgi(middleware)

    def test_signature_matches_stackures(self) -> None:
        # The platform's test holds the same value
        self.assertEqual(sign("secret", 1767225600), "2c2fed32b8ea9694f1d558733eb48c771ea9f6eea37e12910db2188118ae3c3c")

    def test_bad_signature_is_refused_without_a_call(self) -> None:
        good = knock("secret")
        bad = [knock("wrong"), knock(), "x", "t=,v1=", good + "0", "t=1" + good[2:], good.replace("v1=", "v0="), "\xe9,\xe9",
               knock("secret", shift=-360), knock("secret", shift=360)]
        for send in self.senders():
            self.assertEqual([send(b) for b in bad], [401] * len(bad))
            self.assertEqual(send(good), 503)
        self.assertEqual(stub.calls, [])

    def test_knock_deletes_before_it_answers(self) -> None:
        for send in self.senders():
            for wrap in (lambda f: f, lambda f: asynchronous(f)):
                deleted: list[str] = []
                fails = [True]

                def delete(org: str) -> None:
                    deleted.append(org)
                    if org == "bad" and fails[0]:
                        raise RuntimeError("not deleted")

                events._org_closed = wrap(delete)
                self.left = ["bad", "good", "last"]
                self.assertEqual((send(knock("secret")), self.left), (503, ["bad"]))
                fails[0] = False
                self.assertEqual((send(knock("next", "secret")), self.left), (204, []))
                self.assertEqual((send(knock("secret")), deleted), (204, ["bad", "good", "last", "bad"]))

    def test_knock_during_a_drain_runs_another(self) -> None:
        events._org_closed = lambda org: None
        self.left = ["late"]
        got: list[int] = []
        with events._draining:
            answering = threading.Thread(target=lambda: got.append(wsgi(stackure.auth())(knock("secret"))))
            answering.start()
            answering.join(0.05)
            self.assertEqual(got, [])
        answering.join()
        self.assertEqual((got, self.left), ([204], []))

    def test_answer_waits_for_a_slow_delete_but_not_long_under_wsgi(self) -> None:
        for send, status in ((wsgi(stackure.auth()), 503), (asgi(stackure.auth()), 204)):
            finish, got = threading.Event(), queue.SimpleQueue()
            events._org_closed = lambda org, finish=finish: finish.wait()
            self.left = ["slow"]
            with mock.patch.object(events, "KNOCK_WAIT_S", 0.2):
                threading.Thread(target=lambda send=send, got=got: got.put(send(knock("secret")))).start()
                if status == 204:
                    with self.assertRaises(queue.Empty):
                        got.get(timeout=0.5)
                    finish.set()
                self.assertEqual(got.get(), status)
            finish.set()
            self.assertEqual((send(knock("secret")), self.left), (204, []))

    def test_delete_outlives_a_sender_that_hangs_up(self) -> None:
        started, finish = threading.Event(), threading.Event()
        events._org_closed = lambda org: (started.set(), finish.wait())
        self.left = ["slow"]

        async def cut() -> None:
            sending = asyncio.create_task(events.knock_status_async(knock("secret"), asyncio.Event().wait))
            await asyncio.to_thread(started.wait)
            sending.cancel()
            await asyncio.wait([sending])

        asyncio.run(cut())
        self.assertEqual(self.left, ["slow"])
        finish.set()
        with events._draining:
            self.assertEqual(self.left, [])

    def test_delete_that_never_returns_holds_up_no_other(self) -> None:
        for wrap in (lambda f: f, lambda f: asynchronous(f)):
            finish, deleted = threading.Event(), []

            def delete(org: str, finish=finish, deleted=deleted) -> None:
                deleted.append(org)
                if org == "never":
                    finish.wait()

            events._org_closed = wrap(delete)
            for send in (wsgi(stackure.auth()), asgi(stackure.auth())):
                self.left = ["never", "good"]
                with mock.patch.object(events, "DELETE_WAIT_S", 0.1), self.assertLogs("stackure", "ERROR") as said:
                    self.assertEqual((send(knock("secret")), self.left), (503, ["never"]))
                self.assertEqual((len(said.output), "organization never still runs" in said.output[0]), (1, True))
            self.assertEqual(deleted, ["never", "good", "good"])
            finish.set()
            next(t for t in threading.enumerate() if t.name == "stackure-delete").join()
            self.assertEqual((self.left, events._deleting), ([], set()))

    def test_knocks_whose_requests_end_leave_nothing_waiting(self) -> None:
        events._org_closed = lambda org: None
        hang_up = threading.Event()
        with events._draining, mock.patch.object(events, "KNOCK_WAIT_S", 0.2):
            before = set(threading.enumerate())
            got: list[int] = []
            for send in [wsgi(stackure.auth())] * 20 + [asgi(stackure.auth(), hang_up)] * 20:
                threading.Thread(target=lambda send=send: got.append(send(knock("secret")))).start()
            hang_up.set()
            for thread in set(threading.enumerate()) - before:
                thread.join()
            self.assertEqual((got, set(threading.enumerate()) - before, events._waiting), ([503] * 40, set(), set()))

    def test_app_id_in_capitals_checks_the_same_signature(self) -> None:
        app, at = "abcdef11-1111-4111-8111-111111111111", int(time.time())
        with mock.patch.dict("os.environ", STACKURE_APP_ID=app.upper()), mock.patch.object(config, "_env", None):
            self.assertTrue(events._signed_now(f"t={at},v1={sign('secret', at, app)}"))


def asynchronous(fn):
    async def run(org: str) -> None:
        fn(org)

    return run


if __name__ == "__main__":
    unittest.main()
