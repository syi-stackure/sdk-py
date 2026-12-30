import io
import logging
import socket
import time
import unittest
from unittest import mock

from stub import BODY, SESSION, stub

from stackure import StackureError, auth, logout, mcp, verify

CHECKS = [
    ("refused app", 0, 403, "ERROR"),
    ("unknown app", 0, 400, "ERROR"),
    ("over the rate limit", 0, 429, "ERROR"),
    ("first 5xx, a refusal long before", 601, 500, "INFO"),
    ("answered in an outage", 30, 200, ""),
    ("5xx for under a minute", 20, 500, "INFO"),
    ("5xx for over a minute, others answered", 15, 500, "ERROR"),
    ("refused in an outage", 0, 403, "ERROR"),
    ("5xx after a refusal", 0, 500, "ERROR"),
    ("answered", 0, 200, ""),
    ("5xx ten minutes after the last, answered between", 601, 500, "INFO"),
    ("visitor without a session", 0, None, ""),
    ("5xx ten minutes after the last, none answered", 601, 500, "ERROR"),
    ("answered again", 0, 200, ""),
    ("first of one every 90 seconds", 601, 500, "INFO"),
    ("answered after the first", 0, 200, ""),
    ("second of one every 90 seconds", 90, 500, "ERROR"),
    ("answered after the second", 0, 200, ""),
    ("third of one every 90 seconds", 90, 500, "ERROR"),
    ("answered after the third", 0, 200, ""),
    ("first of one an hour", 3600, 500, "INFO"),
    ("answered in the first hour", 0, 200, ""),
    ("second of one an hour", 3600, 500, "INFO"),
    ("answered in the second hour", 0, 200, ""),
    ("third of one an hour", 3600, 500, "INFO"),
    ("answered in the third hour", 0, 200, ""),
    ("timeout", 601, "timeout", "INFO"),
    ("network failure", 0, "network", "INFO"),
    ("answered at last", 0, 200, ""),
]
SIGN_OUTS = [
    ("first 5xx", 601, 500, "INFO"),
    ("refused", 0, 403, "ERROR"),
    ("signed out", 0, 200, ""),
    ("5xx for over a minute, a sign-out between", 61, 500, "ERROR"),
]


ENVIRON = {
    "REQUEST_METHOD": "GET",
    "PATH_INFO": "/",
    "HTTP_HOST": "app.example.com",
    "HTTP_X_FORWARDED_PROTO": "https",
    "HTTP_SEC_FETCH_SITE": "same-origin",
    "HTTP_COOKIE": SESSION,
}


def answer_nothing(does):
    def act(handler):
        if does == "timeout":
            time.sleep(2.2)
        handler.connection.shutdown(socket.SHUT_RDWR)
        handler.wfile = io.BytesIO()

    return act if isinstance(does, str) else None


class CheckLevel(unittest.TestCase):
    def setUp(self):
        stub.reset(BODY)
        self.assertTrue(verify(ENVIRON).authenticated)
        self.addCleanup(stub.reset)
        self.lines = []
        logger = logging.getLogger("stackure.middleware")
        handler = logging.Handler()
        handler.emit = lambda record: self.lines.append(record.levelname)
        level, propagate = logger.level, logger.propagate
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        self.addCleanup(logger.removeHandler, handler)
        self.addCleanup(logger.setLevel, level)
        self.addCleanup(setattr, logger, "propagate", propagate)

    def test_a_failed_call_is_an_error_only_when_it_is_refused_or_lasts(self):
        ahead, monotonic = 0, time.monotonic
        kinds = [
            ("auth", auth()(lambda environ, start_response: []), CHECKS),
            ("mcp", mcp()(lambda environ, start_response: []), CHECKS),
            ("logout", lambda environ, start_response: logout(environ), SIGN_OUTS),
        ]
        with mock.patch("time.monotonic", lambda: monotonic() + ahead):
            for kind, app, steps in kinds:
                for name, seconds, does, level in steps:
                    if does is None and kind == "mcp":
                        continue
                    with self.subTest(kind, step=name):
                        ahead += seconds
                        stub.reset(BODY, does if isinstance(does, int) else 200)
                        stub.act = answer_nothing(does)
                        self.lines.clear()
                        environ = ENVIRON | {"REQUEST_METHOD": "POST" if kind == "logout" else "GET"}
                        app(environ | ({} if does else {"HTTP_COOKIE": ""}), lambda *_: None)
                        self.assertEqual(self.lines, [level] if level else [])

    def test_a_failed_localhost_sign_in_is_info(self):
        stub.reset(BODY, 403)
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/",
            "HTTP_HOST": "localhost:3000",
            "HTTP_COOKIE": f"stackure_code={'a' * 64}",
        }
        list(auth()(lambda environ, start_response: [])(environ, lambda *_: None))
        self.assertEqual(self.lines, ["INFO"])

    def test_an_unset_app_id_or_a_wrong_request_is_an_error_at_once(self):
        with mock.patch("stackure.client.app_id", side_effect=StackureError("validation", "STACKURE_APP_ID is not set")):
            verify(ENVIRON)
        verify(object())
        self.assertEqual(self.lines, ["ERROR", "ERROR"])
