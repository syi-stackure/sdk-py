import io
import logging
import socket
import time
import unittest
from unittest import mock

from stub import BODY, SESSION, stub

from stackure import StackureError, auth, mcp, verify

STEPS = [
    ("refused app", 0, 403, "ERROR"),
    ("unknown app", 0, 400, "ERROR"),
    ("over the rate limit", 0, 429, "ERROR"),
    ("first 5xx, a refusal long before", 61, 500, "INFO"),
    ("5xx for under a minute", 59, 500, "INFO"),
    ("visitor without a session", 0, None, ""),
    ("5xx for over a minute", 2, 500, "ERROR"),
    ("refused in an outage", 0, 403, "ERROR"),
    ("5xx after a refusal", 0, 500, "ERROR"),
    ("answered", 0, 200, ""),
    ("5xx after an answer", 0, 500, "INFO"),
    ("timeout", 0, "timeout", "INFO"),
    ("network failure", 0, "network", "INFO"),
    ("answered again", 0, 200, ""),
]


ENVIRON = {
    "REQUEST_METHOD": "GET",
    "PATH_INFO": "/",
    "HTTP_HOST": "app.example.com",
    "HTTP_X_FORWARDED_PROTO": "https",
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

    def test_a_failed_check_is_an_error_only_when_it_is_refused_or_lasts(self):
        ahead, monotonic = 0, time.monotonic
        with mock.patch("time.monotonic", lambda: monotonic() + ahead):
            for wrap in (auth, mcp):
                app = wrap()(lambda environ, start_response: [])
                for name, seconds, does, level in STEPS:
                    if does is None and wrap is mcp:
                        continue
                    with self.subTest(wrap.__name__, step=name):
                        ahead += seconds
                        stub.reset(BODY, does if isinstance(does, int) else 200)
                        stub.act = answer_nothing(does)
                        self.lines.clear()
                        app(ENVIRON | ({} if does else {"HTTP_COOKIE": ""}), lambda *_: None)
                        self.assertEqual(self.lines, [level] if level else [])

    def test_an_unset_app_id_or_a_wrong_request_is_an_error_at_once(self):
        with mock.patch("stackure.client.app_id", side_effect=StackureError("validation", "STACKURE_APP_ID is not set")):
            verify(ENVIRON)
        verify(object())
        self.assertEqual(self.lines, ["ERROR", "ERROR"])
