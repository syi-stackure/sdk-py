import asyncio
import os
import unittest

os.environ.setdefault("STACKURE_BASE_URL", "https://eu.stackure.com")
os.environ.setdefault("STACKURE_APP_ID", "22222222-2222-4222-8222-222222222222")
os.environ.setdefault("STACKURE_APP_SECRET", "secret")

from stackure import auth, validate_session, verify  # noqa: E402

PAGE = "text/html,application/xhtml+xml,*/*;q=0.8"


def sign_in_url() -> str:
    base = os.environ["STACKURE_BASE_URL"].rstrip("/")
    return f"{base}/sign-in/magic-link?app_id={os.environ['STACKURE_APP_ID']}"


def environ() -> dict:
    return {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/",
        "HTTP_HOST": "app.example.com",
        "HTTP_ACCEPT": PAGE,
        "REMOTE_ADDR": "203.0.113.7",
        "wsgi.url_scheme": "https",
    }


def app_never_reached(*args: object) -> None:
    raise AssertionError("auth() let a request with no session through")


class NoSessionTest(unittest.TestCase):
    def test_wsgi_page_visit_redirects_to_sign_in(self) -> None:
        sent: list = []
        auth()(app_never_reached)(environ(), lambda status, headers, *rest: sent.append((status, headers)))
        status, headers = sent[0]
        self.assertEqual(status, "302 Found")
        self.assertIn(("Location", sign_in_url()), headers)

    def test_asgi_page_visit_redirects_to_sign_in(self) -> None:
        sent: list[dict] = []

        async def app(scope, receive, send):
            app_never_reached()

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "query_string": b"",
            "scheme": "https",
            "client": ("203.0.113.7", 50000),
            "headers": [(b"host", b"app.example.com"), (b"accept", PAGE.encode())],
        }
        asyncio.run(auth()(app)(scope, None, send))
        self.assertEqual(sent[0]["status"], 302)
        self.assertIn((b"location", sign_in_url().encode()), sent[0]["headers"])

    def test_verify_answers_401_with_sign_in_url(self) -> None:
        result = verify(environ())
        self.assertFalse(result.authenticated)
        self.assertEqual(result.error.code, 401)
        self.assertEqual(result.error.sign_in_url, sign_in_url())

    def test_validate_session_answers_signed_out_with_sign_in_url(self) -> None:
        session = validate_session(environ())
        self.assertFalse(session.authenticated)
        self.assertEqual(session.sign_in_url, sign_in_url())


if __name__ == "__main__":
    unittest.main()
