import asyncio
import os
import unittest

os.environ.setdefault("STACKURE_BASE_URL", "https://eu.stackure.com")
os.environ.setdefault("STACKURE_APP_ID", "22222222-2222-4222-8222-222222222222")
os.environ.setdefault("STACKURE_APP_SECRET", "secret")

from stackure import auth, mcp, validate_session, verify  # noqa: E402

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

    def test_path_is_checked_under_any_prefix(self) -> None:
        def wsgi_app(environ, start_response):
            start_response("200 OK", [])
            return []

        async def asgi_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def fast_app(scope, receive, send):
            await asgi_app(scope, receive, send)

        fast_app.root_path = "/api"

        def ask_wsgi(root: str, path: str) -> int:
            sent: list[str] = []
            request = {**environ(), "SCRIPT_NAME": root, "PATH_INFO": path}
            auth("/admin")(wsgi_app)(request, lambda status, headers, *rest: sent.append(status))
            return int(sent[0][:3])

        def ask_asgi(root: str, path: str, app=asgi_app, checked: str = "/admin") -> int:
            sent: list[dict] = []

            async def send(message):
                sent.append(message)

            scope = {"type": "http", "root_path": root, "path": path, "headers": [(b"host", b"app.example.com")]}
            asyncio.run(auth(checked)(app)(scope, None, send))
            return sent[0]["status"]

        for root, path in (("/api", "/admin"), ("/api/", "/admin/x"), ("/api", "admin"), ("/admin", "/x")):
            with self.subTest(root=root, path=path):
                self.assertEqual(ask_wsgi(root, path), 302)
                self.assertEqual(ask_asgi(root, root + path), 401)
                self.assertEqual(ask_asgi(root, path), 401)
        self.assertEqual(ask_asgi("/api", "/x/api/admin"), 401)
        self.assertEqual(ask_asgi("", "/api/admin", fast_app), 401)
        self.assertEqual(ask_asgi("", "/admin", fast_app, "/api/admin"), 401)
        for path in ("http://z/admin", "x:/admin", "http://z/public?/api/admin"):
            self.assertEqual(ask_asgi("", path), 401)
        self.assertEqual(ask_wsgi("/api", "/administrator"), 200)
        self.assertEqual(ask_asgi("/api", "/api/administrator"), 200)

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
