import asyncio
import unittest

from stub import BODY, SESSION, stub

from stackure import auth

RENEWED = SESSION + "; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=34560000"


def run_wsgi(body: dict) -> list[str]:
    stub.reset(body)
    sent: list[tuple[str, str]] = []

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    environ = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/",
        "HTTP_HOST": "app.example.com",
        "HTTP_COOKIE": SESSION,
        "wsgi.url_scheme": "https",
    }
    auth()(app)(environ, lambda status, headers, *rest: sent.extend(headers))
    return [value for key, value in sent if key == "Set-Cookie"]


def run_asgi(body: dict) -> list[str]:
    stub.reset(body)
    sent: list[dict] = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "scheme": "https",
        "headers": [(b"host", b"app.example.com"), (b"cookie", SESSION.encode())],
    }
    asyncio.run(auth()(app)(scope, None, send))
    return [value.decode() for key, value in sent[0]["headers"] if key == b"set-cookie"]


class RenewalTest(unittest.TestCase):
    def test_wsgi_sets_session_cookie_again_when_renewed(self) -> None:
        self.assertEqual(run_wsgi({**BODY, "renewed": True}), [RENEWED])

    def test_wsgi_leaves_session_cookie_when_not_renewed(self) -> None:
        self.assertEqual(run_wsgi(BODY), [])

    def test_asgi_sets_session_cookie_again_when_renewed(self) -> None:
        self.assertEqual(run_asgi({**BODY, "renewed": True}), [RENEWED])

    def test_asgi_leaves_session_cookie_when_not_renewed(self) -> None:
        self.assertEqual(run_asgi(BODY), [])


if __name__ == "__main__":
    unittest.main()
