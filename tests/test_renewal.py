import asyncio
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "11111111-1111-4111-8111-111111111111"
RENEWED = "stackure_session=" + TOKEN + "; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=34560000"
USER = {
    "user_id": "u",
    "account_id": "a",
    "user_email": "user@example.com",
    "user_first_name": "A",
    "user_last_name": "B",
}
BODY = {"authenticated": True, "user": USER}
response: dict = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        data = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: object) -> None:
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
os.environ["STACKURE_BASE_URL"] = f"http://127.0.0.1:{server.server_port}"
os.environ["STACKURE_APP_ID"] = TOKEN
os.environ["STACKURE_APP_SECRET"] = "secret"

from stackure import auth  # noqa: E402


def run_wsgi(body: dict) -> list[str]:
    response.clear()
    response.update(body)
    sent: list[tuple[str, str]] = []

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    environ = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/",
        "HTTP_HOST": "app.example.com",
        "HTTP_COOKIE": f"stackure_session={TOKEN}",
        "wsgi.url_scheme": "https",
    }
    auth()(app)(environ, lambda status, headers, *rest: sent.extend(headers))
    return [value for key, value in sent if key == "Set-Cookie"]


def run_asgi(body: dict) -> list[str]:
    response.clear()
    response.update(body)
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
        "headers": [(b"host", b"app.example.com"), (b"cookie", f"stackure_session={TOKEN}".encode())],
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
