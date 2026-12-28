import json
import os
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "11111111-1111-4111-8111-111111111111"
SESSION = f"__Host-stackure_session={TOKEN}"
USER = {
    "user_id": "u",
    "account_id": "a",
    "user_email": "user@example.com",
    "user_first_name": "A",
    "user_last_name": "B",
}
BODY = {"authenticated": True, "user": USER}


class Stub:
    def __init__(self) -> None:
        self.connections = 0
        self.reset()

    def reset(self, body: object = None, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self.body, self.status, self.headers = body, status, headers or {}
        self.calls: list[tuple[str, str | None, bytes]] = []
        self.act: Callable[[Handler], object] | None = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        stub.connections += 1
        super().setup()

    def do_GET(self) -> None:
        sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        stub.calls.append((f"{self.command} {self.path}", self.headers.get("Authorization"), sent))
        if stub.act:
            stub.act(self)
        data = json.dumps(stub.body).encode()
        self.send_response(stub.status)
        for name, value in {**stub.headers, "Content-Length": str(len(data))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


stub = Stub()
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = os.environ["STACKURE_BASE_URL"] = f"http://127.0.0.1:{server.server_port}"
os.environ["STACKURE_APP_ID"] = TOKEN
os.environ["STACKURE_APP_SECRET"] = "secret"
