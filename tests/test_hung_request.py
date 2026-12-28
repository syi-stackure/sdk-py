import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "11111111-1111-4111-8111-111111111111"
SESSION = json.dumps({"authenticated": False}).encode()
CALLS = {
    "check": f"stackure.validate_session({{'REQUEST_METHOD': 'GET', 'HTTP_COOKIE': 'stackure_session={TOKEN}'}})",
    "link": "stackure.send_magic_link('user@example.com')",
}


class HungRequestTest(unittest.TestCase):
    def call(self, name: str, hung: int, start: bytes = b"") -> tuple[str, int]:
        requests = []
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requests.append(self.path)
                if len(requests) <= hung:
                    self.wfile.write(start)
                    release.wait(10)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(SESSION)))
                self.end_headers()
                self.wfile.write(SESSION)

            do_POST = do_GET

            def log_message(self, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        script = f"""
import time, stackure
start = time.monotonic()
try:
    {CALLS[name]}
    print("answered")
except stackure.StackureError as error:
    print(error.code)
assert time.monotonic() - start < 2.3
"""
        env = {
            **os.environ,
            "STACKURE_BASE_URL": f"http://127.0.0.1:{server.server_port}",
            "STACKURE_APP_ID": TOKEN,
            "STACKURE_APP_SECRET": "secret",
        }
        try:
            result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip(), len(requests)

    def test_session_check_is_answered_by_second_try_when_first_hangs(self) -> None:
        self.assertEqual(self.call("check", 1), ("answered", 2))

    def test_session_check_is_answered_by_second_try_when_first_body_never_ends(self) -> None:
        start = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{"
        self.assertEqual(self.call("check", 1, start), ("answered", 2))

    def test_session_check_never_answered_times_out(self) -> None:
        self.assertEqual(self.call("check", 2), ("timeout", 2))

    def test_magic_link_never_answered_is_sent_once(self) -> None:
        self.assertEqual(self.call("link", 1), ("timeout", 1))


if __name__ == "__main__":
    unittest.main()
