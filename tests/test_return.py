import asyncio
import io
import os
import unittest
import urllib.parse

from test_renewal import BODY, TOKEN, response

from stackure import auth

PAGE = "text/html,application/xhtml+xml,*/*;q=0.8"
DEEP = "/app/orders?a=1&b=%3B%2F"
KEPT = "__Host-stackure_return=" + urllib.parse.quote(DEEP, safe="")
CLEARED = "__Host-stackure_return=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0"
SESSION = f"stackure_session={TOKEN}"

type Answer = tuple[int, str, list[str]]


def answer(status: int, headers: list[tuple[str, str]]) -> Answer:
    location = "".join(v for k, v in headers if k.lower() == "location")
    return status, location, [v for k, v in headers if k.lower() == "set-cookie"]


def send_wsgi(method: str, target: str, headers: dict[str, str], body: bytes) -> Answer:
    path, _, query = target.partition("?")
    sent: list = []

    def app(environ, start_response):
        start_response("200 OK", [])
        return [b"ok"]

    environ = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "/app",
        "PATH_INFO": path.removeprefix("/app"),
        "QUERY_STRING": query,
        "CONTENT_TYPE": headers.get("content-type", ""),
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
        "wsgi.url_scheme": "https",
        **{f"HTTP_{k.upper().replace('-', '_')}": v for k, v in headers.items()},
    }
    auth()(app)(environ, lambda status, headers, *rest: sent.append((status, headers)))
    return answer(int(sent[0][0][:3]), sent[0][1])


def send_asgi(method: str, target: str, headers: dict[str, str], body: bytes) -> Answer:
    path, _, query = target.partition("?")
    sent: list[dict] = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def receive():
        return {"type": "http.request", "body": body}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": method,
        "root_path": "/app",
        "path": path,
        "query_string": query.encode(),
        "scheme": "https",
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
    }
    asyncio.run(auth()(app)(scope, receive, send))
    return answer(sent[0]["status"], [(k.decode(), v.decode()) for k, v in sent[0]["headers"]])


class ReturnTest(unittest.TestCase):
    def setUp(self) -> None:
        response.clear()
        response.update(BODY)

    def each(self, method="GET", target="/app", headers=None, body=b""):
        headers = {"host": "app.example.com", "accept": PAGE, **(headers or {})}
        for send in (send_wsgi, send_asgi):
            with self.subTest(send.__name__, method=method, target=target, headers=headers):
                yield send(method, target, headers, body)

    def test_page_visit_comes_back_to_its_page_once_without_the_token(self) -> None:
        for status, _, cookies in self.each(
            target=f"/app/orders?a=1&session_token={TOKEN}&b=%3B%2F"
        ):
            self.assertEqual(status, 302)
            self.assertEqual(
                cookies, [f"{KEPT}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=600"]
            )
        form = {
            "origin": os.environ["STACKURE_BASE_URL"],
            "content-type": "application/x-www-form-urlencoded",
        }
        for got in self.each("POST", headers=form, body=f"session_token={TOKEN}".encode()):
            self.assertEqual(got[:2], (303, "/app"))
        kept = {"cookie": f"{SESSION}; {KEPT}"}
        for got in self.each(headers=kept):
            self.assertEqual(got, (303, DEEP, [CLEARED]))
        for got in self.each(target=DEEP, headers=kept):
            self.assertEqual(got, (200, "", [CLEARED]))

    def test_kept_value_outside_the_app_goes_nowhere(self) -> None:
        for bad in (
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "/evil\n",
            "https://evil.example",
            "/" + "a" * 2048,
        ):
            value = urllib.parse.quote(bad, safe="")
            for got in self.each(headers={"cookie": f"{SESSION}; __Host-stackure_return={value}"}):
                self.assertEqual(got, (200, "", [CLEARED]))

    def test_only_page_visits_are_kept(self) -> None:
        for headers in (
            {"sec-fetch-dest": "empty"},
            {"sec-fetch-dest": "iframe"},
            {"accept": "application/json"},
        ):
            for got in self.each(target=DEEP, headers=headers):
                self.assertEqual(got[2], [])
        for got in self.each("POST", DEEP):
            self.assertEqual(got[2], [])
        for got in self.each(target="/app/" + "a" * 2048):
            self.assertEqual(got[2], [CLEARED])
        call = {"accept": "application/json", "cookie": f"{SESSION}; {KEPT}"}
        for got in self.each(headers=call):
            self.assertEqual(got, (200, "", []))


if __name__ == "__main__":
    unittest.main()
