import asyncio
import json
import os
import threading
import unittest

from stub import BASE, BODY, SESSION, TOKEN, USER, stub

import stackure

CLEARED = ("Set-Cookie", "__Host-stackure_session=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0")
MCP_URL = f"/api/public/auth/session/validate?app_id={TOKEN}&mcp=https%3A%2F%2Fapp.example.com%2Fmcp"


def environ(method: str = "GET", path: str = "/", **headers: str) -> dict:
    return {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "HTTP_HOST": "app.example.com",
        "HTTP_COOKIE": SESSION,
        "wsgi.url_scheme": "https",
        **{f"HTTP_{name}": value for name, value in headers.items()},
    }


def serve(middleware, request: dict) -> tuple[str, dict, list[str]]:
    sent: list = []
    users: list[str] = []

    def app(environ, start_response):
        users.append(stackure.user_from_request(environ).user_email)
        start_response("200 OK", [])
        return []

    middleware(app)(request, lambda status, headers, *rest: sent.extend((status[:3], dict(headers))))
    return sent[0], sent[1], users


def mcp(authorization: str = "", query: str = "") -> tuple[str, dict, list[str]]:
    request = environ("POST", "/mcp", AUTHORIZATION=authorization)
    return serve(stackure.mcp(), {**request, "QUERY_STRING": query})


def open_websocket(middleware, headers: dict[str, str], extensions: dict | None = None) -> tuple[list[dict], list]:
    sent: list[dict] = []
    users: list = []

    async def app(scope, receive, send):
        users.append(stackure.user_from_request(scope))
        await send({"type": "websocket.accept"})

    async def send(message):
        sent.append(message)

    encoded = [(k.encode(), v.encode()) for k, v in {"host": "app.example.com", **headers}.items()]
    scope = {"type": "websocket", "scheme": "wss", "path": "/mcp", "headers": encoded, "extensions": extensions}
    asyncio.run(middleware(app)(scope, None, send))
    return sent, [user and user.user_email for user in users]


class ApiTest(unittest.TestCase):
    def test_websocket_opens_only_when_signed_in(self) -> None:
        denial = {"websocket.http.response": {}}
        for middleware in (stackure.auth(), stackure.auth("/mcp"), stackure.mcp()):
            stub.reset({"authenticated": False, "www_authenticate": "Bearer"})
            sent, users = open_websocket(middleware, {"origin": "https://evil.example"})
            self.assertEqual((sent, users), ([{"type": "websocket.close", "code": 1008}], []))
            sent, users = open_websocket(middleware, {}, denial)
            self.assertEqual((sent[0]["type"], sent[0]["status"]), ("websocket.http.response.start", 401))
            self.assertEqual((sent[1]["type"], users), ("websocket.http.response.body", []))
            stub.reset(BODY)
            sent, users = open_websocket(middleware, {"cookie": SESSION, "authorization": f"Bearer {TOKEN}"})
            self.assertEqual((sent[0]["type"], users), ("websocket.accept", ["user@example.com"]))
        stub.reset({**BODY, "renewed": True})
        sent, _ = open_websocket(stackure.auth(), {"cookie": SESSION})
        self.assertIn(SESSION.encode(), dict(sent[0]["headers"])[b"set-cookie"])

    def test_lifespan_passes_and_unknown_scope_is_refused(self) -> None:
        seen: list[str] = []

        async def app(scope, receive, send):
            seen.append(scope["type"])

        for middleware in (stackure.auth(), stackure.auth("/admin"), stackure.mcp()):
            asyncio.run(middleware(app)({"type": "lifespan"}, None, None))
            with self.assertRaises(ValueError):
                asyncio.run(middleware(app)({"type": "other", "path": "/"}, None, None))
        self.assertEqual(seen, ["lifespan"] * 3)

    def test_directory_page_keeps_people_cursor_and_total(self) -> None:
        stub.reset([USER], headers={"X-Next-Cursor": "next", "X-Total-Count": "7"})
        page = stackure.directory_users(environ())
        self.assertEqual([u.user_id for u in page.items], ["u"])
        self.assertEqual((page.next_cursor, page.total), ("next", 7))

    def test_logout_ends_session_and_clears_cookie(self) -> None:
        stub.reset()
        r = stackure.logout(environ("POST", SEC_FETCH_SITE="same-origin"))
        self.assertEqual(stub.calls, [("POST /api/public/auth/sign-out", f"Bearer {TOKEN}", b"")])
        self.assertEqual(r.headers, [("Location", BASE + "/"), CLEARED])

    def test_logout_from_another_site_or_link_signs_nobody_out(self) -> None:
        stub.reset()
        for request in (
            environ("POST", SEC_FETCH_SITE="cross-site"),
            environ("POST", ORIGIN="https://evil.example"),
            environ("GET", SEC_FETCH_SITE="same-origin"),
        ):
            self.assertEqual(stackure.logout(request).headers, [("Location", BASE + "/signout")])
        self.assertEqual(stub.calls, [])

    def test_logout_clears_cookie_when_stackure_fails(self) -> None:
        stub.reset(status=503)
        r = stackure.logout(environ("POST", SEC_FETCH_SITE="same-origin"))
        self.assertEqual(r.headers, [("Location", BASE + "/signout"), CLEARED])

    def test_mcp_lets_good_token_in_and_asks_about_endpoint_without_query(self) -> None:
        stub.reset(BODY)
        status, _, users = mcp(f"Bearer {TOKEN}", "secret=1")
        self.assertEqual((status, users), ("200", ["user@example.com"]))
        self.assertEqual(stub.calls, [(f"GET {MCP_URL}", f"Bearer {TOKEN}", b"")])

    def test_mcp_turns_away_request_without_good_token(self) -> None:
        stub.reset({"authenticated": False, "www_authenticate": 'Bearer x="y"'})
        for authorization in ("", "Bearer bad", f"Bearer {TOKEN}"):
            status, headers, users = mcp(authorization)
            self.assertEqual((status, headers["WWW-Authenticate"], users), ("401", 'Bearer x="y"', []))
        self.assertEqual([call[1] for call in stub.calls], [None, None, f"Bearer {TOKEN}"])

    def test_mcp_answers_503_when_check_fails(self) -> None:
        stub.reset(status=429)
        status, _, users = mcp(f"Bearer {TOKEN}")
        self.assertEqual((status, users), ("503", []))

    def test_plain_session_cookie_is_not_read_over_https(self) -> None:
        stub.reset(BODY)
        status, _, users = serve(stackure.auth(), environ(COOKIE=f"stackure_session={TOKEN}"))
        self.assertEqual((status, users, stub.calls), ("401", [], []))

    def test_session_is_read_beside_planted_and_non_ascii_cookies(self) -> None:
        stub.reset()
        planted = "__Host-stackure_session=22222222-2222-4222-8222-222222222222; "
        cookies = f"a=\xe9; \xa0{planted}\xc2\xa0{planted}{SESSION}"
        request = environ("POST", SEC_FETCH_SITE="same-origin", COOKIE=cookies, X_FORWARDED_PROTO="https,http")
        stackure.logout({**request, "wsgi.url_scheme": "http"})
        self.assertEqual([call[1] for call in stub.calls], [f"Bearer {TOKEN}"])

    def test_closed_organization_is_reported_deleted_only_after_success(self) -> None:
        orgs = [("1", "good"), ("2", "bad")]
        stub.reset({"events": [{"id": i, "type": "org.closed", "data": {"account_id": a}} for i, a in orgs]})
        deleted: list[str] = []

        def delete_org(account_id: str) -> None:
            deleted.append(account_id)
            if account_id == "bad":
                raise RuntimeError("not deleted")

        stackure.on_org_closed(delete_org)
        next(t for t in threading.enumerate() if t.name == "stackure-events").join()
        self.assertEqual(deleted, ["good", "bad"])
        self.assertEqual([json.loads(call[2])["ack"] for call in stub.calls], [None, ["1"]])

    def test_checks_share_connection_and_replace_one_stackure_closed(self) -> None:
        stub.reset(BODY)
        self.assertTrue(stackure.verify(environ()).authenticated)
        before = stub.connections
        self.assertTrue(stackure.verify(environ()).authenticated)
        self.assertEqual(stub.connections, before)
        stub.act = lambda handler: setattr(handler, "close_connection", True)
        self.assertTrue(stackure.verify(environ()).authenticated)
        self.assertTrue(stackure.verify(environ()).authenticated)
        self.assertEqual((stub.connections, len(stub.calls)), (before + 1, 4))

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork")
    def test_forked_process_opens_its_own_connection(self) -> None:
        stub.reset(BODY)
        stackure.verify(environ())
        before = stub.connections
        pid = os.fork()
        if pid == 0:
            os._exit(0 if stackure.verify(environ()).authenticated else 1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0)
        self.assertEqual(stub.connections, before + 1)


if __name__ == "__main__":
    unittest.main()
