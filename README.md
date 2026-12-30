# Stackure Python SDK

[![PyPI version](https://img.shields.io/pypi/v/stackure.svg)](https://pypi.org/project/stackure/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[Stackure](https://stackure.com) is sign-in and app access for your people and your partners. This SDK adds it to an ASGI or WSGI app, such as FastAPI, Flask or Django, with zero dependencies.

## Install

```bash
pip install stackure
```

Needs Python 3.12 or later.

## Quickstart

Set `STACKURE_APP_ID` and `STACKURE_APP_SECRET` from the app's page in Stackure and `STACKURE_BASE_URL` to your region's address, `https://eu.stackure.com` or `https://us.stackure.com`, then add `auth()` to your app:

```python
import stackure
from fastapi import FastAPI, Request

app = FastAPI()
app.add_middleware(stackure.auth())


@app.get("/")
def home(request: Request):
    return f"Signed in as {stackure.user_from_request(request).user_email}"
```

Any other ASGI or WSGI app is wrapped the same way: `app = stackure.auth()(app)`.

`auth()` checks every request, and every WebSocket as it opens. `auth("/admin")` checks only `/admin` and everything under it, with or without the prefix the app is served under. When an ASGI app sets its own prefix, pass the path with that prefix too, such as with Django's `FORCE_SCRIPT_NAME`, or FastAPI's `root_path` when another middleware sits between it and `auth`.

A page on a sibling subdomain sends the session cookie too, so check `Origin` before your app accepts a WebSocket.

Serve it with gunicorn, uvicorn or another server, never gevent's `pywsgi` or `wsgiref`, which let another site under your domain replace a person's session; with gevent use `gunicorn -k gevent`.

## Logs

A sign-in check that can't reach Stackure is logged at info, and at error once such failures go on for over 60 seconds. They're over once a check is answered and none has failed for over 10 minutes. A process that lives for one request never reaches 60 seconds, so there an outage shows at your host, not in the SDK's log.

## Docs

- Guide and reference: [stackure.com/docs/python](https://stackure.com/docs/python)
- For AI agents: [stackure.com/llms.txt](https://stackure.com/llms.txt)

## Model

Modeled in Mappstack as the Stackure project. Every change starts in the model, then the code follows it.

## License

MIT
