"""Isolated transport test. Neither marker grants access to anything."""
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
import re
import secrets

from starlette.responses import JSONResponse
from starlette.routing import Route
import streamlit as st

NAME = "__Host-transport-probe"
REF = NAME + "-reference"
DAYS30 = 30 * 86400
OPTIONS = dict(secure=True, httponly=True, samesite="lax", path="/")
HEADERS = {"Cache-Control": "no-store, private", "X-Content-Type-Options": "nosniff",
           "Referrer-Policy": "no-referrer"}


def digest(value):
    return sha256(("probe-v1:" + value).encode("ascii")).hexdigest()


def inspect_pair(cookies):
    if NAME not in cookies and REF not in cookies:
        return "없음"
    value, ref = cookies.get(NAME, ""), cookies.get(REF, "")
    if not (re.fullmatch(r"[a-zA-Z0-9_-]{43}", value) and re.fullmatch(r"[0-9a-f]{64}", ref)):
        return "불완전"
    if not compare_digest(digest(value), ref):
        return "불일치"
    # Independent display code. Neither raw cookie is returned.
    code = sha256(("display-v1:" + value).encode("ascii")).hexdigest()[:16].upper()
    return "일치 · " + "-".join(code[i:i+4] for i in range(0, 16, 4))


HOST = r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?"


def public_hosts(request):
    """Host from the browser, plus the single host a front relay reports in X-Forwarded-Host."""
    hosts = list(request.headers.getlist("host"))
    forwarded = request.headers.getlist("x-forwarded-host")
    if len(forwarded) == 1:
        hosts.append(forwarded[0].split(",")[0].strip())
    return [h for h in hosts if re.fullmatch(HOST, h)]


def refusal(request):
    """Reason code only. No header value is echoed back."""
    if len(request.headers.getlist("host")) != 1:
        return "host"
    origins = request.headers.getlist("origin")
    if len(origins) != 1 or origins[0] not in ["https://" + h for h in public_hosts(request)]:
        return "origin"
    if request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return "fetch-site"
    # A JSON content type makes any cross-site fetch a preflighted request, which this route never
    # approves. (A custom X- header did the same locally, but the Cloud relay drops such headers.)
    kinds = request.headers.getlist("content-type")
    if len(kinds) != 1 or kinds[0].split(";")[0].strip().lower() != "application/json":
        return "header"
    # A front relay may hand over an ASGI scope without query_string; a missing key means no query.
    if request.scope.get("query_string", b""):
        return "query"
    return ""


async def probe(request):
    try:
        return await handle(request)
    except Exception as error:  # Exception type only; no values or headers are returned.
        return JSONResponse({"ok": False, "why": "server:" + type(error).__name__},
                            status_code=500, headers=HEADERS)


async def handle(request):
    if request.method != "POST":
        return JSONResponse({"ok": False}, status_code=405, headers={**HEADERS, "Allow": "POST"})
    why = refusal(request)
    if why:
        # 400, not 403: Community Cloud's front relay replaces an app's 403 with its own HTTP 500.
        return JSONResponse({"ok": False, "why": why}, status_code=400, headers=HEADERS)
    action = request.path_params["action"]
    if action not in ("issue", "brief", "delete", "state"):
        return JSONResponse({"ok": False}, status_code=404, headers=HEADERS)
    if action in ("issue", "brief"):
        if NAME in request.cookies or REF in request.cookies:
            return JSONResponse({"ok": False}, status_code=409, headers=HEADERS)
        value = secrets.token_urlsafe(32)
        pair = {NAME: value, REF: digest(value)}
        response = JSONResponse({"ok": True, "result": inspect_pair(pair)}, headers=HEADERS)
        for key, item in pair.items():
            response.set_cookie(key, item, max_age=DAYS30 if action == "issue" else 3, **OPTIONS)
        return response
    if action == "delete":
        response = JSONResponse({"ok": True, "result": "삭제 요청"}, headers=HEADERS)
        for key in (NAME, REF):
            response.delete_cookie(key, **OPTIONS)
        return response
    return JSONResponse({"ok": True, "result": inspect_pair(request.cookies)}, headers=HEADERS)


app = st.App(Path(__file__).with_name("cookie_screen.py"),
             routes=[Route("/cookie-lab/{action}", probe,
                           methods=["POST", "GET", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"])])
