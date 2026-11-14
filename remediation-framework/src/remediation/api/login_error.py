"""The branded, theme-aware page shown when /auth/callback refuses a sign-in (instead of raw JSON on a blank page).

`login_failure(request, status, detail, ...)` keeps the HTTP status and returns the old JSON body
(`{"error": "login_failed", "detail": ...}`) unless the request's Accept header explicitly prefers text/html over
application/json (a browser navigation does; `*/*`, API clients and tests keep JSON). Every dynamic string is HTML-
escaped; the page loads only same-origin assets (the CSP allows 'self' only) and the shared theme bootstrap.
"""
from __future__ import annotations

import html

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import web_assets

# detail (as raised by the callback / AccountStore.sign_in) -> (title, explanation, primary action label)
KNOWN = {
    "email address is not verified": (
        "Verify your email address first",
        "Your account's email address isn't verified yet. Check your inbox for the verification code, or request a "
        "new one, then sign in again.", "verify"),
    "too many failed logins, try again later": (
        "Too many sign-in attempts",
        "For your security, sign-in from this network is paused for a few minutes after several failed attempts. "
        "Wait a little, then start again.", "again"),
    "invalid or expired login state": (
        "Your sign-in link expired",
        "Sign-in pages are valid for 10 minutes and only in the browser that started them. Start again to get a "
        "fresh one.", "again"),
    "authorization was not granted": (
        "Sign-in was cancelled",
        "The sign-in provider did not grant access (it was cancelled or declined). Start again whenever you're ready.",
        "again"),
    "disposable email addresses are not accepted": (
        "Use a permanent email address",
        "Disposable or temporary email addresses can't be used for an Arachne account. Sign in with another address.",
        "again"),
    "email address is not usable": (
        "That email address can't be used",
        "The sign-in provider didn't return a usable email address. Sign in with an account that has one.", "again"),
}
GENERIC = ("We couldn't sign you in", "Something went wrong while signing you in. Nothing was changed. Start again, "
           "and if it keeps happening, check the troubleshooting guide.", "again")


def prefers_html(request: Request) -> bool:
    def q(media: str) -> float:
        best = 0.0
        for part in (request.headers.get("accept") or "").split(","):
            bits = [b.strip() for b in part.split(";")]
            if bits[0].lower() == media:
                qv = 1.0
                for b in bits[1:]:
                    if b.startswith("q="):
                        try: qv = float(b[2:])
                        except ValueError: qv = 0.0
                best = max(best, qv)
        return best
    h = q("text/html")
    return h > 0 and h >= q("application/json")


def page(status: int, detail: str, verify_url: str | None = None) -> str:
    title, text, action = KNOWN.get(detail, GENERIC)
    esc = html.escape
    acts = []
    if action == "verify":
        if verify_url:
            acts.append(f'<a class="btn primary" href="{esc(verify_url, quote=True)}">Enter or resend the code</a>')
        acts.append('<a class="btn' + ('' if verify_url else ' primary') + '" href="/auth/login">Back to sign in</a>')
    else:
        acts.append('<a class="btn primary" href="/auth/login">Start again</a>')
        acts.append('<a class="btn" href="/">Arachne home</a>')
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#eef7f6">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>Sign-in problem — Arachne</title>
<script id="theme-init"></script>
<link rel="stylesheet" href="/static/app.css">
</head>
<body class="app">
<header class="bar glass"><div class="wrap bar-in">
<a class="brandmark" href="/" aria-label="Arachne home"><span class="glyph" aria-hidden="true"></span><b>ARACHNE</b></a>
<span class="hlinks"><a href="/docs/">Docs</a><a href="/">Home</a></span>
{web_assets.THEME_BUTTON}
</div></header>
<main class="app wrap" id="main">
<div class="state glass login-fail" role="alert">
<div class="ring" aria-hidden="true"></div>
<div class="k">Sign-in · {status}</div>
<h1 class="lf-title">{esc(title)}</h1>
<p>{esc(text)}</p>
<div class="row">{''.join(acts)}</div>
<p class="fine">Still stuck? See <a href="/docs/troubleshooting/">Troubleshooting</a> in the docs.
<span class="mono lf-code">({esc(detail)})</span></p>
</div>
</main>
</body>
</html>
"""
    return web_assets.version_refs(web_assets.sync_theme(doc))


def login_failure(request: Request, status: int, detail: str, verify_url: str | None = None):
    if prefers_html(request):
        return HTMLResponse(page(status, detail, verify_url), status, headers={"cache-control": "no-store"})
    return JSONResponse({"error": "login_failed", "detail": detail}, status)
