"""DEV-ONLY identity provider for docker-compose/local demos and tests. Refuses to run unless DEV_IDP=1.
Production uses a real IdP (Cognito/Okta/Entra).

- client_credentials (unchanged): POST /token with a shared dev secret read from a secret file -> access token.
- authorization code + PKCE (S256 only) for the browser login: GET /authorize auto-approves the dev user named by the
  query params `login_hint`, `email`, `email_verified`, `name` (defaults from DEV_IDP_USER_*), redirecting with a
  single-use code valid for CODE_TTL seconds, bound to client, redirect_uri, PKCE challenge and nonce; POST /token
  with grant_type=authorization_code + code_verifier returns an ID token (aud = client id).
  Registered code clients and their redirect URIs: DEV_IDP_CODE_CLIENTS="client=uri1|uri2,client2=uri".
"""
from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets as pysecrets, threading, time, uuid
from urllib.parse import parse_qs, urlencode
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm
from starlette.requests import Request

CODE_TTL = 60


class DevIdP:
    def __init__(self, issuer: str):
        self.issuer = issuer
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = uuid.uuid4().hex[:8]

    def jwks(self) -> dict:
        j = json.loads(RSAAlgorithm.to_jwk(self.key.public_key())); j.update(kid=self.kid, use="sig", alg="RS256")
        return {"keys": [j]}

    def _sign(self, claims: dict) -> str:
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": self.kid})

    def issue(self, sub: str, tenant: str, audience: str, scopes: list[str], ttl=900, extra=None) -> str:
        now = int(time.time())
        return self._sign({"iss": self.issuer, "sub": sub, "aud": audience, "iat": now, "exp": now + ttl, "tenant_id": tenant,
                           "scope": " ".join(scopes), **(extra or {})})

    def issue_id_token(self, sub: str, client_id: str, nonce: str, email: str, email_verified: bool, name: str, ttl=300) -> str:
        now = int(time.time())
        return self._sign({"iss": self.issuer, "sub": sub, "aud": client_id, "iat": now, "exp": now + ttl, "nonce": nonce,
                           "email": email, "email_verified": email_verified, "name": name})


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _parse_clients(spec: str) -> dict[str, list[str]]:
    out = {}
    for item in filter(None, (s.strip() for s in spec.split(","))):
        cid, _, uris = item.partition("=")
        out[cid] = [u for u in uris.split("|") if u]
    return out


def create_app(idp: DevIdP | None = None, client_secret: str | None = None, code_clients: dict[str, list[str]] | None = None):
    if os.environ.get("DEV_IDP") != "1": raise SystemExit("devidp refuses to start without DEV_IDP=1")
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.responses import RedirectResponse
    idp = idp or DevIdP(os.environ.get("DEV_IDP_ISSUER", "http://devidp:9000"))
    if client_secret is None:
        with open(os.environ["DEV_IDP_CLIENT_SECRET_FILE"]) as f: client_secret = f.read().strip()
    secret = client_secret
    clients = code_clients if code_clients is not None else _parse_clients(os.environ.get("DEV_IDP_CODE_CLIENTS", ""))
    codes: dict[str, dict] = {}
    lock = threading.Lock()
    app = FastAPI(title="dev-idp (NOT FOR PRODUCTION)")

    @app.get("/.well-known/jwks.json")
    def jwks(): return idp.jwks()

    @app.get("/authorize")
    def authorize(response_type: str = Query(""), client_id: str = Query(""), redirect_uri: str = Query(""),
                  state: str = Query(""), nonce: str = Query(""), code_challenge: str = Query(""),
                  code_challenge_method: str = Query(""),
                  login_hint: str = Query(os.environ.get("DEV_IDP_USER_SUB", "dev-user")),
                  email: str = Query(os.environ.get("DEV_IDP_USER_EMAIL", "dev@example.com")),
                  email_verified: str = Query(os.environ.get("DEV_IDP_USER_EMAIL_VERIFIED", "true")),
                  name: str = Query(os.environ.get("DEV_IDP_USER_NAME", "Dev User"))):
        if redirect_uri not in clients.get(client_id, []): raise HTTPException(400, "unknown client or redirect_uri")
        if response_type != "code": raise HTTPException(400, "unsupported response_type")
        if code_challenge_method != "S256" or not code_challenge: raise HTTPException(400, "PKCE S256 required")
        code = pysecrets.token_urlsafe(32)
        with lock:
            now = time.time()
            for k in [k for k, v in codes.items() if v["exp"] < now]: del codes[k]
            codes[code] = {"client_id": client_id, "redirect_uri": redirect_uri, "challenge": code_challenge, "nonce": nonce,
                           "sub": login_hint, "email": email, "email_verified": email_verified.lower() == "true",
                           "name": name, "exp": now + CODE_TTL}
        return RedirectResponse(redirect_uri + ("&" if "?" in redirect_uri else "?") + urlencode({"code": code, "state": state}), 302)

    @app.post("/token")
    async def token(request: Request):
        # application/x-www-form-urlencoded parsed with the stdlib (no python-multipart dependency)
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        grant_type = form.get("grant_type", "client_credentials")
        if grant_type == "authorization_code":
            client_id, verifier = form.get("client_id"), form.get("code_verifier")
            with lock: c = codes.pop(form.get("code", ""), None)     # single use: popped before any check
            if (c is None or c["exp"] < time.time() or c["client_id"] != client_id
                    or c["redirect_uri"] != form.get("redirect_uri") or not verifier
                    or not hmac.compare_digest(_s256(verifier), c["challenge"])):
                raise HTTPException(400, "invalid_grant")
            return {"id_token": idp.issue_id_token(c["sub"], client_id, c["nonce"], c["email"], c["email_verified"], c["name"]),
                    "token_type": "Bearer", "expires_in": 300}
        if grant_type != "client_credentials": raise HTTPException(400, "unsupported_grant_type")
        missing = [f for f in ("client_secret", "tenant_id", "audience", "scope") if f not in form]
        if missing: raise HTTPException(422, f"missing form field: {' '.join(missing)}")
        if not hmac.compare_digest(form["client_secret"].encode(), secret.encode()): raise HTTPException(401, "bad client")
        return {"access_token": idp.issue(form.get("sub", "dev-user"), form["tenant_id"], form["audience"], form["scope"].split()),
                "token_type": "Bearer", "expires_in": 900}
    return app
