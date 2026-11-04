"""DEV-ONLY identity provider for docker-compose/local demos (client_credentials with a shared dev secret
read from a secret file). Refuses to run unless DEV_IDP=1. Production uses a real IdP (Cognito/Okta/Entra)."""
from __future__ import annotations
import json, os, time, uuid
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm


class DevIdP:
    def __init__(self, issuer: str):
        self.issuer = issuer
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = uuid.uuid4().hex[:8]

    def jwks(self) -> dict:
        j = json.loads(RSAAlgorithm.to_jwk(self.key.public_key())); j.update(kid=self.kid, use="sig", alg="RS256")
        return {"keys": [j]}

    def issue(self, sub: str, tenant: str, audience: str, scopes: list[str], ttl=900, extra=None) -> str:
        now = int(time.time())
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        claims = {"iss": self.issuer, "sub": sub, "aud": audience, "iat": now, "exp": now + ttl, "tenant_id": tenant, "scope": " ".join(scopes), **(extra or {})}
        return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": self.kid})


def create_app():
    if os.environ.get("DEV_IDP") != "1": raise SystemExit("devidp refuses to start without DEV_IDP=1")
    from fastapi import FastAPI, Form, HTTPException
    import hmac
    idp = DevIdP(os.environ.get("DEV_IDP_ISSUER", "http://devidp:9000"))
    secret = open(os.environ["DEV_IDP_CLIENT_SECRET_FILE"]).read().strip()
    app = FastAPI(title="dev-idp (NOT FOR PRODUCTION)")
    @app.get("/.well-known/jwks.json")
    def jwks(): return idp.jwks()
    @app.post("/token")
    def token(client_secret: str = Form(...), tenant_id: str = Form(...), audience: str = Form(...), scope: str = Form(...), sub: str = Form("dev-user")):
        if not hmac.compare_digest(client_secret, secret): raise HTTPException(401, "bad client")
        return {"access_token": idp.issue(sub, tenant_id, audience, scope.split()), "token_type": "Bearer", "expires_in": 900}
    return app
