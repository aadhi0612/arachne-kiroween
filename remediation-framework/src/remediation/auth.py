"""OAuth 2.1 resource-server token validation (RFC 9068-style JWT access tokens, RFC 9728 metadata).

- Signature via issuer JWKS (cached); alg allowlist (no 'none', no HS*).
- `aud` MUST contain this resource's identifier => tokens minted for other services are rejected,
  and we NEVER forward an inbound token anywhere (no token passthrough): downstream calls use our own credentials.
- Scopes come from `scope`; tenant from a configurable claim. Both are required, except that a validator built with
  `require_tenant=False` (the MCP server only) accepts a token with no tenant claim: the caller must then resolve the
  person and organisation itself (see mcp/server.py `authenticate`).
- MCP only (`audience_scope` set): an access token with NO `aud` claim (Cognito access tokens carry `client_id` +
  `scope` instead) is accepted when its `scope` contains `audience_scope` (the resource server's scope, e.g.
  `https://host/mcp/invoke`); it is then granted `audience_scope_grants` (the MCP tool scopes; org role still gates).
  A token that HAS `aud` must match literally; a wrong `aud` never falls through to the scope path. Signature,
  issuer, expiry and the alg allowlist are checked first, exactly as before.
- The person (for metering) comes from an optional, configurable account claim (a UUID).
- `usage:admin` is an operator scope: it is only ever taken from bearer tokens, never mapped from an org role.
"""
from __future__ import annotations
from dataclasses import dataclass
import uuid
import jwt
from jwt import PyJWKClient, PyJWKSet

ALGS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]
SCOPES = ["findings:read", "projects:read", "projects:write", "jobs:read", "jobs:submit", "approvals:decide", "pr:open"]
USAGE_ADMIN = "usage:admin"
_READ = frozenset({"findings:read", "projects:read", "jobs:read"})
# the one place organisation roles map to API scopes (browser sessions)
ROLE_SCOPES = {"owner": frozenset(SCOPES), "admin": frozenset(SCOPES),
               "member": _READ | {"jobs:submit"}, "viewer": _READ}


class AuthError(Exception):
    def __init__(self, msg, status=401, error="invalid_token"): super().__init__(msg); self.status, self.error = status, error


@dataclass
class Principal:
    sub: str
    tenant: str
    scopes: frozenset
    raw_claims: dict
    account_id: str | None = None      # the person: always set for sessions, from the account claim for bearers
    source: str = "bearer"             # "bearer" or "session"

    def require(self, *scopes):
        missing = [s for s in scopes if s not in self.scopes]
        if missing: raise AuthError(f"missing scope: {' '.join(missing)}", 403, "insufficient_scope")


class TokenValidator:
    def __init__(self, issuer: str, audience: str, jwks_uri: str | None = None, jwks: dict | None = None,
                 tenant_claim="tenant_id", leeway=10, jwks_ttl=300, account_claim="account_id", require_tenant=True,
                 audience_scope: str | None = None, audience_scope_grants=frozenset()):
        self.issuer, self.audience, self.tenant_claim, self.leeway = issuer, audience, tenant_claim, leeway
        self.account_claim, self.require_tenant = account_claim, require_tenant
        self.audience_scope, self.audience_scope_grants = audience_scope or None, frozenset(audience_scope_grants)
        self._static = PyJWKSet.from_dict(jwks) if jwks else None
        self._client = PyJWKClient(jwks_uri, cache_keys=True, lifespan=jwks_ttl) if jwks_uri and not jwks else None

    def signing_key(self, token):
        """Verification key for `token` from the issuer's JWKS (by kid); also used for OIDC ID tokens."""
        return self._key(token)

    def _key(self, token):
        if self._static:
            kid = jwt.get_unverified_header(token).get("kid")
            for k in self._static.keys:
                if k.key_id == kid: return k.key
            raise AuthError("unknown signing key")
        if self._client: return self._client.get_signing_key_from_jwt(token).key
        raise AuthError("no key source configured", 500, "server_error")

    def validate(self, token: str) -> Principal:
        try:
            if self.audience_scope is None:
                claims = jwt.decode(token, self._key(token), algorithms=ALGS, audience=self.audience, issuer=self.issuer,
                                    leeway=self.leeway, options={"require": ["exp", "iss", "aud", "sub"]})
            else:
                # signature, alg, iss, exp, sub enforced here; `aud` is checked just below (literal match if present)
                claims = jwt.decode(token, self._key(token), algorithms=ALGS, issuer=self.issuer, leeway=self.leeway,
                                    options={"require": ["exp", "iss", "sub"], "verify_aud": False})
        except AuthError: raise
        except jwt.InvalidAudienceError: raise AuthError("token audience does not match this resource")
        except jwt.PyJWTError as e: raise AuthError(f"invalid token: {type(e).__name__}")
        scopes = frozenset((claims.get("scope") or "").split())
        if self.audience_scope is not None:
            if "aud" in claims:
                aud = claims["aud"]
                auds = aud if isinstance(aud, list) else [aud]
                if self.audience not in auds: raise AuthError("token audience does not match this resource")
            # the resource scope is the grant, with or without `aud`: a client that follows the MCP spec sends the
            # `resource` parameter, so Cognito then adds `aud` (== this resource) to the access token as well
            if self.audience_scope in scopes: scopes = scopes | self.audience_scope_grants
            elif "aud" not in claims: raise AuthError("token has no audience and lacks the resource scope")
        tenant = claims.get(self.tenant_claim)
        if not tenant and self.require_tenant: raise AuthError("token has no tenant claim", 403, "insufficient_scope")
        account = claims.get(self.account_claim)
        if account is not None:
            try: account = str(uuid.UUID(str(account)))
            except ValueError: raise AuthError("token has a malformed account claim")
        return Principal(claims["sub"], str(tenant) if tenant else "", scopes, claims, account)


def bearer_from_header(h: str | None) -> str:
    if not h or not h.lower().startswith("bearer "): raise AuthError("missing bearer token")
    return h[7:].strip()


def protected_resource_metadata(resource: str, issuer: str, scopes: list[str]) -> dict:
    return {"resource": resource, "authorization_servers": [issuer], "scopes_supported": scopes,
            "bearer_methods_supported": ["header"]}
