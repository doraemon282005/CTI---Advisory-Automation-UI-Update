"""Optional Enterprise SSO (OIDC Authorization Code + PKCE) helper.

Activated only when ``CTI_OIDC_ISSUER``, ``CTI_OIDC_CLIENT_ID``, and ``CTI_OIDC_REDIRECT_URI``
are configured in the environment. When unconfigured, local PBKDF2 login continues unchanged.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import urlencode

import requests

from .net import validate_safe_url


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    scopes: str = "openid profile email"
    default_role: str = "viewer"

    @property
    def enabled(self) -> bool:
        return bool(self.issuer and self.client_id and self.redirect_uri)

    @classmethod
    def from_env(cls) -> "OIDCConfig":
        return cls(
            issuer=os.environ.get("CTI_OIDC_ISSUER", "").strip().rstrip("/"),
            client_id=os.environ.get("CTI_OIDC_CLIENT_ID", "").strip(),
            client_secret=os.environ.get("CTI_OIDC_CLIENT_SECRET", "").strip(),
            redirect_uri=os.environ.get("CTI_OIDC_REDIRECT_URI", "").strip(),
            scopes=os.environ.get("CTI_OIDC_SCOPES", "openid profile email").strip(),
            default_role=os.environ.get("CTI_OIDC_DEFAULT_ROLE", "viewer").strip().lower(),
        )


def generate_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge_s256)`` per RFC 7636."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def discover_oidc_metadata(issuer: str, *, session: Optional[requests.Session] = None) -> Dict[str, Any]:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    ok, reason = validate_safe_url(url, allow_private=False)
    if not ok:
        raise ValueError("Unsafe OIDC issuer URL: %s" % reason)
    http = session or requests.Session()
    resp = http.get(url, timeout=10)
    resp.raise_for_status()
    data = resp.json()
    for required in ("authorization_endpoint", "token_endpoint"):
        if required not in data:
            raise ValueError("OIDC discovery metadata missing '%s'" % required)
    return data


def build_authorization_url(
    cfg: OIDCConfig,
    metadata: Dict[str, Any],
    *,
    state: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    if not cfg.enabled:
        raise RuntimeError("OIDC is not configured")
    st = state or secrets.token_urlsafe(24)
    nc = nonce or secrets.token_urlsafe(24)
    verifier, challenge = generate_pkce_pair()
    params = {
        "response_type": "code",
        "client_id": cfg.client_id,
        "redirect_uri": cfg.redirect_uri,
        "scope": cfg.scopes,
        "state": st,
        "nonce": nc,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return {
        "authorization_url": f"{metadata['authorization_endpoint']}?{urlencode(params)}",
        "state": st,
        "nonce": nc,
        "code_verifier": verifier,
    }


def exchange_code_for_tokens(
    cfg: OIDCConfig,
    metadata: Dict[str, Any],
    *,
    code: str,
    code_verifier: str,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    token_url = str(metadata.get("token_endpoint") or "")
    ok, reason = validate_safe_url(token_url, allow_private=False)
    if not ok:
        raise ValueError("Unsafe OIDC token endpoint: %s" % reason)
    data: Dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": cfg.redirect_uri,
        "client_id": cfg.client_id,
        "code_verifier": code_verifier,
    }
    if cfg.client_secret:
        data["client_secret"] = cfg.client_secret
    http = session or requests.Session()
    resp = http.post(token_url, data=data, timeout=10)
    resp.raise_for_status()
    return resp.json()
