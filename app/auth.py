"""Authentication and authorization.

In Azure Container Apps we rely on the built-in authentication ("Easy Auth")
feature with an Entra ID identity provider. Easy Auth validates the token and
injects a base64-encoded JSON principal into the ``X-MS-CLIENT-PRINCIPAL``
request header. That header is only trusted because the platform strips any
client-supplied copy before it reaches the container.

For local development, set ``CVECHK_DEV_AUTH_ENABLED=true`` (the default) to act
as a fixed principal without a real Entra ID tenant.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from dataclasses import dataclass, field

from fastapi import Depends, Header, HTTPException, status

from .config import Settings, get_settings

logger = logging.getLogger(__name__)

CLIENT_PRINCIPAL_HEADER = "X-MS-CLIENT-PRINCIPAL"

#: Claim types that carry role information across common IdP configurations.
ROLE_CLAIM_TYPES = {
    "roles",
    "role",
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role",
}

#: Claim types that carry a display name / user principal name.
NAME_CLAIM_TYPES = (
    "preferred_username",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "name",
    "upn",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
)


@dataclass(frozen=True)
class Principal:
    """An authenticated caller and the roles granted to it."""

    name: str
    roles: frozenset[str] = field(default_factory=frozenset)
    claims: dict[str, str] = field(default_factory=dict)

    def has_role(self, role: str) -> bool:
        """Return whether the principal has been granted ``role``."""
        return role in self.roles

    @property
    def role_list(self) -> list[str]:
        """The principal's roles, sorted for stable output."""
        return sorted(self.roles)


def parse_client_principal(header_value: str | None) -> Principal | None:
    """Decode the Easy Auth principal header into a :class:`Principal`.

    Returns ``None`` when the header is absent or malformed.
    """
    if not header_value:
        return None
    try:
        # The header is base64-encoded JSON injected by the platform.
        decoded = base64.b64decode(header_value)
        payload = json.loads(decoded)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        # Never trust a malformed principal; treat it as unauthenticated.
        logger.warning("Malformed X-MS-CLIENT-PRINCIPAL header rejected")
        return None

    if not isinstance(payload, dict):
        return None

    claims = payload.get("claims") or []
    roles: set[str] = set()
    name: str | None = None
    flat_claims: dict[str, str] = {}

    if isinstance(claims, list):
        for claim in claims:
            if not isinstance(claim, dict):
                continue
            typ = str(claim.get("typ", ""))
            val = claim.get("val")
            if val is None:
                continue
            # Keep the first value seen for each claim type.
            flat_claims.setdefault(typ, str(val))
            if typ in ROLE_CLAIM_TYPES:
                roles.add(str(val))
            elif typ in NAME_CLAIM_TYPES and name is None:
                name = str(val)

    # Some Easy Auth configurations expose a top-level "user_id"/"name".
    if name is None:
        for key in ("name", "user_id", "userDetails"):
            if payload.get(key):
                name = str(payload[key])
                break

    return Principal(
        name=name or "unknown",
        roles=frozenset(roles),
        claims=flat_claims,
    )


def _dev_principal(settings: Settings) -> Principal:
    """Build the fixed principal used when development auth is enabled."""
    return Principal(
        name=settings.dev_auth_user,
        roles=frozenset(settings.dev_role_set),
        claims={"typ": "dev"},
    )


def get_current_principal(
    x_ms_client_principal: str | None = Header(default=None),
) -> Principal:
    """FastAPI dependency returning the authenticated principal.

    Raises 401 when no principal can be established.
    """
    settings = get_settings()
    principal = parse_client_principal(x_ms_client_principal)
    if principal is not None:
        return principal
    if settings.dev_auth_enabled and not settings.is_production:
        return _dev_principal(settings)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_role(role: str):
    """Return a dependency that requires the given role."""

    def _dependency(
        principal: Principal = Depends(get_current_principal),
    ) -> Principal:
        if not principal.has_role(role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{role}' is required for this action.",
            )
        return principal

    return _dependency


def require_admin(
    principal: Principal = Depends(get_current_principal),
) -> Principal:
    """Dependency requiring the configured admin role."""
    settings = get_settings()
    if not principal.has_role(settings.admin_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{settings.admin_role}' is required for this action.",
        )
    return principal


def require_viewer(
    principal: Principal = Depends(get_current_principal),
) -> Principal:
    """Dependency requiring either the viewer or admin role."""
    settings = get_settings()
    if not (
        principal.has_role(settings.viewer_role)
        or principal.has_role(settings.admin_role)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewer or Admin role is required.",
        )
    return principal
