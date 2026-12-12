"""Account / identity endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..auth import Principal, get_current_principal
from ..config import get_settings
from ..schemas import WhoAmI

router = APIRouter(prefix="/api", tags=["account"])


@router.get("/me", response_model=WhoAmI)
def whoami(principal: Principal = Depends(get_current_principal)) -> WhoAmI:
    """Return the current user and their effective roles."""
    settings = get_settings()
    return WhoAmI(
        name=principal.name,
        roles=principal.role_list,
        is_admin=principal.has_role(settings.admin_role),
        is_viewer=principal.has_role(settings.viewer_role)
        or principal.has_role(settings.admin_role),
    )
