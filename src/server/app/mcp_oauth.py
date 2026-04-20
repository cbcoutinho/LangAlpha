"""MCP OAuth router — authorization code flow for OAuth-gated MCP servers.

Routes:

- ``GET  /api/v1/mcp/servers``                       — list OAuth MCP servers + status
- ``POST /api/v1/oauth/mcp/{server}/initiate``       — start PKCE flow, return authorize URL
- ``GET  /api/v1/oauth/mcp/callback?code=&state=``   — Cognito lands here (public)
- ``GET  /api/v1/oauth/mcp/{server}/status``         — connection status
- ``DELETE /api/v1/oauth/mcp/{server}``              — disconnect + revoke
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import RedirectResponse

from ptc_agent.config.core import MCPServerConfig
from src.server.app import setup
from src.server.database.oauth_tokens import (
    delete_oauth_tokens,
    get_oauth_status,
    get_oauth_tokens,
    invalidate_oauth_active_cache,
    upsert_oauth_tokens,
)
from src.server.services.mcp_oauth import (
    build_authorize_url,
    exchange_code,
    generate_pkce_pair,
    generate_state,
    provider_key,
    revoke_refresh_token,
)
from src.server.utils.api import CurrentUserId

logger = logging.getLogger(__name__)

router = APIRouter(tags=["MCP OAuth"])

_STATE_TTL_SECONDS = 600  # 10 minutes to complete the flow
_FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://localhost:5173")
_POST_CALLBACK_PATH = "/settings/mcp"


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _find_oauth_server(name: str) -> MCPServerConfig:
    """Return the OAuth-enabled MCP server config with the given name, or 404."""
    cfg = setup.agent_config
    if cfg is None:
        raise HTTPException(status_code=503, detail="Agent config not loaded")
    for server in cfg.mcp.servers:
        if server.name == name and server.oauth is not None:
            return server
    raise HTTPException(status_code=404, detail=f"OAuth MCP server {name!r} not found")


def _frontend_redirect(server: str, *, status: str, error: str | None = None) -> str:
    params = {"server": server, "status": status}
    if error:
        params["error"] = error
    from urllib.parse import urlencode
    return f"{_FRONTEND_BASE_URL.rstrip('/')}{_POST_CALLBACK_PATH}?{urlencode(params)}"


# ─── List ─────────────────────────────────────────────────────────────────────

@router.get("/api/v1/mcp/servers")
async def list_oauth_mcp_servers(user_id: CurrentUserId):
    """List OAuth-enabled MCP servers and the current user's connection status."""
    cfg = setup.agent_config
    if cfg is None:
        raise HTTPException(status_code=503, detail="Agent config not loaded")

    servers = []
    for server in cfg.mcp.servers:
        if server.oauth is None:
            continue
        status = await get_oauth_status(user_id, provider_key(server.name))
        servers.append({
            "name": server.name,
            "description": server.description,
            "scopes": server.oauth.scopes,
            "connected": status["connected"],
            "email": status.get("email"),
        })
    return {"servers": servers}


# ─── Initiate ─────────────────────────────────────────────────────────────────

@router.post("/api/v1/oauth/mcp/{server}/initiate")
async def initiate(server: str, user_id: CurrentUserId):
    """Generate PKCE + state and return the authorize URL.

    The state is the correlation key for the (unauthenticated) callback —
    we stash ``{user_id, verifier, server}`` in Redis under it.
    """
    from src.utils.cache.redis_cache import get_cache_client

    srv = _find_oauth_server(server)

    cache = get_cache_client()
    if not cache.enabled or not cache.client:
        raise HTTPException(status_code=503, detail="Cache unavailable for OAuth")

    verifier, challenge = generate_pkce_pair()
    state = generate_state()

    await cache.client.set(
        f"oauth:mcp:state:{state}",
        json.dumps({"user_id": user_id, "verifier": verifier, "server": server}),
        ex=_STATE_TTL_SECONDS,
    )

    try:
        authorize_url = await build_authorize_url(srv, state, challenge)
    except Exception as e:
        logger.error(f"[mcp_oauth] initiate failed server={server}: {e}")
        raise HTTPException(status_code=502, detail=f"Discovery failed: {e}")

    logger.info(f"[mcp_oauth] initiated flow user_id={user_id} server={server}")
    return {"authorize_url": authorize_url}


# ─── Callback ─────────────────────────────────────────────────────────────────

@router.get("/api/v1/oauth/mcp/callback")
async def callback(
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
):
    """Public callback — validates state, exchanges code, stores tokens.

    Always redirects to the frontend with ``status=connected|error``.
    """
    from src.utils.cache.redis_cache import get_cache_client

    # Provider-side error (user declined, etc.)
    if error:
        logger.warning(f"[mcp_oauth] callback provider error={error} desc={error_description}")
        return RedirectResponse(
            _frontend_redirect("unknown", status="error", error=error),
            status_code=303,
        )

    if not code or not state:
        raise HTTPException(status_code=400, detail="Missing code or state")

    cache = get_cache_client()
    if not cache.enabled or not cache.client:
        raise HTTPException(status_code=503, detail="Cache unavailable")

    raw = await cache.client.get(f"oauth:mcp:state:{state}")
    if not raw:
        raise HTTPException(status_code=400, detail="Unknown or expired state")
    # Single-use: delete immediately to prevent replay
    await cache.client.delete(f"oauth:mcp:state:{state}")

    payload = json.loads(raw)
    user_id = payload["user_id"]
    verifier = payload["verifier"]
    server_name = payload["server"]

    try:
        srv = _find_oauth_server(server_name)
    except HTTPException:
        return RedirectResponse(
            _frontend_redirect(server_name, status="error", error="server_not_found"),
            status_code=303,
        )

    try:
        tokens = await exchange_code(srv, code, verifier)
    except Exception as e:
        logger.error(f"[mcp_oauth] code exchange failed server={server_name}: {e}")
        return RedirectResponse(
            _frontend_redirect(server_name, status="error", error="exchange_failed"),
            status_code=303,
        )

    email, sub = _parse_id_token_claims(tokens.get("id_token", ""))
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=int(tokens.get("expires_in", 3600))
    )

    await upsert_oauth_tokens(
        user_id=user_id,
        provider=provider_key(server_name),
        access_token=tokens["access_token"],
        refresh_token=tokens.get("refresh_token", ""),
        account_id=sub or "",
        email=email,
        plan_type=None,
        expires_at=expires_at,
    )
    try:
        await invalidate_oauth_active_cache(user_id)
    except Exception:
        pass

    logger.info(
        f"[mcp_oauth] connected user_id={user_id} server={server_name} email={email}"
    )
    return RedirectResponse(
        _frontend_redirect(server_name, status="connected"), status_code=303
    )


def _parse_id_token_claims(id_token: str) -> tuple[str | None, str | None]:
    """Return ``(email, sub)`` from an ID token, or ``(None, None)`` on failure.

    No signature verification — these claims are used purely as display hints
    on the settings page, not for authorization.
    """
    if not id_token:
        return None, None
    try:
        import base64 as _b64
        parts = id_token.split(".")
        if len(parts) < 2:
            return None, None
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(_b64.urlsafe_b64decode(padded).decode())
        return claims.get("email"), claims.get("sub")
    except Exception:
        return None, None


# ─── Status ──────────────────────────────────────────────────────────────────

@router.get("/api/v1/oauth/mcp/{server}/status")
async def status(server: str, user_id: CurrentUserId):
    """Return connection status for an MCP server."""
    _find_oauth_server(server)  # 404 for unknown servers
    return await get_oauth_status(user_id, provider_key(server))


# ─── Disconnect ──────────────────────────────────────────────────────────────

@router.delete("/api/v1/oauth/mcp/{server}")
async def disconnect(server: str, user_id: CurrentUserId):
    """Revoke the refresh token (best-effort) and delete stored tokens."""
    srv = _find_oauth_server(server)

    tokens = await get_oauth_tokens(user_id, provider_key(server))
    if tokens and tokens.get("refresh_token"):
        await revoke_refresh_token(srv, tokens["refresh_token"])

    await delete_oauth_tokens(user_id, provider_key(server))
    try:
        await invalidate_oauth_active_cache(user_id)
    except Exception:
        pass
    logger.info(f"[mcp_oauth] disconnected user_id={user_id} server={server}")
    return {"success": True}
