"""OAuth 2.1 authorization-code flow for MCP servers.

Implements the MCP OAuth discovery chain (RFC 9728 → RFC 8414 / OIDC discovery)
and the authorization-code + PKCE grant with static client credentials. Tokens
are stored per-user in ``user_oauth_tokens`` under provider key ``mcp:<server>``.

The discovery flow:

1. An unauthenticated request to the MCP endpoint returns 401 with
   ``WWW-Authenticate: Bearer resource_metadata="..."``.
2. The resource-metadata doc lists ``authorization_servers``.
3. The auth server's ``/.well-known/openid-configuration`` (or
   ``/.well-known/oauth-authorization-server``) yields ``authorization_endpoint``
   and ``token_endpoint``.

We cache the discovery result per server name for the process lifetime.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx

from ptc_agent.config.core import MCPServerConfig
from src.config.env import SERVER_BASE_URL
from src.server.database.oauth_tokens import (
    get_oauth_tokens,
    invalidate_oauth_active_cache,
    upsert_oauth_tokens,
)

logger = logging.getLogger(__name__)

MCP_OAUTH_PROVIDER_PREFIX = "mcp:"
MCP_OAUTH_CALLBACK_PATH = "/api/v1/oauth/mcp/callback"

# Absolute path inside the sandbox where the generated mcp_client reads
# per-server bearer tokens from. JSON object: {server_name: access_token}.
SANDBOX_MCP_TOKENS_PATH = "/home/workspace/.agents/mcp/tokens.json"


def build_token_provider(
    user_id: str | None,
    servers: list[MCPServerConfig],
):
    """Return an async ``(server_name) -> token | None`` callable.

    Shape matches ``ptc_agent.core.mcp_registry.TokenProvider``. The returned
    callable closes over the user_id and the subset of servers that have
    OAuth configured; it resolves — and silently refreshes — the user's
    stored access token on each invocation.

    Returns ``None`` if there are no OAuth-gated servers or the caller is
    anonymous, so callers can pass the result straight through.
    """
    if not user_id:
        return None
    oauth_servers = {s.name: s for s in servers if s.oauth is not None}
    if not oauth_servers:
        return None

    async def provider(server_name: str) -> str | None:
        server = oauth_servers.get(server_name)
        if server is None:
            return None
        try:
            return await get_valid_token(user_id, server)
        except Exception as e:
            logger.warning(
                f"[mcp_oauth] token provider failed user_id={user_id} "
                f"server={server_name}: {e}"
            )
            return None

    return provider


def provider_key(server_name: str) -> str:
    """Return the ``user_oauth_tokens.provider`` value for a given MCP server."""
    return f"{MCP_OAUTH_PROVIDER_PREFIX}{server_name}"


def redirect_uri() -> str:
    """The single redirect URI registered with the authorization server."""
    return f"{SERVER_BASE_URL.rstrip('/')}{MCP_OAUTH_CALLBACK_PATH}"


# ─── Credentials from env ─────────────────────────────────────────────────────

def get_client_credentials(server: MCPServerConfig) -> tuple[str, str]:
    """Resolve client_id/client_secret for an OAuth-enabled MCP server.

    Raises:
        ValueError: If the server has no oauth block or the env vars are unset.
    """
    if server.oauth is None:
        raise ValueError(f"MCP server {server.name!r} has no oauth configuration")

    client_id = os.getenv(server.oauth.client_id_env, "")
    client_secret = os.getenv(server.oauth.client_secret_env, "")
    if not client_id or not client_secret:
        raise ValueError(
            f"Missing OAuth credentials for MCP server {server.name!r}: "
            f"set {server.oauth.client_id_env} and {server.oauth.client_secret_env}"
        )
    return client_id, client_secret


# ─── Discovery ────────────────────────────────────────────────────────────────

_discovery_cache: dict[str, dict[str, Any]] = {}


async def discover_endpoints(server: MCPServerConfig) -> dict[str, Any]:
    """Discover authorize/token endpoints for an MCP server.

    Result shape: ``{authorization_endpoint, token_endpoint, revocation_endpoint?,
    issuer, scopes_supported}``. Cached per server name.
    """
    if server.name in _discovery_cache:
        return _discovery_cache[server.name]

    if server.oauth is None:
        raise ValueError(f"MCP server {server.name!r} has no oauth configuration")
    if server.url is None:
        raise ValueError(f"MCP server {server.name!r} has no url configured")

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
        # Step 1: resource metadata (RFC 9728). Prefer the explicit endpoint
        # pointed at by the MCP 401 (oauth-protected-resource/<path>); fall back
        # to the root-level doc.
        issuer = server.oauth.issuer_url
        if not issuer:
            resource_url = _derive_resource_metadata_url(server.url)
            try:
                rm = await client.get(resource_url)
                rm.raise_for_status()
                issuer = rm.json()["authorization_servers"][0]
            except Exception as e:
                raise RuntimeError(
                    f"Failed to fetch resource metadata from {resource_url}: {e}"
                ) from e

        # Step 2: authorization server metadata. Try OIDC discovery first
        # (Cognito only exposes this) then RFC 8414.
        meta = await _fetch_auth_server_metadata(client, issuer)

        endpoints = {
            "issuer": meta.get("issuer", issuer),
            "authorization_endpoint": meta["authorization_endpoint"],
            "token_endpoint": meta["token_endpoint"],
            "revocation_endpoint": meta.get("revocation_endpoint"),
            "scopes_supported": meta.get("scopes_supported", []),
        }
        _discovery_cache[server.name] = endpoints
        return endpoints


def _derive_resource_metadata_url(mcp_url: str) -> str:
    """Return the expected ``/.well-known/oauth-protected-resource/<path>`` URL.

    Given ``https://host/mcp`` this returns
    ``https://host/.well-known/oauth-protected-resource/mcp``. The MCP spec
    places the doc under the resource path so a single host can expose multiple
    protected resources.
    """
    from urllib.parse import urlparse

    parsed = urlparse(mcp_url)
    path = parsed.path.lstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-protected-resource/{path}".rstrip("/")


async def _fetch_auth_server_metadata(
    client: httpx.AsyncClient, issuer: str
) -> dict[str, Any]:
    """Fetch OIDC or RFC 8414 metadata from an issuer URL."""
    base = issuer.rstrip("/")
    for path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        try:
            resp = await client.get(f"{base}{path}")
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            continue
    raise RuntimeError(f"No authorization-server metadata found at {issuer}")


# ─── PKCE ─────────────────────────────────────────────────────────────────────

def generate_pkce_pair() -> tuple[str, str]:
    """Return ``(verifier, challenge)`` with S256 challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


def generate_state() -> str:
    """Return an unguessable opaque state token."""
    return secrets.token_urlsafe(32)


# ─── Authorize URL ────────────────────────────────────────────────────────────

async def build_authorize_url(
    server: MCPServerConfig, state: str, challenge: str
) -> str:
    """Build the authorize URL for an MCP server."""
    endpoints = await discover_endpoints(server)
    client_id, _ = get_client_credentials(server)

    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri(),
        "scope": " ".join(server.oauth.scopes) if server.oauth and server.oauth.scopes else "",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if not params["scope"]:
        params.pop("scope")
    return f"{endpoints['authorization_endpoint']}?{urlencode(params)}"


# ─── Token exchange ───────────────────────────────────────────────────────────

async def exchange_code(
    server: MCPServerConfig, code: str, verifier: str
) -> dict[str, Any]:
    """Exchange an authorization code for tokens."""
    endpoints = await discover_endpoints(server)
    client_id, client_secret = get_client_credentials(server)

    body = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri(),
        "code_verifier": verifier,
    }

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(
            endpoints["token_endpoint"],
            data=body,
            auth=(client_id, client_secret),  # client_secret_basic
            headers={"Accept": "application/json"},
        )
        if resp.status_code >= 400:
            logger.error(
                f"[mcp_oauth] Token exchange failed for server={server.name} "
                f"status={resp.status_code} body={resp.text}"
            )
        resp.raise_for_status()
        return resp.json()


async def refresh_tokens(
    server: MCPServerConfig, refresh_token: str
) -> dict[str, Any]:
    """Use a refresh token to obtain a new access token."""
    endpoints = await discover_endpoints(server)
    client_id, client_secret = get_client_credentials(server)

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(
            endpoints["token_endpoint"],
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
            auth=(client_id, client_secret),
            headers={"Accept": "application/json"},
        )
        resp.raise_for_status()
        return resp.json()


async def revoke_refresh_token(
    server: MCPServerConfig, refresh_token: str
) -> None:
    """Best-effort revoke of a refresh token. Swallows errors."""
    try:
        endpoints = await discover_endpoints(server)
    except Exception:
        return
    if not endpoints.get("revocation_endpoint"):
        return
    try:
        client_id, client_secret = get_client_credentials(server)
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(
                endpoints["revocation_endpoint"],
                data={"token": refresh_token, "token_type_hint": "refresh_token"},
                auth=(client_id, client_secret),
            )
    except Exception as e:
        logger.warning(f"[mcp_oauth] Revoke failed for server={server.name}: {e}")


# ─── Orchestrator ─────────────────────────────────────────────────────────────

async def get_valid_token(
    user_id: str, server: MCPServerConfig
) -> str | None:
    """Return a non-expired access token, refreshing under a Redis lock if needed.

    Returns ``None`` if the user has not connected this MCP server.
    """
    tokens = await get_oauth_tokens(user_id, provider_key(server.name))
    if not tokens:
        return None

    now = datetime.now(timezone.utc)
    expires_at = tokens["expires_at"]
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at is not None and expires_at > now + timedelta(minutes=5):
        return tokens["access_token"]

    from src.utils.cache.redis_cache import get_cache_client

    cache = get_cache_client()
    lock_key = f"oauth:refresh:{user_id}:{provider_key(server.name)}"

    if cache.enabled and cache.client:
        acquired = await cache.client.set(lock_key, "1", nx=True, ex=35)
        if not acquired:
            await asyncio.sleep(1)
            tokens = await get_oauth_tokens(user_id, provider_key(server.name))
            return tokens["access_token"] if tokens else None

    try:
        new = await refresh_tokens(server, tokens["refresh_token"])
        new_expires = now + timedelta(seconds=int(new.get("expires_in", 3600)))
        await upsert_oauth_tokens(
            user_id=user_id,
            provider=provider_key(server.name),
            access_token=new["access_token"],
            refresh_token=new.get("refresh_token", tokens["refresh_token"]),
            account_id=tokens.get("account_id", ""),
            email=tokens.get("email"),
            plan_type=tokens.get("plan_type"),
            expires_at=new_expires,
        )
        try:
            await invalidate_oauth_active_cache(user_id)
        except Exception:
            pass
        return new["access_token"]
    except Exception as e:
        logger.error(
            f"[mcp_oauth] Refresh failed for user_id={user_id} server={server.name}: {e}"
        )
        return None
    finally:
        if cache.enabled and cache.client:
            try:
                await cache.client.delete(lock_key)
            except Exception:
                pass


async def sync_sandbox_tokens(
    user_id: str | None,
    servers: list[MCPServerConfig],
    sandbox: Any,
) -> None:
    """Write the user's current MCP access tokens into the sandbox as JSON.

    The generated ``mcp_client.py`` reads this file at call time and attaches
    ``Authorization: Bearer <token>`` for OAuth-gated servers. Any server the
    user hasn't connected is omitted — the wrapper treats a missing entry as
    an un-authenticated call (which will 401 from the server).

    Safe no-op when ``user_id`` is falsy, there are no OAuth servers, or the
    sandbox is unavailable.
    """
    if not user_id or sandbox is None:
        return
    oauth_servers = [s for s in servers if s.oauth is not None]
    if not oauth_servers:
        return

    tokens: dict[str, str] = {}
    for server in oauth_servers:
        try:
            tok = await get_valid_token(user_id, server)
        except Exception as e:
            logger.warning(
                f"[mcp_oauth] token sync failed user_id={user_id} server={server.name}: {e}"
            )
            continue
        if tok:
            tokens[server.name] = tok

    payload = json.dumps(tokens)
    # Ensure parent directory exists — awrite_file_text doesn't create it
    # and returns False silently when the path is missing.
    try:
        import shlex
        from os.path import dirname

        parent = dirname(SANDBOX_MCP_TOKENS_PATH)
        if sandbox.runtime is not None:
            await sandbox.runtime.exec(f"mkdir -p {shlex.quote(parent)}")
    except Exception as e:
        logger.warning(
            f"[mcp_oauth] failed to mkdir sandbox token dir user_id={user_id}: {e}"
        )

    try:
        ok = await sandbox.awrite_file_text(SANDBOX_MCP_TOKENS_PATH, payload)
        if not ok:
            logger.warning(
                f"[mcp_oauth] sandbox token write returned False user_id={user_id}"
            )
    except Exception as e:
        logger.warning(
            f"[mcp_oauth] sandbox token upload failed user_id={user_id}: {e}"
        )
