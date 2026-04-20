"""Tests for the MCP OAuth router (src/server/app/mcp_oauth.py)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from ptc_agent.config.core import MCPConfig, MCPOAuthConfig, MCPServerConfig
from tests.conftest import create_test_app


def _cfg_with(*servers: MCPServerConfig):
    return SimpleNamespace(mcp=MCPConfig(servers=list(servers)))


def _oauth_server(name: str = "trading") -> MCPServerConfig:
    return MCPServerConfig(
        name=name,
        transport="http",
        url="https://example/mcp",
        description="Test MCP server",
        oauth=MCPOAuthConfig(
            client_id_env="X_ID",
            client_secret_env="X_SECRET",
            scopes=["a", "b"],
        ),
    )


@pytest_asyncio.fixture
async def mcp_oauth_client():
    from src.server.app.mcp_oauth import router

    app = create_test_app(router)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield client


# ─── GET /api/v1/mcp/servers ─────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_list_servers_only_shows_oauth_enabled(mcp_oauth_client):
    servers = [
        MCPServerConfig(name="plain", transport="stdio"),
        _oauth_server("trading"),
    ]
    with (
        patch("src.server.app.mcp_oauth.setup.agent_config", _cfg_with(*servers)),
        patch(
            "src.server.app.mcp_oauth.get_oauth_status",
            new=AsyncMock(return_value={"connected": False, "email": None}),
        ),
    ):
        resp = await mcp_oauth_client.get("/api/v1/mcp/servers")
    assert resp.status_code == 200
    body = resp.json()
    assert [s["name"] for s in body["servers"]] == ["trading"]
    assert body["servers"][0]["scopes"] == ["a", "b"]
    assert body["servers"][0]["connected"] is False


# ─── POST /initiate ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_initiate_stores_state_and_returns_authorize_url(mcp_oauth_client):
    redis = AsyncMock()
    redis.set = AsyncMock()
    cache = SimpleNamespace(enabled=True, client=redis)

    with (
        patch(
            "src.server.app.mcp_oauth.setup.agent_config",
            _cfg_with(_oauth_server("trading")),
        ),
        patch(
            "src.utils.cache.redis_cache.get_cache_client", return_value=cache
        ),
        patch(
            "src.server.app.mcp_oauth.build_authorize_url",
            new=AsyncMock(return_value="https://auth/authorize?x=y"),
        ),
    ):
        resp = await mcp_oauth_client.post("/api/v1/oauth/mcp/trading/initiate")

    assert resp.status_code == 200
    assert resp.json() == {"authorize_url": "https://auth/authorize?x=y"}

    # State was persisted with user_id + verifier + server
    redis.set.assert_awaited_once()
    key, value = redis.set.await_args.args
    assert key.startswith("oauth:mcp:state:")
    payload = json.loads(value)
    assert payload["user_id"] == "test-user-123"
    assert payload["server"] == "trading"
    assert len(payload["verifier"]) > 30
    # TTL is passed
    assert redis.set.await_args.kwargs.get("ex") == 600


@pytest.mark.asyncio
async def test_initiate_unknown_server_is_404(mcp_oauth_client):
    with patch(
        "src.server.app.mcp_oauth.setup.agent_config",
        _cfg_with(_oauth_server("other")),
    ):
        resp = await mcp_oauth_client.post("/api/v1/oauth/mcp/trading/initiate")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_initiate_rejects_non_oauth_server(mcp_oauth_client):
    """A server without an `oauth` block is not exposed via this router."""
    with patch(
        "src.server.app.mcp_oauth.setup.agent_config",
        _cfg_with(MCPServerConfig(name="plain", transport="stdio")),
    ):
        resp = await mcp_oauth_client.post("/api/v1/oauth/mcp/plain/initiate")
    assert resp.status_code == 404


# ─── GET /callback ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_callback_unknown_state_is_400(mcp_oauth_client):
    redis = AsyncMock()
    redis.get = AsyncMock(return_value=None)
    cache = SimpleNamespace(enabled=True, client=redis)

    with patch("src.utils.cache.redis_cache.get_cache_client", return_value=cache):
        resp = await mcp_oauth_client.get(
            "/api/v1/oauth/mcp/callback",
            params={"code": "c", "state": "bogus"},
        )
    assert resp.status_code == 400
    assert "expired" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_callback_happy_path_redirects_to_frontend(mcp_oauth_client):
    redis = AsyncMock()
    redis.get = AsyncMock(
        return_value=json.dumps(
            {"user_id": "test-user-123", "verifier": "v-123", "server": "trading"}
        )
    )
    redis.delete = AsyncMock()
    cache = SimpleNamespace(enabled=True, client=redis)

    with (
        patch(
            "src.server.app.mcp_oauth.setup.agent_config",
            _cfg_with(_oauth_server("trading")),
        ),
        patch("src.utils.cache.redis_cache.get_cache_client", return_value=cache),
        patch(
            "src.server.app.mcp_oauth.exchange_code",
            new=AsyncMock(return_value={
                "access_token": "at",
                "refresh_token": "rt",
                "expires_in": 3600,
            }),
        ),
        patch("src.server.app.mcp_oauth.upsert_oauth_tokens", new=AsyncMock()) as upsert,
        patch(
            "src.server.app.mcp_oauth.invalidate_oauth_active_cache", new=AsyncMock()
        ),
    ):
        resp = await mcp_oauth_client.get(
            "/api/v1/oauth/mcp/callback",
            params={"code": "c", "state": "s"},
            follow_redirects=False,
        )

    assert resp.status_code == 303
    assert "status=connected" in resp.headers["location"]
    assert "server=trading" in resp.headers["location"]
    # State entry deleted (single-use)
    redis.delete.assert_awaited_once()
    # Tokens upserted under provider "mcp:trading"
    assert upsert.await_args.kwargs["provider"] == "mcp:trading"
    assert upsert.await_args.kwargs["access_token"] == "at"


@pytest.mark.asyncio
async def test_callback_provider_error_redirects_with_error(mcp_oauth_client):
    resp = await mcp_oauth_client.get(
        "/api/v1/oauth/mcp/callback",
        params={"error": "access_denied"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert "status=error" in resp.headers["location"]
    assert "error=access_denied" in resp.headers["location"]


# ─── GET /status, DELETE ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_status_unknown_server_is_404(mcp_oauth_client):
    with patch(
        "src.server.app.mcp_oauth.setup.agent_config",
        _cfg_with(_oauth_server("other")),
    ):
        resp = await mcp_oauth_client.get("/api/v1/oauth/mcp/trading/status")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_disconnect_revokes_and_deletes(mcp_oauth_client):
    with (
        patch(
            "src.server.app.mcp_oauth.setup.agent_config",
            _cfg_with(_oauth_server("trading")),
        ),
        patch(
            "src.server.app.mcp_oauth.get_oauth_tokens",
            new=AsyncMock(return_value={"refresh_token": "rt"}),
        ),
        patch("src.server.app.mcp_oauth.revoke_refresh_token", new=AsyncMock()) as rev,
        patch("src.server.app.mcp_oauth.delete_oauth_tokens", new=AsyncMock()) as dele,
        patch(
            "src.server.app.mcp_oauth.invalidate_oauth_active_cache", new=AsyncMock()
        ),
    ):
        resp = await mcp_oauth_client.delete("/api/v1/oauth/mcp/trading")
    assert resp.status_code == 200
    assert resp.json() == {"success": True}
    rev.assert_awaited_once()
    dele.assert_awaited_once_with("test-user-123", "mcp:trading")
