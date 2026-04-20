"""Tests for src/server/services/mcp_oauth.py — pure-logic surface only.

HTTP-side behavior (discovery, token exchange, refresh) is exercised via the
router tests with httpx mocks.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

from ptc_agent.config.core import MCPOAuthConfig, MCPServerConfig
from src.server.services import mcp_oauth as svc


def test_provider_key_prefix():
    assert svc.provider_key("trading") == "mcp:trading"


def test_redirect_uri_uses_server_base_url():
    # SERVER_BASE_URL default is http://localhost:8000 in dev
    uri = svc.redirect_uri()
    assert uri.endswith("/api/v1/oauth/mcp/callback")
    assert "://" in uri  # absolute URL


class TestPKCE:
    def test_verifier_and_challenge_shape(self):
        verifier, challenge = svc.generate_pkce_pair()
        assert len(verifier) >= 43  # RFC 7636 minimum
        # challenge must be the S256 of the verifier, urlsafe b64 without padding
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        assert challenge == expected
        assert "=" not in challenge

    def test_pairs_are_unique(self):
        v1, _ = svc.generate_pkce_pair()
        v2, _ = svc.generate_pkce_pair()
        assert v1 != v2

    def test_state_is_unguessable(self):
        s1 = svc.generate_state()
        s2 = svc.generate_state()
        assert s1 != s2
        assert len(s1) >= 32


class TestGetClientCredentials:
    def _server(self, id_env: str = "ID", secret_env: str = "SECRET") -> MCPServerConfig:
        return MCPServerConfig(
            name="x",
            transport="http",
            url="https://example/mcp",
            oauth=MCPOAuthConfig(
                client_id_env=id_env, client_secret_env=secret_env, scopes=["s"]
            ),
        )

    def test_raises_when_no_oauth_block(self):
        srv = MCPServerConfig(name="nooauth")
        with pytest.raises(ValueError, match="no oauth configuration"):
            svc.get_client_credentials(srv)

    def test_raises_when_env_missing(self, monkeypatch):
        monkeypatch.delenv("ID", raising=False)
        monkeypatch.delenv("SECRET", raising=False)
        with pytest.raises(ValueError, match="Missing OAuth credentials"):
            svc.get_client_credentials(self._server())

    def test_reads_from_env(self, monkeypatch):
        monkeypatch.setenv("ID", "client-abc")
        monkeypatch.setenv("SECRET", "shh")
        assert svc.get_client_credentials(self._server()) == ("client-abc", "shh")


class TestResourceMetadataUrl:
    def test_derives_from_mcp_url(self):
        url = svc._derive_resource_metadata_url("https://host/mcp")
        assert url == "https://host/.well-known/oauth-protected-resource/mcp"

    def test_nested_path(self):
        url = svc._derive_resource_metadata_url("https://host/api/v2/mcp")
        assert url == "https://host/.well-known/oauth-protected-resource/api/v2/mcp"
