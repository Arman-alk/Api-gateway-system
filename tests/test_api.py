"""FastAPI integration tests: /v1/quote, /health, /ready, admin endpoints."""


import pytest
from httpx import ASGITransport, AsyncClient


@pytest.mark.asyncio
class TestHealthEndpoints:
    """Test /health and /ready without any auth dependency."""

    async def test_health_returns_200(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
        assert "timestamp" in data

    async def test_ready_endpoint_exists(self) -> None:
        from quotaguard.main import app

        # /ready may return 200 degraded without live Redis/DB — that is expected behavior
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/ready")
        # Either 200 (ready) or 200 (degraded) — endpoint must exist
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "database" in data
        assert "redis" in data


@pytest.mark.asyncio
class TestQuoteEndpointAuth:
    """Test authentication enforcement on GET /v1/quote."""

    async def test_missing_api_key_returns_401(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/v1/quote")
        assert response.status_code == 401

    async def test_invalid_api_key_returns_401(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/v1/quote", headers={"X-API-Key": "not_a_real_key"})
        assert response.status_code == 401


@pytest.mark.asyncio
class TestAdminAuth:
    """Test admin JWT authentication on protected admin endpoints."""

    async def test_admin_endpoint_without_token_returns_401(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/admin/organizations")
        assert response.status_code == 401

    async def test_admin_endpoint_with_invalid_token_returns_401(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get(
                "/admin/organizations",
                headers={"Authorization": "Bearer invalid.token.here"},
            )
        assert response.status_code == 401

    async def test_security_headers_present(self) -> None:
        from quotaguard.main import app

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/health")
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert "X-Request-ID" in response.headers
