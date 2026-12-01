"""Tests for tool discovery, runtime loading, policy checks, and health state."""

from __future__ import annotations

import pytest

from examples.enterprise_it_governance.auth import DemoTokenVerifier
from examples.enterprise_it_governance.governance import (
    AuthorizationError,
    Principal,
)
from examples.enterprise_it_governance.registry import (
    ToolAccessPolicy,
    ToolRegistry,
)
from fastmcp import FastMCP
from fastmcp.tools.base import Tool
from fastmcp.utilities.tests import asgi_server


def _echo(value: str) -> str:
    """Return a value for registry activation tests."""
    return value


async def _healthy() -> bool:
    return True


def _tool() -> Tool:
    return Tool.from_function(
        _echo,
        name="echo_asset_query",
        description="Search the asset management system.",
        version="2.1.0",
    )


def _register(registry: ToolRegistry, *, health_check=_healthy) -> dict:
    metadata = registry.register(
        _tool(),
        system="Asset Service",
        owner="IT Platform Team",
        policy=ToolAccessPolicy(
            roles=("employee",),
            departments=("Finance",),
            applications=("finance-assistant",),
        ),
        health_check=health_check,
    )
    return metadata.to_dict()


def test_search_returns_metadata_and_applies_identity_policy(tmp_path):
    runtime = FastMCP("registry-search-test")
    registry = ToolRegistry(runtime, tmp_path / "registry.sqlite3")
    try:
        metadata = _register(registry)
        alice = Principal(
            user_id="alice",
            role="employee",
            department="Finance",
            application_id="finance-assistant",
        )
        bob = Principal(
            user_id="bob",
            role="employee",
            department="Engineering",
            application_id="it-assistant",
        )

        results = registry.search(alice, "asset", system="Asset Service")

        assert results == [metadata]
        assert results[0]["version"] == "2.1.0"
        assert results[0]["parameters"]["properties"]["value"]["type"] == "string"
        assert results[0]["owner"] == "IT Platform Team"
        assert registry.search(bob) == []
    finally:
        registry.close()


@pytest.mark.asyncio
async def test_enabled_state_loads_and_unloads_runtime_tool_and_persists(tmp_path):
    registry_path = tmp_path / "registry.sqlite3"
    runtime = FastMCP("registry-runtime-test", auth=DemoTokenVerifier())
    registry = ToolRegistry(runtime, registry_path)
    _register(registry)
    admin = Principal(
        user_id="lin",
        role="it_support",
        roles=frozenset({"it_support", "tool_admin"}),
        department="IT",
        application_id="it-admin-console",
    )
    employee = Principal(
        user_id="alice",
        role="employee",
        department="Finance",
        application_id="finance-assistant",
    )

    with pytest.raises(AuthorizationError, match="tool administrators"):
        await registry.set_enabled("echo_asset_query", False, employee)

    async with asgi_server(runtime, transport="streamable-http") as http_server:
        async with http_server.client(auth="employee-alice") as client:
            assert "echo_asset_query" in {
                tool.name for tool in await client.list_tools()
            }
            result = await client.call_tool("echo_asset_query", {"value": "laptop"})
            assert result.data == "laptop"

            await registry.set_enabled("echo_asset_query", False, admin)
            assert "echo_asset_query" not in {
                tool.name for tool in await client.list_tools()
            }

            await registry.set_enabled("echo_asset_query", True, admin)
            assert "echo_asset_query" in {
                tool.name for tool in await client.list_tools()
            }

        async with http_server.client(auth="employee-bob") as client:
            assert "echo_asset_query" not in {
                tool.name for tool in await client.list_tools()
            }

        await registry.set_enabled("echo_asset_query", False, admin)

    registry.close()

    restarted_runtime = FastMCP("registry-restart-test")
    restarted_registry = ToolRegistry(restarted_runtime, registry_path)
    try:
        metadata = _register(restarted_registry)
        assert metadata["enabled"] is False
        assert await restarted_runtime.list_tools() == []
    finally:
        restarted_registry.close()


@pytest.mark.asyncio
async def test_health_check_persists_healthy_and_unhealthy_status(tmp_path):
    runtime = FastMCP("registry-health-test")
    registry = ToolRegistry(runtime, tmp_path / "registry.sqlite3")
    dependency_healthy = True

    async def check_dependency() -> bool:
        return dependency_healthy

    try:
        _register(registry, health_check=check_dependency)
        healthy = await registry.check_health("echo_asset_query")
        assert healthy["health_status"] == "healthy"
        assert healthy["health_checked_at"] is not None

        dependency_healthy = False
        unhealthy = await registry.check_health("echo_asset_query")
        assert unhealthy["health_status"] == "unhealthy"
    finally:
        registry.close()
