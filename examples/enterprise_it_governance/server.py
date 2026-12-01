"""MCP server exposing governed internal IT service tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken
from fastmcp.server.dependencies import CurrentAccessToken
from fastmcp.tools.base import Tool

from .auth import DemoTokenVerifier
from .business_api import business_api
from .governance import (
    AuditLog,
    AuthorizationError,
    BusinessApiClient,
    GovernanceService,
    Principal,
)
from .registry import ToolAccessPolicy, ToolRegistry, access_check


def principal_from_token(token: AccessToken) -> Principal:
    """Map verified identity claims to the enterprise authorization context."""
    claims = token.claims
    user_id = claims.get("sub")
    raw_roles = claims.get("roles", [])
    if isinstance(raw_roles, str):
        roles = {raw_roles}
    elif isinstance(raw_roles, list) and all(
        isinstance(role, str) for role in raw_roles
    ):
        roles = set(raw_roles)
    else:
        roles = set()

    role_claim = claims.get("role")
    if isinstance(role_claim, str):
        roles.add(role_claim)
    primary_role = role_claim if role_claim in ("employee", "it_support") else None
    if primary_role is None:
        primary_role = next(
            (role for role in ("it_support", "employee") if role in roles), None
        )

    department = claims.get("department", "unknown")
    application_id = claims.get("application_id", token.client_id)
    if (
        not isinstance(user_id, str)
        or primary_role is None
        or not isinstance(department, str)
        or not isinstance(application_id, str)
    ):
        raise ToolError(
            "The access token does not contain a valid enterprise identity."
        )

    return Principal(
        user_id=user_id,
        role=primary_role,
        roles=frozenset(roles),
        department=department,
        application_id=application_id,
    )


audit_path = Path(
    os.getenv(
        "IT_AUDIT_DB_PATH",
        str(Path(__file__).with_name("data") / "audit.sqlite3"),
    )
)
registry_path = Path(os.getenv("IT_TOOL_REGISTRY_DB_PATH", str(audit_path)))
audit_log = AuditLog(audit_path)
business_api_client = BusinessApiClient(api_app=business_api)
governance = GovernanceService(business_api_client, audit_log)

mcp = FastMCP(
    "Enterprise IT Service Governance Demo",
    auth=DemoTokenVerifier(),
)
registry = ToolRegistry(mcp, registry_path)
business_access = ToolAccessPolicy(roles=("employee", "it_support"))


async def list_assets(
    owner_id: str | None = None,
    token: AccessToken = CurrentAccessToken(),
) -> list[dict[str, Any]]:
    """List assets. Employees may access only their own assets; IT support may query any owner."""
    try:
        return await governance.list_assets(principal_from_token(token), owner_id)
    except PermissionError as exc:
        raise ToolError(str(exc)) from exc


async def create_it_ticket(
    title: str,
    description: str,
    token: AccessToken = CurrentAccessToken(),
) -> dict[str, Any]:
    """Create an IT service ticket for the authenticated user."""
    try:
        return await governance.create_ticket(
            principal_from_token(token), title, description
        )
    except PermissionError as exc:
        raise ToolError(str(exc)) from exc


async def get_ticket_status(
    ticket_id: str,
    token: AccessToken = CurrentAccessToken(),
) -> dict[str, Any]:
    """Get a ticket status. Employees may read their own; IT support may read any."""
    try:
        return await governance.get_ticket_status(
            principal_from_token(token), ticket_id
        )
    except PermissionError as exc:
        raise ToolError(str(exc)) from exc


async def list_recent_audit_events(
    limit: int = 20,
    token: AccessToken = CurrentAccessToken(),
) -> list[dict[str, Any]]:
    """List recent tool audit events; restricted to the IT admin application."""
    try:
        return await governance.list_recent_audit_events(
            principal_from_token(token), limit
        )
    except PermissionError as exc:
        raise ToolError(str(exc)) from exc


def _register_business_tool(
    function: Any,
    *,
    name: str,
    description: str,
    system: str,
    owner: str,
    policy: ToolAccessPolicy,
) -> None:
    tool = Tool.from_function(
        function,
        name=name,
        description=description,
        version="1.0.0",
        meta={"enterprise": {"system": system, "owner": owner}},
    )
    registry.register(
        tool,
        system=system,
        owner=owner,
        policy=policy,
        health_check=business_api_client.health_check,
    )


_register_business_tool(
    list_assets,
    name="list_assets",
    description="List enterprise IT assets subject to ownership policy.",
    system="IT Asset Service",
    owner="IT Platform Team",
    policy=business_access,
)
_register_business_tool(
    create_it_ticket,
    name="create_it_ticket",
    description="Create an IT service ticket for the authenticated user.",
    system="IT Service Desk",
    owner="IT Operations",
    policy=business_access,
)
_register_business_tool(
    get_ticket_status,
    name="get_ticket_status",
    description="Read an IT service ticket subject to requester policy.",
    system="IT Service Desk",
    owner="IT Operations",
    policy=business_access,
)
_register_business_tool(
    list_recent_audit_events,
    name="list_recent_audit_events",
    description="List recent governance audit events.",
    system="Tool Governance Platform",
    owner="Security Operations",
    policy=ToolAccessPolicy(
        roles=("it_support",),
        departments=("IT",),
        applications=("it-admin-console",),
    ),
)


@mcp.tool
def search_registered_tools(
    query: str = "",
    system: str | None = None,
    include_disabled: bool = False,
    token: AccessToken = CurrentAccessToken(),
) -> list[dict[str, Any]]:
    """Search the tool catalog by name, description, owner, or business system."""
    try:
        principal = principal_from_token(token)
        return registry.search(
            principal,
            query,
            system=system,
            include_disabled=include_disabled,
        )
    except (AuthorizationError, KeyError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(auth=access_check(ToolAccessPolicy(roles=("tool_admin",))))
async def set_registered_tool_status(
    tool_name: str,
    enabled: bool,
    token: AccessToken = CurrentAccessToken(),
) -> dict[str, Any]:
    """Enable or disable a registered tool at runtime; tool administrators only."""
    try:
        return await registry.set_enabled(
            tool_name,
            enabled,
            principal_from_token(token),
        )
    except (AuthorizationError, KeyError, ValueError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(auth=access_check(ToolAccessPolicy(roles=("tool_admin",))))
async def check_registered_tool_health(
    tool_name: str,
) -> dict[str, Any]:
    """Check the registered tool's business-system dependency; tool administrators only."""
    try:
        return await registry.check_health(tool_name)
    except KeyError as exc:
        raise ToolError(str(exc)) from exc


app = mcp.http_app(
    path="/mcp",
    transport="streamable-http",
    stateless_http=True,
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
