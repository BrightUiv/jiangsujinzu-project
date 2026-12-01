"""Tests for access policy, audit behavior, and REST adapter calls."""

from __future__ import annotations

import pytest

from examples.enterprise_it_governance.business_api import (
    DemoBusinessStore,
    create_business_api,
)
from examples.enterprise_it_governance.governance import (
    AuditLog,
    AuthorizationError,
    BusinessApiClient,
    GovernanceService,
    Principal,
)


class FakeBusinessApi:
    def __init__(self) -> None:
        self.assets = [
            {"asset_id": "ASSET-1", "owner_id": "alice", "kind": "laptop"},
            {"asset_id": "ASSET-2", "owner_id": "bob", "kind": "monitor"},
        ]
        self.tickets = [
            {
                "ticket_id": "IT-1",
                "requester_id": "alice",
                "title": "VPN",
                "status": "open",
                "updated_at": "2026-11-26T00:00:00+00:00",
            },
            {
                "ticket_id": "IT-2",
                "requester_id": "bob",
                "title": "Display",
                "status": "open",
                "updated_at": "2026-11-26T00:00:00+00:00",
            },
        ]

    async def health_check(self) -> bool:
        return True

    async def list_assets(self, owner_id: str | None) -> list[dict[str, str]]:
        if owner_id is None:
            return self.assets.copy()
        return [asset for asset in self.assets if asset["owner_id"] == owner_id]

    async def create_ticket(
        self,
        *,
        requester_id: str,
        title: str,
        description: str,
    ) -> dict[str, str]:
        ticket = {
            "ticket_id": "IT-3",
            "requester_id": requester_id,
            "title": title,
            "description": description,
            "status": "open",
            "updated_at": "2026-11-26T00:00:00+00:00",
        }
        self.tickets.append(ticket)
        return ticket

    async def get_ticket(
        self,
        ticket_id: str,
        requester_id: str | None,
    ) -> dict[str, str] | None:
        for ticket in self.tickets:
            if ticket["ticket_id"] == ticket_id and (
                requester_id is None or ticket["requester_id"] == requester_id
            ):
                return ticket
        return None


@pytest.fixture
def service(tmp_path):
    audit = AuditLog(tmp_path / "audit.sqlite3")
    result = GovernanceService(FakeBusinessApi(), audit)
    yield result
    audit.close()


@pytest.mark.asyncio
async def test_employee_can_only_list_own_assets_and_denial_is_audited(service):
    alice = Principal(user_id="alice", role="employee")

    assets = await service.list_assets(alice)
    assert assets
    assert {asset["owner_id"] for asset in assets} == {"alice"}

    with pytest.raises(AuthorizationError, match="own assets"):
        await service.list_assets(alice, owner_id="bob")

    events = service.audit.list_recent()
    assert events[0]["tool_name"] == "list_assets"
    assert events[0]["decision"] == "deny"
    assert events[0]["outcome"] == "denied"
    assert events[1]["decision"] == "allow"
    assert events[1]["outcome"] == "success"


@pytest.mark.asyncio
async def test_support_can_query_all_assets(service):
    support = Principal(user_id="lin", role="it_support")

    assets = await service.list_assets(support)

    assert {asset["owner_id"] for asset in assets} == {"alice", "bob"}


@pytest.mark.asyncio
async def test_employee_cannot_read_another_users_ticket(service):
    alice = Principal(user_id="alice", role="employee")

    with pytest.raises(AuthorizationError, match="not found or access denied"):
        await service.get_ticket_status(alice, "IT-2")

    ticket = await service.get_ticket_status(alice, "IT-1")
    assert ticket["status"] == "open"
    assert "description" not in ticket


@pytest.mark.asyncio
async def test_created_ticket_uses_authenticated_principal(service):
    alice = Principal(
        user_id="alice",
        role="employee",
        department="Finance",
        application_id="finance-assistant",
    )

    ticket = await service.create_ticket(
        alice,
        title="Laptop battery issue",
        description="The laptop battery drains unusually quickly.",
    )

    assert ticket["requester_id"] == "alice"
    assert service.audit.list_recent()[0]["resource_id"] == ticket["ticket_id"]
    event = service.audit.list_recent()[0]
    assert event["department"] == "Finance"
    assert event["application_id"] == "finance-assistant"
    assert event["roles"] == ["employee"]


@pytest.mark.asyncio
async def test_rest_adapter_calls_internal_api_over_http():
    store = DemoBusinessStore()
    api = create_business_api(store, internal_api_key="test-internal-key")
    client = BusinessApiClient(api_app=api, internal_api_key="test-internal-key")

    assets = await client.list_assets("alice")
    ticket = await client.create_ticket(
        requester_id="alice",
        title="Keyboard issue",
        description="Several keys on the keyboard are not responding.",
    )
    fetched_ticket = await client.get_ticket(ticket["ticket_id"], "alice")
    is_healthy = await client.health_check()

    assert len(assets) == 1
    assert assets[0]["owner_id"] == "alice"
    assert fetched_ticket is not None
    assert fetched_ticket["requester_id"] == "alice"
    assert is_healthy is True


@pytest.mark.asyncio
async def test_demo_token_contains_enterprise_identity_context():
    from examples.enterprise_it_governance.auth import DemoTokenVerifier

    token = await DemoTokenVerifier().verify_token("support-lin")

    assert token is not None
    assert token.claims["sub"] == "lin"
    assert token.claims["roles"] == ["it_support", "tool_admin"]
    assert token.claims["department"] == "IT"
    assert token.claims["application_id"] == "it-admin-console"


@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_mcp_auth_tool_discovery_and_denial_audit(monkeypatch, tmp_path):
    monkeypatch.setenv("IT_AUDIT_DB_PATH", str(tmp_path / "server-audit.sqlite3"))
    from examples.enterprise_it_governance import server
    from fastmcp.utilities.tests import asgi_server

    try:
        async with asgi_server(server.mcp, transport="streamable-http") as http_server:
            async with http_server.client(auth="employee-alice") as client:
                tools = await client.list_tools()
                assert {
                    "list_assets",
                    "create_it_ticket",
                    "get_ticket_status",
                    "search_registered_tools",
                } <= {tool.name for tool in tools}
                assert "list_recent_audit_events" not in {tool.name for tool in tools}

                catalog = await client.call_tool(
                    "search_registered_tools", {"query": "assets"}
                )
                assert "list_assets" in {item["name"] for item in catalog.data}
                assert "list_recent_audit_events" not in {
                    item["name"] for item in catalog.data
                }

                result = await client.call_tool("list_assets", {})
                assert {asset["owner_id"] for asset in result.data} == {"alice"}

                from fastmcp.exceptions import ToolError

                with pytest.raises(ToolError, match="only query their own assets"):
                    await client.call_tool("list_assets", {"owner_id": "bob"})

        event = server.audit_log.list_recent()[0]
        assert event["actor_id"] == "alice"
        assert event["decision"] == "deny"
        assert event["outcome"] == "denied"
    finally:
        server.audit_log.close()
