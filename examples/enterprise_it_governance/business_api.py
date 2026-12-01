"""Small in-process REST API representing existing enterprise IT systems."""

from __future__ import annotations

import hmac
import os
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

DEMO_INTERNAL_API_KEY = os.getenv("IT_INTERNAL_API_KEY", "local-demo-internal-key")


class CreateTicketRequest(BaseModel):
    requester_id: str
    title: str = Field(min_length=4, max_length=120)
    description: str = Field(min_length=10, max_length=1000)


class DemoBusinessStore:
    """In-memory data behind the mock asset and ticket REST endpoints."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.assets = [
            {
                "asset_id": "ASSET-1001",
                "owner_id": "alice",
                "kind": "laptop",
                "model": "ThinkPad T14",
            },
            {
                "asset_id": "ASSET-1002",
                "owner_id": "bob",
                "kind": "monitor",
                "model": "Dell P2422H",
            },
            {
                "asset_id": "ASSET-1003",
                "owner_id": "lin",
                "kind": "laptop",
                "model": "MacBook Pro",
            },
        ]
        self.tickets = [
            {
                "ticket_id": "IT-1001",
                "requester_id": "alice",
                "title": "VPN access fails",
                "description": "The company VPN disconnects after login.",
                "status": "open",
                "created_at": "2026-11-20T09:30:00+00:00",
                "updated_at": "2026-11-20T09:30:00+00:00",
            },
            {
                "ticket_id": "IT-1002",
                "requester_id": "bob",
                "title": "Monitor flickers",
                "description": "The external display flickers during normal use.",
                "status": "in_progress",
                "created_at": "2026-11-21T11:00:00+00:00",
                "updated_at": "2026-11-22T08:10:00+00:00",
            },
        ]
        self.next_ticket_number = 1003


def create_business_api(
    store: DemoBusinessStore,
    internal_api_key: str = DEMO_INTERNAL_API_KEY,
) -> FastAPI:
    """Create a mock REST backend protected by an internal service key."""

    api = FastAPI(title="Mock Enterprise IT REST API")

    async def verify_internal_key(
        x_internal_api_key: Annotated[str | None, Header()] = None,
    ) -> None:
        if x_internal_api_key is None or not hmac.compare_digest(
            x_internal_api_key, internal_api_key
        ):
            raise HTTPException(status_code=401, detail="Invalid internal API key")

    @api.get("/health")
    async def health_check(
        _authenticated: None = Depends(verify_internal_key),
    ) -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/assets")
    async def list_assets(
        owner_id: str | None = None,
        _authenticated: None = Depends(verify_internal_key),
    ) -> list[dict[str, str]]:
        items = store.assets
        if owner_id is not None:
            items = [asset for asset in items if asset["owner_id"] == owner_id]
        return [asset.copy() for asset in items]

    @api.post("/tickets", status_code=201)
    async def create_ticket(
        request: CreateTicketRequest,
        _authenticated: None = Depends(verify_internal_key),
    ) -> dict[str, str]:
        now = datetime.now(UTC).isoformat()
        ticket = {
            "ticket_id": f"IT-{store.next_ticket_number}",
            "requester_id": request.requester_id,
            "title": request.title,
            "description": request.description,
            "status": "open",
            "created_at": now,
            "updated_at": now,
        }
        store.next_ticket_number += 1
        store.tickets.append(ticket)
        return ticket.copy()

    @api.get("/tickets/{ticket_id}")
    async def get_ticket(
        ticket_id: str,
        requester_id: str | None = None,
        _authenticated: None = Depends(verify_internal_key),
    ) -> dict[str, str]:
        for ticket in store.tickets:
            if ticket["ticket_id"] != ticket_id:
                continue
            if requester_id is not None and ticket["requester_id"] != requester_id:
                break
            return ticket.copy()
        raise HTTPException(status_code=404, detail="Ticket not found")

    return api


demo_store = DemoBusinessStore()
business_api = create_business_api(demo_store)
