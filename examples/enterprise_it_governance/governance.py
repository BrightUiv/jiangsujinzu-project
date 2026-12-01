"""Business API adapter, access policies, and SQLite invocation audit."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Any, Protocol, TypeVar

import httpx
from fastapi import FastAPI

from .business_api import business_api

T = TypeVar("T")


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str
    roles: frozenset[str] = frozenset()
    department: str = "unknown"
    application_id: str = "unknown"

    def __post_init__(self) -> None:
        if not self.roles:
            object.__setattr__(self, "roles", frozenset({self.role}))
        elif self.role not in self.roles:
            object.__setattr__(self, "roles", self.roles | {self.role})

    def has_role(self, role: str) -> bool:
        return role in self.roles


class BusinessApi(Protocol):
    async def health_check(self) -> bool: ...

    async def list_assets(self, owner_id: str | None) -> list[dict[str, Any]]: ...

    async def create_ticket(
        self,
        *,
        requester_id: str,
        title: str,
        description: str,
    ) -> dict[str, Any]: ...

    async def get_ticket(
        self,
        ticket_id: str,
        requester_id: str | None,
    ) -> dict[str, Any] | None: ...


class AuthorizationError(PermissionError):
    """The authenticated principal is not allowed to access the requested data."""


class AuditLog:
    """Append-only SQLite log that intentionally omits ticket descriptions and tokens."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS tool_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id TEXT NOT NULL,
                role TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                resource_id TEXT,
                decision TEXT NOT NULL,
                outcome TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                department TEXT NOT NULL DEFAULT 'unknown',
                application_id TEXT NOT NULL DEFAULT 'unknown',
                roles TEXT NOT NULL DEFAULT '[]'
            )
            """
        )
        existing_columns = {
            row["name"]
            for row in self._connection.execute("PRAGMA table_info(tool_audit)")
        }
        for column, definition in (
            ("department", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("application_id", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("roles", "TEXT NOT NULL DEFAULT '[]'"),
        ):
            if column not in existing_columns:
                self._connection.execute(
                    f"ALTER TABLE tool_audit ADD COLUMN {column} {definition}"
                )
        self._connection.commit()

    def record(
        self,
        *,
        actor: Principal,
        tool_name: str,
        resource_id: str | None,
        decision: str,
        outcome: str,
        duration_ms: int,
    ) -> None:
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO tool_audit
                    (actor_id, role, tool_name, resource_id, decision, outcome,
                     duration_ms, created_at, department, application_id, roles)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    actor.user_id,
                    actor.role,
                    tool_name,
                    resource_id,
                    decision,
                    outcome,
                    duration_ms,
                    datetime.now(UTC).isoformat(),
                    actor.department,
                    actor.application_id,
                    json.dumps(sorted(actor.roles)),
                ),
            )
            self._connection.commit()

    def list_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM tool_audit ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        events = [dict(row) for row in rows]
        for event in events:
            event["roles"] = json.loads(event["roles"])
        return events

    def close(self) -> None:
        with self._lock:
            self._connection.close()


class BusinessApiClient:
    """Call the mock REST backend over HTTP semantics using an in-process ASGI transport.

    In a deployment, replace the ASGI transport with a normal network transport and
    point the client at the existing asset/ticket service URL.
    """

    def __init__(
        self,
        api_app: FastAPI = business_api,
        internal_api_key: str | None = None,
    ) -> None:
        self.api_app = api_app
        self.internal_api_key = internal_api_key or os.getenv(
            "IT_INTERNAL_API_KEY", "local-demo-internal-key"
        )

    async def _request(
        self,
        method: str,
        path: str,
        **kwargs: Any,
    ) -> Any:
        transport = httpx.ASGITransport(app=self.api_app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://internal-business-api",
            headers={"X-Internal-Api-Key": self.internal_api_key},
        ) as client:
            response = await client.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()

    async def list_assets(self, owner_id: str | None) -> list[dict[str, Any]]:
        params = {"owner_id": owner_id} if owner_id is not None else None
        return await self._request("GET", "/assets", params=params)

    async def health_check(self) -> bool:
        result = await self._request("GET", "/health")
        return result.get("status") == "ok"

    async def create_ticket(
        self,
        *,
        requester_id: str,
        title: str,
        description: str,
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/tickets",
            json={
                "requester_id": requester_id,
                "title": title,
                "description": description,
            },
        )

    async def get_ticket(
        self,
        ticket_id: str,
        requester_id: str | None,
    ) -> dict[str, Any] | None:
        try:
            params = (
                {"requester_id": requester_id} if requester_id is not None else None
            )
            return await self._request(
                "GET",
                f"/tickets/{ticket_id}",
                params=params,
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise


class GovernanceService:
    def __init__(self, business_api_client: BusinessApi, audit: AuditLog) -> None:
        self.business_api = business_api_client
        self.audit = audit

    async def _run_audited(
        self,
        actor: Principal,
        tool_name: str,
        resource_id: str | None,
        operation: Callable[[], Awaitable[T]],
    ) -> T:
        started_at = perf_counter()
        decision = "allow"
        outcome = "success"
        try:
            result = await operation()
            if resource_id is None and isinstance(result, dict):
                candidate = result.get("ticket_id") or result.get("asset_id")
                if candidate is not None:
                    resource_id = str(candidate)
            return result
        except AuthorizationError:
            decision = "deny"
            outcome = "denied"
            raise
        except Exception:
            outcome = "error"
            raise
        finally:
            self.audit.record(
                actor=actor,
                tool_name=tool_name,
                resource_id=resource_id,
                decision=decision,
                outcome=outcome,
                duration_ms=round((perf_counter() - started_at) * 1000),
            )

    async def list_assets(
        self,
        actor: Principal,
        owner_id: str | None = None,
    ) -> list[dict[str, Any]]:
        async def operation() -> list[dict[str, Any]]:
            if actor.has_role("it_support"):
                return await self.business_api.list_assets(owner_id)
            if actor.has_role("employee"):
                if owner_id is not None and owner_id != actor.user_id:
                    raise AuthorizationError(
                        "Employees may only query their own assets."
                    )
                return await self.business_api.list_assets(actor.user_id)
            raise AuthorizationError("This role cannot query assets.")

        return await self._run_audited(actor, "list_assets", owner_id, operation)

    async def create_ticket(
        self,
        actor: Principal,
        title: str,
        description: str,
    ) -> dict[str, Any]:
        async def operation() -> dict[str, Any]:
            if not (actor.has_role("employee") or actor.has_role("it_support")):
                raise AuthorizationError("This role cannot create IT tickets.")
            return await self.business_api.create_ticket(
                requester_id=actor.user_id,
                title=title,
                description=description,
            )

        return await self._run_audited(actor, "create_it_ticket", None, operation)

    async def get_ticket_status(
        self,
        actor: Principal,
        ticket_id: str,
    ) -> dict[str, Any]:
        async def operation() -> dict[str, Any]:
            if not (actor.has_role("employee") or actor.has_role("it_support")):
                raise AuthorizationError("This role cannot read IT tickets.")
            requester_id = None if actor.has_role("it_support") else actor.user_id
            ticket = await self.business_api.get_ticket(ticket_id, requester_id)
            if ticket is None:
                raise AuthorizationError("Ticket not found or access denied.")
            return {
                "ticket_id": ticket["ticket_id"],
                "title": ticket["title"],
                "status": ticket["status"],
                "updated_at": ticket["updated_at"],
            }

        return await self._run_audited(actor, "get_ticket_status", ticket_id, operation)

    async def list_recent_audit_events(
        self,
        actor: Principal,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        async def operation() -> list[dict[str, Any]]:
            if not (actor.has_role("it_support") or actor.has_role("tool_admin")):
                raise AuthorizationError("Only IT support can read audit events.")
            return self.audit.list_recent(limit)

        return await self._run_audited(
            actor, "list_recent_audit_events", None, operation
        )
