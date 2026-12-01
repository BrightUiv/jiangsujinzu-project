"""Trusted tool catalog with persisted metadata and runtime activation."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastmcp import FastMCP
from fastmcp.server.auth import AuthContext
from fastmcp.tools.base import Tool

from .governance import AuthorizationError, Principal

HealthStatus = Literal["unknown", "healthy", "unhealthy"]
HealthCheck = Callable[[], Awaitable[bool]]


@dataclass(frozen=True)
class ToolAccessPolicy:
    """Optional allow-lists; populated categories are combined with AND logic."""

    roles: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    departments: tuple[str, ...] = ()
    applications: tuple[str, ...] = ()

    def allows(self, principal: Principal) -> bool:
        return (
            (not self.roles or bool(set(self.roles) & principal.roles))
            and (not self.users or principal.user_id in self.users)
            and (not self.departments or principal.department in self.departments)
            and (not self.applications or principal.application_id in self.applications)
        )


@dataclass(frozen=True)
class ToolMetadata:
    name: str
    description: str
    parameters: dict[str, Any]
    version: str
    system: str
    owner: str
    allowed_roles: tuple[str, ...]
    allowed_users: tuple[str, ...]
    allowed_departments: tuple[str, ...]
    allowed_applications: tuple[str, ...]
    enabled: bool
    health_status: HealthStatus
    health_checked_at: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable metadata for catalog clients."""
        return asdict(self)


@dataclass(frozen=True)
class _RegisteredTool:
    tool: Tool
    system: str
    owner: str
    policy: ToolAccessPolicy
    health_check: HealthCheck


def access_check(policy: ToolAccessPolicy):
    """Build a FastMCP authorization check from enterprise identity claims."""

    def check(context: AuthContext) -> bool:
        if context.token is None:
            return False

        claims = context.token.claims
        roles_claim = claims.get("roles", [])
        if isinstance(roles_claim, str):
            roles = {roles_claim}
        elif isinstance(roles_claim, list) and all(
            isinstance(role, str) for role in roles_claim
        ):
            roles = set(roles_claim)
        else:
            roles = set()

        role_claim = claims.get("role")
        if isinstance(role_claim, str):
            roles.add(role_claim)

        user_id = claims.get("sub")
        department = claims.get("department")
        application_id = claims.get("application_id", context.token.client_id)
        if (
            not isinstance(user_id, str)
            or not isinstance(department, str)
            or not isinstance(application_id, str)
        ):
            return False

        principal = Principal(
            user_id=user_id,
            role=role_claim if isinstance(role_claim, str) else "employee",
            roles=frozenset(roles),
            department=department,
            application_id=application_id,
        )
        return policy.allows(principal)

    return check


class ToolRegistry:
    """Catalog trusted Python handlers and expose enabled ones through FastMCP.

    The SQLite database stores descriptive metadata and the enabled flag only.
    Executable handlers are supplied by trusted application code at startup;
    neither database content nor user input is imported or evaluated.
    """

    def __init__(self, runtime: FastMCP, path: str | Path) -> None:
        self.runtime = runtime
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS tool_registry (
                name TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                parameters TEXT NOT NULL,
                version TEXT NOT NULL,
                system TEXT NOT NULL,
                owner TEXT NOT NULL,
                allowed_roles TEXT NOT NULL,
                allowed_users TEXT NOT NULL,
                allowed_departments TEXT NOT NULL,
                allowed_applications TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                health_status TEXT NOT NULL DEFAULT 'unknown',
                health_checked_at TEXT
            )
            """
        )
        self._connection.commit()
        self._definitions: dict[str, _RegisteredTool] = {}
        self._loaded: set[str] = set()

    def register(
        self,
        tool: Tool,
        *,
        system: str,
        owner: str,
        policy: ToolAccessPolicy,
        health_check: HealthCheck,
        enabled: bool = True,
    ) -> ToolMetadata:
        """Register trusted code and synchronize its persisted active state."""
        if tool.name in self._definitions:
            raise ValueError(f"Tool {tool.name!r} is already registered.")

        tool.auth = access_check(policy)
        definition = _RegisteredTool(
            tool=tool,
            system=system,
            owner=owner,
            policy=policy,
            health_check=health_check,
        )
        with self._lock:
            row = self._connection.execute(
                "SELECT enabled FROM tool_registry WHERE name = ?", (tool.name,)
            ).fetchone()
            effective_enabled = bool(row["enabled"]) if row is not None else enabled
            self._connection.execute(
                """
                INSERT INTO tool_registry (
                    name, description, parameters, version, system, owner,
                    allowed_roles, allowed_users, allowed_departments,
                    allowed_applications, enabled
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    description = excluded.description,
                    parameters = excluded.parameters,
                    version = excluded.version,
                    system = excluded.system,
                    owner = excluded.owner,
                    allowed_roles = excluded.allowed_roles,
                    allowed_users = excluded.allowed_users,
                    allowed_departments = excluded.allowed_departments,
                    allowed_applications = excluded.allowed_applications
                """,
                (
                    tool.name,
                    tool.description or "",
                    json.dumps(tool.parameters, ensure_ascii=False),
                    str(tool.version or "1.0.0"),
                    system,
                    owner,
                    json.dumps(policy.roles),
                    json.dumps(policy.users),
                    json.dumps(policy.departments),
                    json.dumps(policy.applications),
                    int(effective_enabled),
                ),
            )
            self._connection.commit()
            self._definitions[tool.name] = definition
            if effective_enabled:
                self.runtime.add_tool(tool)
                self._loaded.add(tool.name)
            return self._metadata_locked(tool.name)

    def search(
        self,
        principal: Principal,
        query: str = "",
        *,
        system: str | None = None,
        include_disabled: bool = False,
    ) -> list[dict[str, Any]]:
        """Search tools visible to the caller by name, description, system, or owner."""
        if include_disabled and not principal.has_role("tool_admin"):
            raise AuthorizationError(
                "Only tool administrators can list disabled tools."
            )

        needle = query.casefold().strip()
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM tool_registry ORDER BY name"
            ).fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                metadata = self._metadata_from_row(row)
                definition = self._definitions.get(metadata.name)
                if definition is None or not definition.policy.allows(principal):
                    continue
                if not include_disabled and not metadata.enabled:
                    continue
                if (
                    system is not None
                    and metadata.system.casefold() != system.casefold()
                ):
                    continue
                haystack = " ".join(
                    (
                        metadata.name,
                        metadata.description,
                        metadata.system,
                        metadata.owner,
                    )
                ).casefold()
                if needle and needle not in haystack:
                    continue
                results.append(metadata.to_dict())
            return results

    async def set_enabled(
        self,
        name: str,
        enabled: bool,
        principal: Principal,
    ) -> dict[str, Any]:
        """Load or unload a registered handler at runtime; admins only."""
        if not principal.has_role("tool_admin"):
            raise AuthorizationError("Only tool administrators can change tool status.")

        with self._lock:
            definition = self._definitions.get(name)
            if definition is None:
                raise KeyError(f"Tool {name!r} is not registered in this service.")
            current = self._metadata_locked(name)
            if current.enabled == enabled:
                return current.to_dict()

            if enabled:
                self.runtime.add_tool(definition.tool)
                self._loaded.add(name)
            elif name in self._loaded:
                self.runtime.local_provider.remove_tool(name)
                self._loaded.remove(name)

            self._connection.execute(
                "UPDATE tool_registry SET enabled = ? WHERE name = ?",
                (int(enabled), name),
            )
            self._connection.commit()
            updated = self._metadata_locked(name).to_dict()

        await self.runtime.notify_tools_changed()
        return updated

    async def check_health(self, name: str) -> dict[str, Any]:
        """Run a registered dependency check and persist its health result."""
        with self._lock:
            definition = self._definitions.get(name)
            if definition is None:
                raise KeyError(f"Tool {name!r} is not registered in this service.")

        try:
            healthy = await definition.health_check()
        except Exception:
            healthy = False
        status: HealthStatus = "healthy" if healthy else "unhealthy"
        checked_at = datetime.now(UTC).isoformat()
        with self._lock:
            self._connection.execute(
                """
                UPDATE tool_registry
                SET health_status = ?, health_checked_at = ?
                WHERE name = ?
                """,
                (status, checked_at, name),
            )
            self._connection.commit()
            return self._metadata_locked(name).to_dict()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def _metadata_locked(self, name: str) -> ToolMetadata:
        row = self._connection.execute(
            "SELECT * FROM tool_registry WHERE name = ?", (name,)
        ).fetchone()
        if row is None:
            raise KeyError(f"Tool {name!r} is not registered in this service.")
        return self._metadata_from_row(row)

    @staticmethod
    def _metadata_from_row(row: sqlite3.Row) -> ToolMetadata:
        return ToolMetadata(
            name=row["name"],
            description=row["description"],
            parameters=json.loads(row["parameters"]),
            version=row["version"],
            system=row["system"],
            owner=row["owner"],
            allowed_roles=tuple(json.loads(row["allowed_roles"])),
            allowed_users=tuple(json.loads(row["allowed_users"])),
            allowed_departments=tuple(json.loads(row["allowed_departments"])),
            allowed_applications=tuple(json.loads(row["allowed_applications"])),
            enabled=bool(row["enabled"]),
            health_status=row["health_status"],
            health_checked_at=row["health_checked_at"],
        )
