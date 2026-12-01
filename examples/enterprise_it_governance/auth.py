"""Fixed demo identities for local prototyping.

Replace this verifier with the organization's OIDC or JWT provider before deployment.
"""

from typing import Any

from fastmcp.server.auth import AccessToken, TokenVerifier

DEMO_IDENTITIES: dict[str, dict[str, Any]] = {
    "employee-alice": {
        "sub": "alice",
        "role": "employee",
        "roles": ["employee"],
        "department": "Finance",
        "application_id": "finance-assistant",
    },
    "employee-bob": {
        "sub": "bob",
        "role": "employee",
        "roles": ["employee"],
        "department": "Engineering",
        "application_id": "it-assistant",
    },
    "support-lin": {
        "sub": "lin",
        "role": "it_support",
        "roles": ["it_support", "tool_admin"],
        "department": "IT",
        "application_id": "it-admin-console",
    },
}


class DemoTokenVerifier(TokenVerifier):
    """Accept only the sample bearer tokens listed above."""

    async def verify_token(self, token: str) -> AccessToken | None:
        identity = DEMO_IDENTITIES.get(token)
        if identity is None:
            return None

        return AccessToken(
            token=token,
            client_id=identity["application_id"],
            scopes=["it-tools"],
            expires_at=None,
            claims=identity,
        )
