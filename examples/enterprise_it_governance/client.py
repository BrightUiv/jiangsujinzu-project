"""Small command-line MCP client for trying the demo tools."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from fastmcp import Client
from fastmcp.client.auth import BearerAuth
from fastmcp.exceptions import ToolError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Call the IT governance MCP demo.")
    parser.add_argument("token", help="Demo bearer token, such as employee-alice.")
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000/mcp",
        help="MCP Streamable HTTP endpoint.",
    )
    parser.add_argument(
        "--tool",
        choices=[
            "list_assets",
            "create_it_ticket",
            "get_ticket_status",
            "list_recent_audit_events",
            "search_registered_tools",
            "set_registered_tool_status",
            "check_registered_tool_health",
        ],
        help="Tool to call. Without this option, print the discovered tool catalog.",
    )
    parser.add_argument("--owner-id")
    parser.add_argument("--title")
    parser.add_argument("--description")
    parser.add_argument("--ticket-id")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--query", default="", help="Catalog search text.")
    parser.add_argument("--system", help="Filter catalog results by business system.")
    parser.add_argument("--include-disabled", action="store_true")
    parser.add_argument("--tool-name", help="Registered tool to manage or check.")
    status_group = parser.add_mutually_exclusive_group()
    status_group.add_argument(
        "--enabled",
        action="store_const",
        const=True,
        dest="enabled",
        help="Enable the named registered tool.",
    )
    status_group.add_argument(
        "--disabled",
        action="store_const",
        const=False,
        dest="enabled",
        help="Disable the named registered tool.",
    )
    parser.set_defaults(enabled=None)
    return parser


async def run(args: argparse.Namespace) -> int:
    async with Client(args.url, auth=BearerAuth(args.token)) as client:
        tools = await client.list_tools()
        print("Discovered tools:")
        for tool in tools:
            print(f"- {tool.name}: {tool.description}")

        if args.tool is None:
            return 0

        arguments: dict[str, Any] = {}
        if args.tool == "list_assets" and args.owner_id is not None:
            arguments["owner_id"] = args.owner_id
        elif args.tool == "create_it_ticket":
            if not args.title or not args.description:
                raise ValueError(
                    "--title and --description are required for ticket creation."
                )
            arguments.update(title=args.title, description=args.description)
        elif args.tool == "get_ticket_status":
            if not args.ticket_id:
                raise ValueError("--ticket-id is required to query a ticket.")
            arguments["ticket_id"] = args.ticket_id
        elif args.tool == "list_recent_audit_events":
            arguments["limit"] = args.limit
        elif args.tool == "search_registered_tools":
            arguments.update(
                query=args.query,
                include_disabled=args.include_disabled,
            )
            if args.system is not None:
                arguments["system"] = args.system
        elif args.tool == "set_registered_tool_status":
            if not args.tool_name or args.enabled is None:
                raise ValueError(
                    "--tool-name and either --enabled or --disabled are required."
                )
            arguments.update(tool_name=args.tool_name, enabled=args.enabled)
        elif args.tool == "check_registered_tool_health":
            if not args.tool_name:
                raise ValueError("--tool-name is required for a health check.")
            arguments["tool_name"] = args.tool_name

        try:
            result = await client.call_tool(args.tool, arguments)
        except ToolError as exc:
            print(f"Tool call failed: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(result.data, ensure_ascii=False, indent=2, default=str))
        return 0


def main() -> int:
    args = build_parser().parse_args()
    try:
        return asyncio.run(run(args))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
