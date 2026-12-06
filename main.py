"""IT Help Desk MCP Server powered by FastMCP. Testing"""

from __future__ import annotations

import os
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from helpdesk_logic import (
    classify_category,
    determine_priority,
    determine_resolution_time,
    triage_ticket,
)

mcp = FastMCP(
    name="IT Help Desk MCP Server",
    instructions=(
        "IT Help Desk triage server providing tools to classify ticket categories, "
        "determine incident priorities (P1-P4), and estimate SLA resolution times."
    ),
)


@mcp.tool(name="determinePriority")
def determine_priority_tool(
    title: Annotated[str, Field(description="Short summary or subject of the IT ticket.")],
    description: Annotated[
        str,
        Field(description="Detailed description of the issue or error message."),
    ] = "",
    affected_users: Annotated[
        int,
        Field(ge=1, description="Estimated number of users impacted by the issue."),
    ] = 1,
    is_vip: Annotated[
        bool,
        Field(description="Whether the requester is a VIP/executive user."),
    ] = False,
) -> dict[str, Any]:
    """Determine the priority level (P1-P4) for an IT help desk ticket."""
    return determine_priority(
        title=title,
        description=description,
        affected_users=affected_users,
        is_vip=is_vip,
    )


@mcp.tool(name="classifyCategory")
def classify_category_tool(
    title: Annotated[str, Field(description="Short summary or subject of the IT ticket.")],
    description: Annotated[
        str,
        Field(description="Detailed description of the issue."),
    ] = "",
) -> dict[str, Any]:
    """Classify an IT help desk ticket into a support category and routing queue."""
    return classify_category(title=title, description=description)


@mcp.tool(name="determineResolutionTime")
def determine_resolution_time_tool(
    priority: Annotated[
        str,
        Field(description="Ticket priority: P1, P2, P3, P4 (or Critical, High, Medium, Low)."),
    ],
    category: Annotated[
        str,
        Field(
            description=(
                "Support category (e.g., Security, Network & Connectivity, "
                "Access & Identity, Hardware, Software & Applications, "
                "Cloud & Infrastructure, or General IT Support)."
            )
        ),
    ] = "General IT Support",
    complexity: Annotated[
        Literal["low", "medium", "high"],
        Field(description="Estimated technical complexity of the issue."),
    ] = "medium",
) -> dict[str, Any]:
    """Estimate first-response target and expected resolution time in hours."""
    return determine_resolution_time(
        priority=priority,
        category=category,
        complexity=complexity,
    )


@mcp.tool(name="triageTicket")
def triage_ticket_tool(
    title: Annotated[str, Field(description="Short summary or subject of the IT ticket.")],
    description: Annotated[
        str,
        Field(description="Detailed description of the issue."),
    ] = "",
    affected_users: Annotated[
        int,
        Field(ge=1, description="Estimated number of users impacted by the issue."),
    ] = 1,
    is_vip: Annotated[
        bool,
        Field(description="Whether the requester is a VIP/executive user."),
    ] = False,
    complexity: Annotated[
        Literal["low", "medium", "high"],
        Field(description="Estimated technical complexity of the issue."),
    ] = "medium",
) -> dict[str, Any]:
    """Run full ticket triage: category classification, priority, and resolution SLA."""
    return triage_ticket(
        title=title,
        description=description,
        affected_users=affected_users,
        is_vip=is_vip,
        complexity=complexity,
    )


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> JSONResponse:
    """Simple health check endpoint for Railway and browser verification."""
    return JSONResponse({"status": "ok", "mcp_endpoint": "/mcp"})


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    mcp.run(
        transport="http",
        host="0.0.0.0",
        port=port,
        stateless_http=True,
    )
