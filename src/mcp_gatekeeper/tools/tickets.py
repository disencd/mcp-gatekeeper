"""Example tools. Copy this pattern for your own.

* Every tool declares the scopes it needs; the server enforces them before your code runs.
* Inputs are constrained (patterns, bounds, enums) so a model cannot send arbitrary strings.
* Downstream calls go through ``DownstreamClient`` with the *narrowest* scope for that call.
"""

from __future__ import annotations

from typing import Annotated, Literal

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field

from mcp_gatekeeper.downstream import DownstreamClient
from mcp_gatekeeper.server import SecureMCPServer, current_principal

TicketId = Annotated[str, Field(pattern=r"^[A-Z]{2,10}-\d{1,8}$", description="Ticket key, e.g. OPS-123")]


class Ticket(BaseModel):
    model_config = ConfigDict(extra="ignore")  # drop unexpected upstream fields instead of echoing them to the model
    key: str
    summary: str
    status: str


def register(server: SecureMCPServer, downstream: DownstreamClient | None) -> None:
    def api() -> DownstreamClient:
        if downstream is None:
            raise ToolError("tickets API is not configured")
        return downstream

    @server.secure_tool(scopes=["tickets:read"], title="Get ticket")
    async def get_ticket(ticket_id: TicketId) -> Ticket:
        """Fetch a single ticket by key."""
        r = await api().request(current_principal(), "tickets", "GET", f"/tickets/{ticket_id}", scopes={"tickets.read"})
        if r.status_code == 404:
            raise ToolError(f"ticket {ticket_id} not found")
        r.raise_for_status()
        return Ticket.model_validate(r.json())

    @server.secure_tool(scopes=["tickets:read"], title="Search tickets")
    async def search_tickets(
        status: Literal["open", "in_progress", "closed"] = "open",
        limit: Annotated[int, Field(ge=1, le=50)] = 10,
    ) -> list[Ticket]:
        """List tickets by status."""
        r = await api().request(
            current_principal(), "tickets", "GET", "/tickets", scopes={"tickets.read"},
            params={"status": status, "limit": limit},
        )
        r.raise_for_status()
        return [Ticket.model_validate(t) for t in r.json()]

    # A write tool is *opt-in*: it needs its own scope, is marked non-read-only, and the downstream
    # ceiling in config must include "tickets.write" or the token exchange will refuse it.
    # @server.secure_tool(scopes=["tickets:write"], read_only=False, title="Comment on ticket")
    # async def comment_on_ticket(ticket_id: TicketId, body: Annotated[str, Field(max_length=4000)]) -> str: ...
