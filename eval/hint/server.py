"""Read-only MCP server for the note study: six tools, one per kind of record.

It returns whole lists, like a server with no paging. The lists exist only in
this process's memory. No tool mentions length, paging or truncation.
"""

from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from workspace import KINDS, build, build_practice

DOCS = {**build()[0], **build_practice()[0]}
server = MCPServer("records")


def _add(kind) -> None:
    def get(list_id: Annotated[str, Field(description=f"ID, e.g. {kind.list_prefix}-0000.")]) -> str:
        text = DOCS.get((kind.tool, list_id.strip().upper()))
        if text is None:
            raise ToolError(f"no {kind.listing} {list_id}")
        return text

    server.tool(name=kind.tool, annotations=ToolAnnotations(read_only_hint=True),
                description=f"Get the {kind.noun}s in a {kind.listing}, one per line.")(get)


for _kind in KINDS:
    _add(_kind)

if __name__ == "__main__":
    server.run()
