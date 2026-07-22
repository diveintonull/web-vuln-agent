"""MCP Server providing structured Tree-sitter code retrieval tools."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from mcp.server import MCPServer

from web_vuln_agent.analysis.callgraph import CallGraphSlicer, RepositoryIndex


class CodeToolService:
    """Core logic backing the code_server MCP tools."""

    def __init__(self, repo_path: Path) -> None:
        self.repo_path = repo_path.resolve()
        self.index = RepositoryIndex(self.repo_path).build()
        self.slicer = CallGraphSlicer(self.index)

    def refresh(self) -> None:
        """Rebuild repository index (e.g. after applying a patch)."""
        self.index.build()

    def list_routes(self) -> list[dict[str, Any]]:
        """List all discovered HTTP routes sorted by heuristic vulnerability risk."""
        targets = self.slicer.build_candidate_targets()
        return [
            {
                "target_id": t.target_id,
                "method": t.route.method,
                "path": t.route.path,
                "handler": t.route.handler_name,
                "file_path": t.route.file_path,
                "line": t.route.start_line,
                "has_auth": t.has_auth,
                "auth_decorators": t.route.auth_decorators,
                "risk_score": t.risk_score,
                "suspected_vulns": [v.value for v in t.suspected_vuln_types],
                "sinks": [
                    {"category": s.category, "file": s.file_path, "line": s.line}
                    for s in t.sinks
                ],
            }
            for t in targets
        ]

    def get_slice(
        self,
        route_path: str,
        method: str = "GET",
        max_depth: int = 3,
        max_tokens: int = 6000,
    ) -> dict[str, Any]:
        """Return a token-budgeted callgraph slice for a specific HTTP route."""
        method_upper = method.upper()
        route = next(
            (
                r
                for r in self.index.routes
                if r.path == route_path and r.method.upper() == method_upper
            ),
            None,
        )
        if route is None:
            return {"error": f"Route {method_upper} {route_path} not found"}

        call_slice = self.slicer.slice_route(route, max_depth=max_depth, max_tokens=max_tokens)
        return call_slice.model_dump()

    def read_symbol(self, symbol_name: str) -> dict[str, Any]:
        """Read the full source definition of an indexed function or method symbol."""
        matches = self.index.find_symbol(symbol_name)
        if not matches:
            return {"symbol": symbol_name, "matches": [], "error": "Symbol not found"}
        return {
            "symbol": symbol_name,
            "matches": [
                {
                    "qualname": fn.qualname,
                    "file_path": fn.file_path,
                    "start_line": fn.start_line,
                    "end_line": fn.end_line,
                    "decorators": fn.decorators,
                    "source": fn.source,
                }
                for fn in matches
            ],
        }


def create_code_mcp_server(repo_path: Path) -> MCPServer:
    """Create an MCPServer exposing code analysis tools for a target repository."""
    service = CodeToolService(repo_path)
    server = MCPServer(
        name="web-vuln-code-server",
        instructions="Structured Tree-sitter code indexing and call-chain slicing tools.",
    )

    @server.tool()
    def list_routes() -> list[dict[str, Any]]:
        """List discovered HTTP routes ordered by risk score."""
        return service.list_routes()

    @server.tool()
    def get_slice(
        route_path: str,
        method: str = "GET",
        max_depth: int = 3,
        max_tokens: int = 6000,
    ) -> dict[str, Any]:
        """Get a compact Route -> Service -> Sink code slice within a token budget."""
        return service.get_slice(
            route_path=route_path,
            method=method,
            max_depth=max_depth,
            max_tokens=max_tokens,
        )

    @server.tool()
    def read_symbol(symbol_name: str) -> dict[str, Any]:
        """Read full definition of a function or class method by name or file::qualname."""
        return service.read_symbol(symbol_name)

    return server


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    create_code_mcp_server(target).run()
