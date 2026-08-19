"""Tree-sitter parsers and route extractors for Go (Gin / net/http) and other languages."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_go
import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from web_vuln_agent.analysis.parser import ParsedCall, ParsedFile, ParsedFunction
from web_vuln_agent.models import RouteInfo

GO_LANGUAGE = Language(tree_sitter_go.language())
JS_LANGUAGE = Language(tree_sitter_javascript.language())

_GO_GIN_ROUTE_RE = re.compile(
    r"(?P<obj>[A-Za-z_][A-Za-z0-9_]*)\.(?P<verb>GET|POST|PUT|DELETE|PATCH|Any)\s*\(\s*\"(?P<path>[^\"]+)\"\s*,\s*(?P<rest>[^)]+)\)"
)
_GO_HTTP_HANDLE_RE = re.compile(
    r"(?:http|mux)\.(?:HandleFunc|Handle)\s*\(\s*\"(?P<path>[^\"]+)\"\s*,\s*(?P<handler>[A-Za-z_][A-Za-z0-9_.]*)\s*\)"
)
_GO_GROUP_RE = re.compile(
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*(?P<parent>[A-Za-z_][A-Za-z0-9_]*)\.Group\s*\(\s*\"(?P<prefix>[^\"]+)\""
)


class GoASTParser:
    """Parse Go source files into ParsedFunction symbols and call sites."""

    def __init__(self) -> None:
        self._parser = Parser(GO_LANGUAGE)

    def parse_file(self, path: Path, relative_to: Path | None = None) -> ParsedFile:
        source = path.read_bytes().decode("utf-8", errors="replace")
        rel = str(path.relative_to(relative_to)) if relative_to else str(path)
        return self.parse_source(source, rel)

    def parse_source(self, source: str, file_path: str = "<memory>.go") -> ParsedFile:
        source_bytes = source.encode("utf-8")
        tree = self._parser.parse(source_bytes)
        parsed = ParsedFile(file_path=file_path, language="go", source=source)

        for child in tree.root_node.children:
            if child.type in ("function_declaration", "method_declaration"):
                self._extract_function(child, source_bytes, parsed)

        for match in _GO_GROUP_RE.finditer(source):
            var = match.group("var")
            parent = match.group("parent")
            parent_prefix = parsed.router_prefixes.get(parent, "")
            prefix = match.group("prefix").rstrip("/")
            parsed.router_prefixes[var] = f"{parent_prefix}{prefix}"

        return parsed

    @staticmethod
    def _text(node: Node, source_bytes: bytes) -> str:
        return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _extract_function(self, node: Node, source_bytes: bytes, parsed: ParsedFile) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        fn_name = self._text(name_node, source_bytes)
        body_node = node.child_by_field_name("body")
        full_src = self._text(node, source_bytes)
        sig_line = full_src.splitlines()[0].rstrip("{").strip() if full_src else f"func {fn_name}()"

        calls = self._extract_calls(body_node, source_bytes) if body_node is not None else []
        parsed.functions.append(
            ParsedFunction(
                name=fn_name,
                qualname=fn_name,
                file_path=parsed.file_path,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                signature=sig_line,
                source=full_src,
                calls=calls,
            )
        )

    def _extract_calls(self, node: Node, source_bytes: bytes) -> list[ParsedCall]:
        calls: list[ParsedCall] = []
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type == "call_expression":
                fn_node = curr.child_by_field_name("function")
                if fn_node is not None:
                    calls.append(
                        ParsedCall(
                            callee=self._text(fn_node, source_bytes).strip(),
                            expression=self._text(curr, source_bytes).strip(),
                            line=curr.start_point[0] + 1,
                        )
                    )
            for child in reversed(curr.children):
                stack.append(child)
        return calls


def extract_go_routes(parsed: ParsedFile) -> list[RouteInfo]:
    """Extract Gin and net/http routes from a parsed Go file."""
    routes: list[RouteInfo] = []
    fn_by_name = {f.name: f for f in parsed.functions}

    for match in _GO_GIN_ROUTE_RE.finditer(parsed.source):
        obj = match.group("obj")
        verb = match.group("verb").upper()
        raw_path = match.group("path")
        rest_parts = [p.strip() for p in match.group("rest").split(",") if p.strip()]
        handler_raw = rest_parts[-1] if rest_parts else ""
        handler_name = handler_raw.split(".")[-1]
        auth_decs = [p for p in rest_parts[:-1] if "auth" in p.lower() or "jwt" in p.lower()]

        prefix = parsed.router_prefixes.get(obj, "")
        full_path = f"{prefix}{raw_path}" if prefix else raw_path
        fn = fn_by_name.get(handler_name)
        line = parsed.source[: match.start()].count("\n") + 1
        routes.append(
            RouteInfo(
                method="ANY" if verb == "ANY" else verb,
                path=full_path,
                handler_name=handler_name,
                file_path=fn.file_path if fn else parsed.file_path,
                start_line=fn.start_line if fn else line,
                end_line=fn.end_line if fn else line,
                framework="gin",
                language="go",
                auth_decorators=auth_decs,
            )
        )

    for match in _GO_HTTP_HANDLE_RE.finditer(parsed.source):
        raw_path = match.group("path")
        handler_name = match.group("handler").split(".")[-1]
        fn = fn_by_name.get(handler_name)
        line = parsed.source[: match.start()].count("\n") + 1
        routes.append(
            RouteInfo(
                method="ANY",
                path=raw_path,
                handler_name=handler_name,
                file_path=fn.file_path if fn else parsed.file_path,
                start_line=fn.start_line if fn else line,
                end_line=fn.end_line if fn else line,
                framework="net/http",
                language="go",
            )
        )

    return routes


_JS_EXPRESS_ROUTE_RE = re.compile(
    r"(?P<obj>[A-Za-z_][A-Za-z0-9_]*)\.(?P<verb>get|post|put|delete|patch|all)\s*\(\s*['\"](?P<path>[^'\"]+)['\"]\s*,\s*(?P<rest>[^)]+)\)"
)


class JavaScriptASTParser:
    """Parse JavaScript / Express source files into symbols and call sites."""

    def __init__(self) -> None:
        self._parser = Parser(JS_LANGUAGE)

    def parse_file(self, path: Path, relative_to: Path | None = None) -> ParsedFile:
        source = path.read_bytes().decode("utf-8", errors="replace")
        rel = str(path.relative_to(relative_to)) if relative_to else str(path)
        return self.parse_source(source, rel)

    def parse_source(self, source: str, file_path: str = "<memory>.js") -> ParsedFile:
        source_bytes = source.encode("utf-8")
        tree = self._parser.parse(source_bytes)
        parsed = ParsedFile(file_path=file_path, language="javascript", source=source)
        self._walk(tree.root_node, source_bytes, parsed)
        return parsed

    @staticmethod
    def _text(node: Node, source_bytes: bytes) -> str:
        return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _walk(self, node: Node, source_bytes: bytes, parsed: ParsedFile) -> None:
        for child in node.children:
            if child.type == "function_declaration":
                name_node = child.child_by_field_name("name")
                body_node = child.child_by_field_name("body")
                if name_node is not None:
                    self._add_fn(
                        self._text(name_node, source_bytes), child, body_node, source_bytes, parsed
                    )
            elif child.type in ("lexical_declaration", "variable_declaration"):
                for decl in child.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    val_node = decl.child_by_field_name("value")
                    if name_node is not None and val_node is not None and val_node.type in (
                        "arrow_function",
                        "function_expression",
                    ):
                        self._add_fn(
                            self._text(name_node, source_bytes),
                            val_node,
                            val_node.child_by_field_name("body"),
                            source_bytes,
                            parsed,
                        )
            else:
                self._walk(child, source_bytes, parsed)

    def _add_fn(
        self,
        fn_name: str,
        node: Node,
        body_node: Node | None,
        source_bytes: bytes,
        parsed: ParsedFile,
    ) -> None:
        full_src = self._text(node, source_bytes)
        sig_line = full_src.splitlines()[0].rstrip("{").strip() if full_src else fn_name
        calls = self._extract_calls(body_node, source_bytes) if body_node is not None else []
        parsed.functions.append(
            ParsedFunction(
                name=fn_name,
                qualname=fn_name,
                file_path=parsed.file_path,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                signature=sig_line,
                source=full_src,
                calls=calls,
            )
        )

    def _extract_calls(self, node: Node, source_bytes: bytes) -> list[ParsedCall]:
        calls: list[ParsedCall] = []
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type == "call_expression":
                fn_node = curr.child_by_field_name("function")
                if fn_node is not None:
                    calls.append(
                        ParsedCall(
                            callee=self._text(fn_node, source_bytes).strip(),
                            expression=self._text(curr, source_bytes).strip(),
                            line=curr.start_point[0] + 1,
                        )
                    )
            for child in reversed(curr.children):
                stack.append(child)
        return calls


def extract_js_routes(parsed: ParsedFile) -> list[RouteInfo]:
    """Extract Express HTTP routes from a parsed JavaScript file."""
    routes: list[RouteInfo] = []
    fn_by_name = {f.name: f for f in parsed.functions}

    for match in _JS_EXPRESS_ROUTE_RE.finditer(parsed.source):
        verb = match.group("verb").upper()
        raw_path = match.group("path")
        rest_parts = [p.strip() for p in match.group("rest").split(",") if p.strip()]
        handler_raw = rest_parts[-1] if rest_parts else ""
        handler_name = handler_raw.split(".")[-1].split("(")[0].strip()
        auth_decs = [p for p in rest_parts[:-1] if "auth" in p.lower() or "jwt" in p.lower()]
        fn = fn_by_name.get(handler_name)
        line = parsed.source[: match.start()].count("\n") + 1
        routes.append(
            RouteInfo(
                method="ANY" if verb == "ALL" else verb,
                path=raw_path,
                handler_name=handler_name,
                file_path=fn.file_path if fn else parsed.file_path,
                start_line=fn.start_line if fn else line,
                end_line=fn.end_line if fn else line,
                framework="express",
                language="javascript",
                auth_decorators=auth_decs,
            )
        )
    return routes
