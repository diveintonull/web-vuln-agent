"""Pure Tree-sitter AST parsers, import extractors, and route extractors for Go and JavaScript."""

from __future__ import annotations

from pathlib import Path

import tree_sitter_go
import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from web_vuln_agent.analysis.parser import (
    ParsedCall,
    ParsedFile,
    ParsedFunction,
    ParsedImport,
)
from web_vuln_agent.models import RouteInfo

GO_LANGUAGE = Language(tree_sitter_go.language())
JS_LANGUAGE = Language(tree_sitter_javascript.language())

_GO_GIN_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "Any"}
_JS_EXPRESS_VERBS = {"get", "post", "put", "delete", "patch", "all"}


def _unquote(text: str) -> str:
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'", "`"):
        return stripped[1:-1]
    return stripped


class GoASTParser:
    """Parse Go source files using Tree-sitter AST (imports, functions, Gin groups, calls)."""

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

        self._walk_top_level(tree.root_node, source_bytes, parsed)
        return parsed

    @staticmethod
    def _text(node: Node, source_bytes: bytes) -> str:
        return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _walk_top_level(self, root: Node, source_bytes: bytes, parsed: ParsedFile) -> None:
        stack = [root]
        while stack:
            curr = stack.pop()
            if curr.type == "import_spec":
                path_node = curr.child_by_field_name("path")
                name_node = curr.child_by_field_name("name")
                if path_node is not None:
                    mod_path = _unquote(self._text(path_node, source_bytes))
                    alias = (
                        self._text(name_node, source_bytes).strip()
                        if name_node is not None
                        else mod_path.rsplit("/", 1)[-1]
                    )
                    parsed.imports.append(
                        ParsedImport(
                            module=mod_path,
                            names={alias: mod_path},
                            line=curr.start_point[0] + 1,
                        )
                    )
                continue

            if curr.type in ("function_declaration", "method_declaration"):
                self._extract_function(curr, source_bytes, parsed)
                # Still inspect function body for Gin Group assignments
                body = curr.child_by_field_name("body")
                if body is not None:
                    self._extract_group_prefixes(body, source_bytes, parsed)
                continue

            for child in reversed(curr.children):
                stack.append(child)

    def _extract_group_prefixes(
        self, node: Node, source_bytes: bytes, parsed: ParsedFile
    ) -> None:
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type in ("short_var_declaration", "assignment_statement"):
                left = curr.child_by_field_name("left")
                right = curr.child_by_field_name("right")
                if left is not None and right is not None:
                    call_node = self._find_first(right, "call_expression")
                    if call_node is not None:
                        self._maybe_record_gin_group(left, call_node, source_bytes, parsed)
            for child in reversed(curr.children):
                stack.append(child)

    def _maybe_record_gin_group(
        self,
        left_node: Node,
        call_node: Node,
        source_bytes: bytes,
        parsed: ParsedFile,
    ) -> None:
        fn_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")
        if fn_node is None or args_node is None or fn_node.type != "selector_expression":
            return
        field_node = fn_node.child_by_field_name("field")
        operand_node = fn_node.child_by_field_name("operand")
        if field_node is None or operand_node is None:
            return
        if self._text(field_node, source_bytes).strip() != "Group":
            return
        arg_nodes = [
            c for c in args_node.children if c.type not in ("(", ")", ",", "comment")
        ]
        if not arg_nodes:
            return
        raw_prefix = _unquote(self._text(arg_nodes[0], source_bytes))
        var_name = self._text(left_node, source_bytes).strip()
        parent_name = self._text(operand_node, source_bytes).strip()
        parent_prefix = parsed.router_prefixes.get(parent_name, "")
        parsed.router_prefixes[var_name] = f"{parent_prefix}{raw_prefix.rstrip('/')}"

    @staticmethod
    def _find_first(node: Node, node_type: str) -> Node | None:
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type == node_type:
                return curr
            for child in reversed(curr.children):
                stack.append(child)
        return None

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
    """Extract Gin and net/http routes via pure Tree-sitter AST traversal."""
    parser = Parser(GO_LANGUAGE)
    source_bytes = parsed.source.encode("utf-8")
    tree = parser.parse(source_bytes)
    fn_by_name = {f.name: f for f in parsed.functions}
    routes: list[RouteInfo] = []

    def _txt(n: Node) -> str:
        return source_bytes[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    stack = [tree.root_node]
    while stack:
        curr = stack.pop()
        if curr.type == "call_expression":
            fn_node = curr.child_by_field_name("function")
            args_node = curr.child_by_field_name("arguments")
            if (
                fn_node is not None
                and args_node is not None
                and fn_node.type == "selector_expression"
            ):
                operand = fn_node.child_by_field_name("operand")
                field = fn_node.child_by_field_name("field")
                if operand is not None and field is not None:
                    obj_name = _txt(operand).strip()
                    method_name = _txt(field).strip()
                    arg_nodes = [
                        c for c in args_node.children if c.type not in ("(", ")", ",", "comment")
                    ]
                    if method_name in _GO_GIN_VERBS and len(arg_nodes) >= 2:
                        raw_path = _unquote(_txt(arg_nodes[0]))
                        handler_args = [_txt(a).strip() for a in arg_nodes[1:]]
                        handler_raw = handler_args[-1]
                        handler_name = handler_raw.split(".")[-1]
                        auth_decs = [
                            p
                            for p in handler_args[:-1]
                            if "auth" in p.lower() or "jwt" in p.lower()
                        ]
                        prefix = parsed.router_prefixes.get(obj_name, "")
                        full_path = f"{prefix}{raw_path}" if prefix else raw_path
                        fn = fn_by_name.get(handler_name)
                        routes.append(
                            RouteInfo(
                                method="ANY" if method_name == "Any" else method_name.upper(),
                                path=full_path,
                                handler_name=handler_name,
                                file_path=fn.file_path if fn else parsed.file_path,
                                start_line=fn.start_line if fn else curr.start_point[0] + 1,
                                end_line=fn.end_line if fn else curr.end_point[0] + 1,
                                framework="gin",
                                language="go",
                                auth_decorators=auth_decs,
                            )
                        )
                    elif method_name in ("HandleFunc", "Handle") and len(arg_nodes) >= 2:
                        raw_path = _unquote(_txt(arg_nodes[0]))
                        handler_name = _txt(arg_nodes[1]).strip().split(".")[-1]
                        fn = fn_by_name.get(handler_name)
                        routes.append(
                            RouteInfo(
                                method="ANY",
                                path=raw_path,
                                handler_name=handler_name,
                                file_path=fn.file_path if fn else parsed.file_path,
                                start_line=fn.start_line if fn else curr.start_point[0] + 1,
                                end_line=fn.end_line if fn else curr.end_point[0] + 1,
                                framework="net/http",
                                language="go",
                            )
                        )
        for child in reversed(curr.children):
            stack.append(child)

    return routes


class JavaScriptASTParser:
    """Parse JavaScript / Express source files via Tree-sitter AST (imports, functions, calls)."""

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
            if child.type == "import_statement":
                self._extract_es_import(child, source_bytes, parsed)
            elif child.type == "function_declaration":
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
                    if name_node is None or val_node is None:
                        continue
                    if val_node.type in ("arrow_function", "function_expression"):
                        self._add_fn(
                            self._text(name_node, source_bytes),
                            val_node,
                            val_node.child_by_field_name("body"),
                            source_bytes,
                            parsed,
                        )
                    elif val_node.type == "call_expression":
                        self._maybe_extract_require(name_node, val_node, source_bytes, parsed)
            elif child.type == "expression_statement":
                self._maybe_extract_use_prefix(child, source_bytes, parsed)
            else:
                self._walk(child, source_bytes, parsed)

    def _extract_es_import(self, node: Node, source_bytes: bytes, parsed: ParsedFile) -> None:
        src_node = node.child_by_field_name("source")
        if src_node is None:
            return
        mod = _unquote(self._text(src_node, source_bytes))
        is_rel = mod.startswith(".")
        names: dict[str, str] = {}
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type == "import_specifier":
                orig = curr.child_by_field_name("name")
                alias = curr.child_by_field_name("alias")
                if orig is not None:
                    o_txt = self._text(orig, source_bytes).strip()
                    a_txt = self._text(alias, source_bytes).strip() if alias else o_txt
                    names[a_txt] = o_txt
            elif curr.type == "identifier" and curr.parent and curr.parent.type == "import_clause":
                ident = self._text(curr, source_bytes).strip()
                names[ident] = ident
            for c in reversed(curr.children):
                stack.append(c)
        parsed.imports.append(
            ParsedImport(module=mod, names=names, is_relative=is_rel, line=node.start_point[0] + 1)
        )

    def _maybe_extract_require(
        self, name_node: Node, call_node: Node, source_bytes: bytes, parsed: ParsedFile
    ) -> None:
        fn_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")
        if fn_node is None or args_node is None:
            return
        if self._text(fn_node, source_bytes).strip() != "require":
            return
        arg_nodes = [c for c in args_node.children if c.type not in ("(", ")", ",", "comment")]
        if not arg_nodes:
            return
        mod = _unquote(self._text(arg_nodes[0], source_bytes))
        is_rel = mod.startswith(".")
        names: dict[str, str] = {}
        if name_node.type == "object_pattern":
            for c in name_node.children:
                if c.type == "shorthand_property_identifier_pattern":
                    sym = self._text(c, source_bytes).strip()
                    names[sym] = sym
                elif c.type == "pair_pattern":
                    key = c.child_by_field_name("key")
                    val = c.child_by_field_name("value")
                    if key is not None and val is not None:
                        names[self._text(val, source_bytes).strip()] = self._text(
                            key, source_bytes
                        ).strip()
        else:
            alias = self._text(name_node, source_bytes).strip()
            names[alias] = alias
        parsed.imports.append(
            ParsedImport(
                module=mod, names=names, is_relative=is_rel, line=call_node.start_point[0] + 1
            )
        )

    def _maybe_extract_use_prefix(
        self, stmt_node: Node, source_bytes: bytes, parsed: ParsedFile
    ) -> None:
        call_node = next((c for c in stmt_node.children if c.type == "call_expression"), None)
        if call_node is None:
            return
        fn_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")
        if fn_node is None or args_node is None or fn_node.type != "member_expression":
            return
        prop = fn_node.child_by_field_name("property")
        if prop is None or self._text(prop, source_bytes).strip() != "use":
            return
        arg_nodes = [c for c in args_node.children if c.type not in ("(", ")", ",", "comment")]
        if len(arg_nodes) >= 2 and arg_nodes[0].type in ("string", "template_string"):
            prefix = _unquote(self._text(arg_nodes[0], source_bytes)).rstrip("/")
            target_var = self._text(arg_nodes[-1], source_bytes).strip()
            parsed.router_prefixes[target_var] = prefix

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
    """Extract Express HTTP routes via pure Tree-sitter AST traversal."""
    parser = Parser(JS_LANGUAGE)
    source_bytes = parsed.source.encode("utf-8")
    tree = parser.parse(source_bytes)
    fn_by_name = {f.name: f for f in parsed.functions}
    routes: list[RouteInfo] = []

    def _txt(n: Node) -> str:
        return source_bytes[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    stack = [tree.root_node]
    while stack:
        curr = stack.pop()
        if curr.type == "call_expression":
            fn_node = curr.child_by_field_name("function")
            args_node = curr.child_by_field_name("arguments")
            if (
                fn_node is not None
                and args_node is not None
                and fn_node.type == "member_expression"
            ):
                obj = fn_node.child_by_field_name("object")
                prop = fn_node.child_by_field_name("property")
                if obj is not None and prop is not None:
                    obj_name = _txt(obj).strip()
                    verb = _txt(prop).strip().lower()
                    arg_nodes = [
                        c for c in args_node.children if c.type not in ("(", ")", ",", "comment")
                    ]
                    if (
                        verb in _JS_EXPRESS_VERBS
                        and len(arg_nodes) >= 2
                        and arg_nodes[0].type in ("string", "template_string")
                    ):
                        raw_path = _unquote(_txt(arg_nodes[0]))
                        handler_args = [_txt(a).strip() for a in arg_nodes[1:]]
                        handler_raw = handler_args[-1]
                        handler_name = handler_raw.split(".")[-1].split("(")[0].strip()
                        auth_decs = [
                            p
                            for p in handler_args[:-1]
                            if "auth" in p.lower() or "jwt" in p.lower()
                        ]
                        prefix = parsed.router_prefixes.get(obj_name, "")
                        full_path = f"{prefix}{raw_path}" if prefix else raw_path
                        fn = fn_by_name.get(handler_name)
                        routes.append(
                            RouteInfo(
                                method="ANY" if verb == "all" else verb.upper(),
                                path=full_path,
                                handler_name=handler_name,
                                file_path=fn.file_path if fn else parsed.file_path,
                                start_line=fn.start_line if fn else curr.start_point[0] + 1,
                                end_line=fn.end_line if fn else curr.end_point[0] + 1,
                                framework="express",
                                language="javascript",
                                auth_decorators=auth_decs,
                            )
                        )
        for child in reversed(curr.children):
            stack.append(child)

    return routes
