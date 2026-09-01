"""Tree-sitter based Python AST parser for symbol, import, and decorator extraction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from web_vuln_agent.models import RouteInfo

PY_LANGUAGE = Language(tree_sitter_python.language())

_ROUTE_DECORATOR_RE = re.compile(
    r"^@(?P<obj>[A-Za-z_][A-Za-z0-9_.]*)\.(?P<verb>route|get|post|put|delete|patch|options|head)\s*\((?P<args>.*)\)\s*$",
    re.DOTALL,
)
_STRING_LITERAL_RE = re.compile(r"""['"]([^'"]*)['"]""")
_METHODS_KW_RE = re.compile(r"methods\s*=\s*[\[\(]([^\]\)]+)[\]\)]")
_DEPENDS_CALL_RE = re.compile(r"Depends\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)")
_AUTH_DECORATOR_HINTS = (
    "auth",
    "login",
    "jwt",
    "token",
    "permission",
    "role",
    "admin",
    "authenticated",
    "current_user",
    "session",
)


@dataclass
class ParsedImport:
    module: str
    names: dict[str, str] = field(default_factory=dict)  # local_alias -> original_name
    is_relative: bool = False
    level: int = 0
    line: int = 0


@dataclass
class ParsedCall:
    callee: str
    expression: str
    line: int


@dataclass
class ParsedFunction:
    name: str
    qualname: str
    file_path: str
    start_line: int
    end_line: int
    signature: str
    source: str
    decorators: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    calls: list[ParsedCall] = field(default_factory=list)
    class_name: str | None = None


@dataclass
class ParsedFile:
    file_path: str
    language: str
    source: str
    imports: list[ParsedImport] = field(default_factory=list)
    functions: list[ParsedFunction] = field(default_factory=list)
    router_prefixes: dict[str, str] = field(default_factory=dict)


class PythonASTParser:
    """Parse Python source files into structured symbols, imports, and call sites."""

    def __init__(self) -> None:
        self._parser = Parser(PY_LANGUAGE)

    def parse_file(self, path: Path, relative_to: Path | None = None) -> ParsedFile:
        source_bytes = path.read_bytes()
        rel_path = str(path.relative_to(relative_to)) if relative_to else str(path)
        return self.parse_source(source_bytes.decode("utf-8", errors="replace"), rel_path)

    def parse_source(self, source: str, file_path: str = "<memory>") -> ParsedFile:
        source_bytes = source.encode("utf-8")
        tree = self._parser.parse(source_bytes)
        root = tree.root_node

        parsed = ParsedFile(file_path=file_path, language="python", source=source)
        self._walk_module(root, source_bytes, parsed, class_stack=[])
        return parsed

    def _node_text(self, node: Node, source_bytes: bytes) -> str:
        return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _walk_module(
        self,
        node: Node,
        source_bytes: bytes,
        parsed: ParsedFile,
        class_stack: list[str],
    ) -> None:
        for child in node.children:
            if child.type == "import_statement":
                self._extract_import_statement(child, source_bytes, parsed)
            elif child.type == "import_from_statement":
                self._extract_import_from(child, source_bytes, parsed)
            elif child.type == "expression_statement":
                self._extract_router_prefix(child, source_bytes, parsed)
            elif child.type == "decorated_definition":
                decorators = [
                    self._node_text(c, source_bytes).strip()
                    for c in child.children
                    if c.type == "decorator"
                ]
                inner = child.child_by_field_name("definition")
                if inner is not None:
                    self._handle_definition(inner, decorators, source_bytes, parsed, class_stack)
            elif child.type in ("function_definition", "class_definition"):
                self._handle_definition(child, [], source_bytes, parsed, class_stack)

    def _handle_definition(
        self,
        node: Node,
        decorators: list[str],
        source_bytes: bytes,
        parsed: ParsedFile,
        class_stack: list[str],
    ) -> None:
        if node.type == "class_definition":
            name_node = node.child_by_field_name("name")
            body_node = node.child_by_field_name("body")
            if name_node is not None and body_node is not None:
                cls_name = self._node_text(name_node, source_bytes)
                self._walk_module(body_node, source_bytes, parsed, class_stack + [cls_name])
            return

        if node.type != "function_definition":
            return

        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        fn_name = self._node_text(name_node, source_bytes)
        qualname = ".".join([*class_stack, fn_name]) if class_stack else fn_name

        params_node = node.child_by_field_name("parameters")
        params_text = self._node_text(params_node, source_bytes) if params_node else "()"
        params = self._extract_param_names(params_node, source_bytes) if params_node else []

        ret_node = node.child_by_field_name("return_type")
        ret_text = f" -> {self._node_text(ret_node, source_bytes)}" if ret_node else ""
        is_async = any(c.type == "async" for c in node.children)
        prefix = "async def" if is_async else "def"
        signature = f"{prefix} {fn_name}{params_text}{ret_text}:"

        full_source = self._node_text(node, source_bytes)
        if decorators:
            full_source = "\n".join(decorators) + "\n" + full_source

        body_node = node.child_by_field_name("body")
        calls = self._extract_calls(body_node, source_bytes) if body_node else []
        dep_sources = [params_text, *decorators]
        dependencies: list[str] = []
        for src in dep_sources:
            for dep in _DEPENDS_CALL_RE.findall(src):
                if dep not in dependencies:
                    dependencies.append(dep)

        parsed.functions.append(
            ParsedFunction(
                name=fn_name,
                qualname=qualname,
                file_path=parsed.file_path,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                signature=signature,
                source=full_source,
                decorators=decorators,
                dependencies=dependencies,
                parameters=params,
                calls=calls,
                class_name=class_stack[-1] if class_stack else None,
            )
        )

        # Also inspect nested function definitions (e.g., Flask factory create_app routes)
        if body_node is not None:
            self._walk_module(body_node, source_bytes, parsed, class_stack)

    def _extract_param_names(self, params_node: Node, source_bytes: bytes) -> list[str]:
        names: list[str] = []
        for child in params_node.children:
            if child.type == "identifier":
                names.append(self._node_text(child, source_bytes))
            elif child.type in (
                "typed_parameter",
                "default_parameter",
                "typed_default_parameter",
            ):
                ident = next((c for c in child.children if c.type == "identifier"), None)
                if ident is not None:
                    names.append(self._node_text(ident, source_bytes))
        return names

    def _extract_calls(self, node: Node, source_bytes: bytes) -> list[ParsedCall]:
        calls: list[ParsedCall] = []
        stack = [node]
        while stack:
            curr = stack.pop()
            if curr.type == "call":
                fn_node = curr.child_by_field_name("function")
                if fn_node is not None:
                    callee = self._node_text(fn_node, source_bytes).strip()
                    expr = self._node_text(curr, source_bytes).strip()
                    calls.append(
                        ParsedCall(callee=callee, expression=expr, line=curr.start_point[0] + 1)
                    )
            # Do not descend into nested function/class defs; they are parsed separately
            if curr.type in ("function_definition", "class_definition") and curr.id != node.id:
                continue
            for child in reversed(curr.children):
                stack.append(child)
        return calls

    def _extract_router_prefix(
        self, node: Node, source_bytes: bytes, parsed: ParsedFile
    ) -> None:
        assign = next((c for c in node.children if c.type == "assignment"), None)
        if assign is None:
            return
        left = assign.child_by_field_name("left")
        right = assign.child_by_field_name("right")
        if left is None or right is None or right.type != "call":
            return
        fn_node = right.child_by_field_name("function")
        if fn_node is None:
            return
        callee = self._node_text(fn_node, source_bytes).strip()
        if not (callee.endswith("Blueprint") or callee.endswith("APIRouter")):
            return
        right_text = self._node_text(right, source_bytes)
        prefix_match = re.search(r"(?:url_prefix|prefix)\s*=\s*['\"]([^'\"]+)['\"]", right_text)
        if prefix_match:
            var_name = self._node_text(left, source_bytes).strip()
            parsed.router_prefixes[var_name] = prefix_match.group(1).rstrip("/")

    def _extract_import_statement(
        self, node: Node, source_bytes: bytes, parsed: ParsedFile
    ) -> None:
        line = node.start_point[0] + 1
        for child in node.children:
            if child.type == "dotted_name":
                mod = self._node_text(child, source_bytes)
                parsed.imports.append(ParsedImport(module=mod, names={mod: mod}, line=line))
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                if name_node is not None:
                    mod = self._node_text(name_node, source_bytes)
                    alias = self._node_text(alias_node, source_bytes) if alias_node else mod
                    parsed.imports.append(ParsedImport(module=mod, names={alias: mod}, line=line))

    def _extract_import_from(self, node: Node, source_bytes: bytes, parsed: ParsedFile) -> None:
        line = node.start_point[0] + 1
        module = ""
        is_relative = False
        level = 0
        names: dict[str, str] = {}

        mod_node = node.child_by_field_name("module_name")
        if mod_node is not None:
            if mod_node.type == "relative_import":
                is_relative = True
                for sub in mod_node.children:
                    if sub.type == "import_prefix":
                        level = len(self._node_text(sub, source_bytes))
                    elif sub.type == "dotted_name":
                        module = self._node_text(sub, source_bytes)
            else:
                module = self._node_text(mod_node, source_bytes)

        for child in node.children:
            if mod_node is not None and child.id == mod_node.id:
                continue
            if child.type == "dotted_name":
                sym = self._node_text(child, source_bytes)
                names[sym] = sym
            elif child.type == "aliased_import":
                orig = child.child_by_field_name("name")
                alias = child.child_by_field_name("alias")
                if orig is not None:
                    orig_text = self._node_text(orig, source_bytes)
                    alias_text = self._node_text(alias, source_bytes) if alias else orig_text
                    names[alias_text] = orig_text

        parsed.imports.append(
            ParsedImport(
                module=module,
                names=names,
                is_relative=is_relative,
                level=level,
                line=line,
            )
        )


def extract_python_routes(parsed: ParsedFile) -> list[RouteInfo]:
    """Extract Flask and FastAPI HTTP routes from a parsed Python file."""
    routes: list[RouteInfo] = []
    for fn in parsed.functions:
        auth_decorators = [
            dec
            for dec in fn.decorators
            if any(hint in dec.lower() for hint in _AUTH_DECORATOR_HINTS)
        ]
        for dep in fn.dependencies:
            if any(hint in dep.lower() for hint in _AUTH_DECORATOR_HINTS):
                marker = f"Depends({dep})"
                if marker not in auth_decorators:
                    auth_decorators.append(marker)
        for dec in fn.decorators:
            match = _ROUTE_DECORATOR_RE.match(dec)
            if not match:
                continue
            verb = match.group("verb").lower()
            args_str = match.group("args")
            path_match = _STRING_LITERAL_RE.search(args_str)
            if not path_match:
                continue
            raw_path = path_match.group(1)
            obj_name = match.group("obj")
            prefix = parsed.router_prefixes.get(obj_name, "")
            if prefix:
                suffix = raw_path if raw_path.startswith("/") else f"/{raw_path}"
                route_path = f"{prefix}{suffix}" if raw_path not in ("", "/") else prefix
            else:
                route_path = raw_path

            if verb == "route":
                methods_match = _METHODS_KW_RE.search(args_str)
                if methods_match:
                    methods = [
                        m.upper()
                        for m in _STRING_LITERAL_RE.findall(methods_match.group(1))
                    ]
                else:
                    methods = ["GET"]
                framework = "flask"
            else:
                methods = [verb.upper()]
                framework = "fastapi" if "router" in match.group("obj").lower() else "flask"

            for method in methods:
                routes.append(
                    RouteInfo(
                        method=method,
                        path=route_path,
                        handler_name=fn.qualname,
                        file_path=parsed.file_path,
                        start_line=fn.start_line,
                        end_line=fn.end_line,
                        framework=framework,
                        language="python",
                        auth_decorators=auth_decorators,
                        parameters=fn.parameters,
                    )
                )
    return routes
