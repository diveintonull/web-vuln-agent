"""AST-level intra- and inter-procedural taint analysis and safe sink filtering."""

from __future__ import annotations

import re

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from web_vuln_agent.analysis.parser import ParsedFunction
from web_vuln_agent.models import RouteInfo, SinkHit, TaintFlow

PY_LANGUAGE = Language(tree_sitter_python.language())

_TAINT_SOURCE_HINTS = (
    "request.args",
    "request.form",
    "request.get_json",
    "request.json",
    "request.values",
    "request.headers",
    "request.cookies",
    "request.data",
    "request.query_params",
    "request.path_params",
    "request.body",
)

_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _is_static_string_node(node: Node) -> bool:
    """Return True if an AST node is a pure static string literal (no f-string interpolation)."""
    if node.type == "string":
        return not any(child.type == "interpolation" for child in node.children)
    if node.type == "concatenated_string":
        return all(_is_static_string_node(c) for c in node.children if c.type == "string")
    return False


def _is_dynamic_string_expr(node: Node, src: bytes) -> bool:
    """Return True if node builds a string via f-string, +, %, or .format()."""
    if node.type == "string":
        return any(c.type == "interpolation" for c in node.children)
    if node.type == "binary_operator":
        text = _node_text(node, src)
        return "+" in text or "%" in text
    if node.type == "call":
        fn = node.child_by_field_name("function")
        if fn is not None and _node_text(fn, src).endswith(".format"):
            return True
    return False


def _identifiers_in(text: str) -> set[str]:
    return set(_IDENT_RE.findall(text))


class PythonTaintAnalyzer:
    """Tracks untrusted request data through assignments and calls into sensitive sinks."""

    def __init__(self) -> None:
        self._parser = Parser(PY_LANGUAGE)

    def analyze_chain(
        self,
        route: RouteInfo,
        chain_functions: list[ParsedFunction],
        sinks: list[SinkHit],
    ) -> list[TaintFlow]:
        """Analyze taint flows across a route's call chain and annotate SinkHits in place."""
        if not chain_functions:
            return []

        flows: list[TaintFlow] = []
        # Map function name -> set of tainted parameter names propagated from callers
        propagated_params: dict[str, set[str]] = {}
        entry = chain_functions[0]
        # Route handler parameters (e.g. order_id, host, filename) are untrusted inputs
        entry_params = {p for p in entry.parameters if p not in ("self", "cls", "request")}
        propagated_params[entry.qualname] = entry_params

        sinks_by_fn_line: dict[tuple[str, int], list[SinkHit]] = {}
        for s in sinks:
            sinks_by_fn_line.setdefault((s.function_name, s.line), []).append(s)

        fn_by_name = {f.name: f for f in chain_functions}

        for fn in chain_functions:
            if not fn.source.strip():
                continue
            tainted_vars: dict[str, list[str]] = {}
            for p in propagated_params.get(fn.qualname, set()) | propagated_params.get(
                fn.name, set()
            ):
                tainted_vars[p] = [f"param:{p}"]
            dynamic_sql_vars: set[str] = set()
            static_str_vars: set[str] = set()

            src_bytes = fn.source.encode("utf-8")
            tree = self._parser.parse(src_bytes)
            line_offset = fn.start_line - 1 - len(fn.decorators)

            self._walk_function(
                node=tree.root_node,
                src_bytes=src_bytes,
                fn=fn,
                line_offset=line_offset,
                tainted_vars=tainted_vars,
                dynamic_sql_vars=dynamic_sql_vars,
                static_str_vars=static_str_vars,
                propagated_params=propagated_params,
                fn_by_name=fn_by_name,
                sinks_by_fn_line=sinks_by_fn_line,
                flows=flows,
            )

        return flows

    def _walk_function(
        self,
        *,
        node: Node,
        src_bytes: bytes,
        fn: ParsedFunction,
        line_offset: int,
        tainted_vars: dict[str, list[str]],
        dynamic_sql_vars: set[str],
        static_str_vars: set[str],
        propagated_params: dict[str, set[str]],
        fn_by_name: dict[str, ParsedFunction],
        sinks_by_fn_line: dict[tuple[str, int], list[SinkHit]],
        flows: list[TaintFlow],
    ) -> None:
        stack = [node]
        while stack:
            curr = stack.pop()

            if curr.type == "assignment":
                left = curr.child_by_field_name("left")
                right = curr.child_by_field_name("right")
                if left is not None and right is not None:
                    lhs = _node_text(left, src_bytes).strip()
                    rhs_text = _node_text(right, src_bytes)
                    if any(hint in rhs_text for hint in _TAINT_SOURCE_HINTS):
                        matched_hint = next(h for h in _TAINT_SOURCE_HINTS if h in rhs_text)
                        tainted_vars[lhs] = [matched_hint, lhs]
                    else:
                        rhs_idents = _identifiers_in(rhs_text)
                        hit_var = next((v for v in tainted_vars if v in rhs_idents), None)
                        if hit_var is not None:
                            tainted_vars[lhs] = [*tainted_vars[hit_var], lhs]
                    if _is_dynamic_string_expr(right, src_bytes):
                        dynamic_sql_vars.add(lhs)
                    elif _is_static_string_node(right):
                        static_str_vars.add(lhs)

            elif curr.type == "call":
                call_line = curr.start_point[0] + 1 + line_offset
                fn_node = curr.child_by_field_name("function")
                args_node = curr.child_by_field_name("arguments")
                if fn_node is not None and args_node is not None:
                    callee_text = _node_text(fn_node, src_bytes).strip()
                    arg_nodes = [
                        c
                        for c in args_node.children
                        if c.type not in ("(", ")", ",", "comment")
                    ]

                    # Propagate taint across inter-procedural calls inside the slice
                    short_callee = callee_text.split(".")[-1]
                    target_fn = fn_by_name.get(short_callee)
                    if target_fn is not None:
                        target_params = [
                            p for p in target_fn.parameters if p not in ("self", "cls")
                        ]
                        for idx, arg in enumerate(arg_nodes):
                            arg_text = _node_text(arg, src_bytes)
                            arg_is_tainted = any(
                                h in arg_text for h in _TAINT_SOURCE_HINTS
                            ) or bool(_identifiers_in(arg_text) & set(tainted_vars))
                            if arg_is_tainted and idx < len(target_params):
                                propagated_params.setdefault(target_fn.qualname, set()).add(
                                    target_params[idx]
                                )

                    # Evaluate SinkHits on this line (or matching expression)
                    matched_sinks = sinks_by_fn_line.get((fn.qualname, call_line), [])
                    for sink in matched_sinks:
                        self._evaluate_sink(
                            sink=sink,
                            arg_nodes=arg_nodes,
                            src_bytes=src_bytes,
                            fn=fn,
                            tainted_vars=tainted_vars,
                            dynamic_sql_vars=dynamic_sql_vars,
                            static_str_vars=static_str_vars,
                            flows=flows,
                        )

            for child in reversed(curr.children):
                stack.append(child)

    def _evaluate_sink(
        self,
        *,
        sink: SinkHit,
        arg_nodes: list[Node],
        src_bytes: bytes,
        fn: ParsedFunction,
        tainted_vars: dict[str, list[str]],
        dynamic_sql_vars: set[str],
        static_str_vars: set[str],
        flows: list[TaintFlow],
    ) -> None:
        if not arg_nodes:
            return

        if sink.category == "sql":
            first_arg = arg_nodes[0]
            first_text = _node_text(first_arg, src_bytes).strip()
            if _is_static_string_node(first_arg) or first_text in static_str_vars:
                sink.is_parameterized = True
                sink.tainted = False
                return
            is_dyn = _is_dynamic_string_expr(first_arg, src_bytes) or first_text in dynamic_sql_vars
            taint_path = self._find_taint_path(first_text, tainted_vars)
            if is_dyn or taint_path:
                sink.tainted = True
                sink.is_parameterized = False
                flows.append(
                    TaintFlow(
                        source=taint_path[0] if taint_path else "dynamic_sql_expr",
                        sink_category="sql",
                        sink_expression=sink.expression,
                        file_path=fn.file_path,
                        line=sink.line,
                        function_name=fn.qualname,
                        path_vars=taint_path or [first_text],
                    )
                )
            return

        if sink.category == "exec":
            all_args_text = " ".join(_node_text(a, src_bytes) for a in arg_nodes)
            shell_true = "shell=True" in all_args_text.replace(" ", "")
            first_is_list = arg_nodes[0].type == "list"
            if first_is_list and not shell_true and "subprocess" in sink.expression:
                sink.is_parameterized = True
                return

        # General sinks: http, file, template, deserialization, unsafe exec
        combined_args = " ".join(_node_text(a, src_bytes) for a in arg_nodes)
        taint_path = self._find_taint_path(combined_args, tainted_vars)
        if taint_path:
            sink.tainted = True
            flows.append(
                TaintFlow(
                    source=taint_path[0],
                    sink_category=sink.category,
                    sink_expression=sink.expression,
                    file_path=fn.file_path,
                    line=sink.line,
                    function_name=fn.qualname,
                    path_vars=taint_path,
                )
            )

    @staticmethod
    def _find_taint_path(text: str, tainted_vars: dict[str, list[str]]) -> list[str]:
        for hint in _TAINT_SOURCE_HINTS:
            if hint in text:
                return [hint]
        idents = _identifiers_in(text)
        for var_name, path in tainted_vars.items():
            if var_name in idents:
                return list(path)
        return []
