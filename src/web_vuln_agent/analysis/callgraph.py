"""Cross-file symbol index, call graph traversal, and token-budgeted route slicing."""

from __future__ import annotations

import posixpath
from collections import deque
from pathlib import Path

from web_vuln_agent.analysis.multilang import (
    GoASTParser,
    JavaScriptASTParser,
    extract_go_routes,
    extract_js_routes,
)
from web_vuln_agent.analysis.parser import (
    ParsedFile,
    ParsedFunction,
    PythonASTParser,
    extract_python_routes,
)
from web_vuln_agent.analysis.sinks import (
    detect_sinks_in_function,
    infer_suspected_vulns,
    score_candidate,
)
from web_vuln_agent.analysis.taint import PythonTaintAnalyzer
from web_vuln_agent.models import CallSlice, CandidateTarget, RouteInfo, SinkHit, TaintFlow

_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".agent_workspace",
}


def estimate_tokens(text: str) -> int:
    """Fast heuristic token estimator (~4 chars per token for code)."""
    return max(1, len(text) // 4) if text else 0


class RepositoryIndex:
    """Indexes parsed source files, module names, symbols, and routes for a repository."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()
        self._py_parser = PythonASTParser()
        self._go_parser = GoASTParser()
        self._js_parser = JavaScriptASTParser()
        self.files: dict[str, ParsedFile] = {}
        self.module_to_file: dict[str, str] = {}
        self.go_pkg_files: dict[str, list[str]] = {}
        self.functions_by_key: dict[str, ParsedFunction] = {}
        self.functions_by_name: dict[str, list[ParsedFunction]] = {}
        self.routes: list[RouteInfo] = []

    def build(self) -> RepositoryIndex:
        self.files.clear()
        self.module_to_file.clear()
        self.go_pkg_files.clear()
        self.functions_by_key.clear()
        self.functions_by_name.clear()
        self.routes.clear()

        for path in sorted(self.repo_root.rglob("*.py")):
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            parsed = self._py_parser.parse_file(path, relative_to=self.repo_root)
            self._register_parsed_file(parsed)

        for path in sorted(self.repo_root.rglob("*.go")):
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            parsed = self._go_parser.parse_file(path, relative_to=self.repo_root)
            self._register_parsed_file(parsed)

        for path in sorted(self.repo_root.rglob("*.js")):
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            parsed = self._js_parser.parse_file(path, relative_to=self.repo_root)
            self._register_parsed_file(parsed)

        return self

    def _register_parsed_file(self, parsed: ParsedFile) -> None:
        rel = parsed.file_path.replace("\\", "/")
        parsed.file_path = rel
        self.files[rel] = parsed

        module_name = self._path_to_module(rel)
        self.module_to_file[module_name] = rel
        if module_name.endswith(".__init__"):
            self.module_to_file[module_name.removesuffix(".__init__")] = rel

        if parsed.language == "go":
            pkg_dir = posixpath.dirname(rel) or "."
            self.go_pkg_files.setdefault(pkg_dir, []).append(rel)
            if pkg_dir != ".":
                leaf = posixpath.basename(pkg_dir)
                self.go_pkg_files.setdefault(leaf, []).append(rel)
        elif parsed.language == "javascript":
            no_ext = rel.removesuffix(".js").removesuffix(".mjs")
            self.module_to_file[no_ext] = rel
            if no_ext.endswith("/index"):
                self.module_to_file[no_ext.removesuffix("/index")] = rel

        for fn in parsed.functions:
            fn.file_path = rel
            key = f"{rel}::{fn.qualname}"
            self.functions_by_key[key] = fn
            self.functions_by_name.setdefault(fn.name, []).append(fn)
            if fn.qualname != fn.name:
                self.functions_by_name.setdefault(fn.qualname, []).append(fn)

        if parsed.language == "python":
            self.routes.extend(extract_python_routes(parsed))
        elif parsed.language == "go":
            self.routes.extend(extract_go_routes(parsed))
        elif parsed.language == "javascript":
            self.routes.extend(extract_js_routes(parsed))

    @staticmethod
    def _path_to_module(rel_path: str) -> str:
        no_ext = rel_path.removesuffix(".py")
        return no_ext.replace("/", ".")

    def get_function(self, file_path: str, qualname: str) -> ParsedFunction | None:
        return self.functions_by_key.get(f"{file_path}::{qualname}")

    def find_symbol(self, symbol: str) -> list[ParsedFunction]:
        if "::" in symbol and symbol in self.functions_by_key:
            return [self.functions_by_key[symbol]]
        return list(self.functions_by_name.get(symbol, []))


_STARTUP_HOOK_NAMES = frozenset(
    {
        "startup",
        "startup_event",
        "on_startup",
        "init_db",
        "seed_db",
        "seed_data",
        "setup_db",
        "create_tables",
    }
)


def _extract_module_preamble(parsed_file: ParsedFile, max_lines: int = 45) -> str:
    """Extract compact module-level globals/config outside function bodies."""
    lines = parsed_file.source.splitlines()
    if not lines:
        return ""

    fn_lines: set[int] = set()
    for fn in parsed_file.functions:
        # Exclude function body and decorators immediately above the function
        dec_start = max(1, fn.start_line - len(fn.decorators))
        for ln in range(dec_start, fn.end_line + 1):
            fn_lines.add(ln)

    selected: list[str] = []
    for idx, line in enumerate(lines, start=1):
        if idx in fn_lines:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Skip boilerplate imports to preserve token budget for globals/config/secrets
        if stripped.startswith(("import ", "from ")) and "import" in stripped:
            continue
        selected.append(f"{idx}: {line}")
        if len(selected) >= max_lines:
            selected.append("# ... (module globals truncated)")
            break

    return "\n".join(selected)


def _is_startup_hook(fn: ParsedFunction) -> bool:
    if fn.name.lower() in _STARTUP_HOOK_NAMES:
        return True
    return any(
        "startup" in dec.lower() or "before_first_request" in dec.lower() for dec in fn.decorators
    )


class CallGraphSlicer:
    """Slices a repository from an HTTP route handler down through called functions."""

    def __init__(self, index: RepositoryIndex) -> None:
        self.index = index
        self._py_taint = PythonTaintAnalyzer()

    def slice_route(
        self,
        route: RouteInfo,
        max_depth: int = 3,
        max_tokens: int = 6000,
    ) -> CallSlice:
        entry = self.index.get_function(route.file_path, route.handler_name)
        if entry is None:
            # Handle routes registered in main.go / app.js referencing imported handler functions
            matches = self.index.find_symbol(route.handler_name)
            same_lang = [
                m for m in matches if self.index.files[m.file_path].language == route.language
            ]
            if len(same_lang) == 1:
                entry = same_lang[0]
            elif same_lang:
                entry = same_lang[0]
        if entry is None:
            return CallSlice(
                route=route,
                has_auth=bool(route.auth_decorators),
            )

        visited: dict[str, ParsedFunction] = {}
        order: list[str] = []
        queue: deque[tuple[ParsedFunction, int]] = deque([(entry, 0)])

        while queue:
            fn, depth = queue.popleft()
            key = f"{fn.file_path}::{fn.qualname}"
            if key in visited:
                continue
            visited[key] = fn
            order.append(key)

            if depth >= max_depth:
                continue

            for call in fn.calls:
                for target in self._resolve_call(fn, call.callee):
                    t_key = f"{target.file_path}::{target.qualname}"
                    if t_key not in visited:
                        queue.append((target, depth + 1))

            # Also pull in custom auth/middleware decorators and FastAPI Depends() callables
            if depth == 0:
                extra_symbols = [
                    dec.lstrip("@").split("(")[0].strip() for dec in fn.decorators
                ] + list(fn.dependencies)
                for sym_name in extra_symbols:
                    for target in self._resolve_call(fn, sym_name):
                        t_key = f"{target.file_path}::{target.qualname}"
                        if t_key not in visited:
                            queue.append((target, depth + 1))

        chain_fns = [visited[key] for key in order]
        sinks: list[SinkHit] = []
        for fn in chain_fns:
            sinks.extend(detect_sinks_in_function(fn))

        taint_flows: list[TaintFlow] = []
        if route.language == "python":
            taint_flows = self._py_taint.analyze_chain(route, chain_fns, sinks)

        bundle, files_included = self._render_bundle(
            order, visited, taint_flows=taint_flows, max_tokens=max_tokens
        )
        return CallSlice(
            route=route,
            chain=order,
            sinks=sinks,
            taint_flows=taint_flows,
            code_bundle=bundle,
            estimated_tokens=estimate_tokens(bundle),
            has_auth=bool(route.auth_decorators),
            files_included=files_included,
        )

    def build_candidate_targets(self, max_depth: int = 3) -> list[CandidateTarget]:
        """Slice all indexed routes and return risk-sorted CandidateTarget entries."""
        targets: list[CandidateTarget] = []
        for idx, route in enumerate(self.index.routes, start=1):
            call_slice = self.slice_route(route, max_depth=max_depth)
            suspected = infer_suspected_vulns(route, call_slice.sinks)
            risk = score_candidate(route, call_slice.sinks, call_slice.has_auth)
            targets.append(
                CandidateTarget(
                    target_id=f"target-{idx:03d}",
                    route=route,
                    risk_score=risk,
                    suspected_vuln_types=suspected,
                    sinks=call_slice.sinks,
                    has_auth=call_slice.has_auth,
                )
            )
        targets.sort(
            key=lambda t: (
                -t.risk_score,
                t.route.path in ("/health", "/healthz", "/metrics"),
                t.route.path,
            )
        )
        return targets

    def _resolve_import_module(self, caller_file: str, module: str, level: int) -> str:
        """Resolve relative import module path against the caller's package path."""
        if level <= 0:
            return module
        parts = caller_file.removesuffix(".py").split("/")
        # Pop filename, then pop (level - 1) parent packages
        pkg_parts = parts[:-1]
        up = max(0, level - 1)
        if up >= len(pkg_parts):
            base_parts: list[str] = []
        elif up == 0:
            base_parts = pkg_parts
        else:
            base_parts = pkg_parts[:-up]
        if module:
            return ".".join([*base_parts, module])
        return ".".join(base_parts)

    def _resolve_call(self, caller: ParsedFunction, callee: str) -> list[ParsedFunction]:
        parsed_file = self.index.files.get(caller.file_path)
        if parsed_file is None:
            return []

        # 0. Method call on self/cls inside a class
        if caller.class_name and callee.startswith(("self.", "cls.")):
            method_name = callee.split(".", 1)[1]
            same_cls = self.index.get_function(
                caller.file_path, f"{caller.class_name}.{method_name}"
            )
            if same_cls is not None:
                return [same_cls]

        # 1. Direct same-file symbol
        local_match = self.index.get_function(caller.file_path, callee)
        if local_match is not None:
            return [local_match]

        # 1b. Go same-package and imported package resolution
        if parsed_file.language == "go":
            go_targets = self._resolve_go_call(parsed_file, callee)
            if go_targets:
                return go_targets

        # 1c. JavaScript CommonJS / ES relative module resolution
        if parsed_file.language == "javascript":
            js_targets = self._resolve_js_call(parsed_file, callee)
            if js_targets:
                return js_targets

        # 2. Direct or relative imported symbol (from [.]module import func [as alias])
        base_name = callee.split(".")[0]
        for imp in parsed_file.imports:
            resolved_mod = (
                self._resolve_import_module(caller.file_path, imp.module, imp.level)
                if imp.is_relative
                else imp.module
            )
            if callee in imp.names:
                orig_name = imp.names[callee]
                target_file = self.index.module_to_file.get(resolved_mod)
                if not target_file and resolved_mod:
                    # Handle `from . import submodule`
                    target_file = self.index.module_to_file.get(f"{resolved_mod}.{orig_name}")
                if target_file:
                    fn = self.index.get_function(target_file, orig_name)
                    if fn is not None:
                        return [fn]
            elif base_name in imp.names and "." in callee:
                attr = callee.split(".", 1)[1]
                orig_mod_alias = imp.names[base_name]
                candidate_mod = (
                    f"{resolved_mod}.{orig_mod_alias}"
                    if resolved_mod and orig_mod_alias != resolved_mod
                    else (resolved_mod or orig_mod_alias)
                )
                target_file = self.index.module_to_file.get(
                    candidate_mod
                ) or self.index.module_to_file.get(resolved_mod)
                if target_file:
                    fn = self.index.get_function(target_file, attr)
                    if fn is not None:
                        return [fn]

        # 3. Fallback unique symbol/method match in repository
        lookup_name = callee.split(".")[-1] if "." in callee else callee
        candidates = self.index.functions_by_name.get(lookup_name, [])
        if len(candidates) == 1:
            return candidates
        return []

    def _resolve_go_call(self, parsed_file: ParsedFile, callee: str) -> list[ParsedFunction]:
        """Resolve Go calls within the same package directory or imported local packages."""
        pkg_dir = posixpath.dirname(parsed_file.file_path) or "."
        if "." not in callee:
            for sibling in self.index.go_pkg_files.get(pkg_dir, []):
                fn = self.index.get_function(sibling, callee)
                if fn is not None:
                    return [fn]
            return []

        pkg_alias, fn_name = callee.split(".", 1)
        fn_short = fn_name.split(".")[-1]
        for imp in parsed_file.imports:
            if pkg_alias in imp.names:
                imp_path = imp.module.strip("/")
                # Match suffix against indexed Go package directories
                for indexed_pkg, files in self.index.go_pkg_files.items():
                    if imp_path == indexed_pkg or imp_path.endswith(f"/{indexed_pkg}"):
                        for fp in files:
                            fn = self.index.get_function(fp, fn_short)
                            if fn is not None:
                                return [fn]
        return []

    def _resolve_js_call(self, parsed_file: ParsedFile, callee: str) -> list[ParsedFunction]:
        """Resolve JavaScript calls across CommonJS require() and ES module relative imports."""
        base_dir = posixpath.dirname(parsed_file.file_path)
        base_name = callee.split(".")[0]
        for imp in parsed_file.imports:
            if not imp.is_relative:
                continue
            norm_mod = posixpath.normpath(posixpath.join(base_dir, imp.module)).removeprefix("./")
            target_file = self.index.module_to_file.get(
                norm_mod
            ) or self.index.module_to_file.get(norm_mod.removesuffix(".js"))
            if not target_file:
                continue
            if callee in imp.names:
                fn = self.index.get_function(target_file, imp.names[callee])
                if fn is not None:
                    return [fn]
            elif base_name in imp.names and "." in callee:
                attr = callee.split(".", 1)[1]
                fn = self.index.get_function(target_file, attr)
                if fn is not None:
                    return [fn]
        return []

    def _render_bundle(
        self,
        order: list[str],
        visited: dict[str, ParsedFunction],
        *,
        taint_flows: list[TaintFlow] | None = None,
        max_tokens: int,
    ) -> tuple[str, list[str]]:
        sections: list[str] = []
        files_included: list[str] = []
        used_tokens = 0
        grouped: dict[str, list[ParsedFunction]] = {}

        if taint_flows:
            flow_lines = ["# === Static Taint Flow Hints ==="]
            for flow in taint_flows:
                chain_str = " -> ".join(flow.path_vars)
                flow_lines.append(
                    f"# [{flow.sink_category}] {flow.source} ({chain_str}) "
                    f"-> {flow.file_path}:{flow.line} ({flow.sink_expression[:80]})"
                )
            flow_block = "\n".join(flow_lines)
            sections.append(flow_block)
            used_tokens += estimate_tokens(flow_block)

        for key in order:
            fn = visited[key]
            grouped.setdefault(fn.file_path, []).append(fn)

        for file_path, active_fns in grouped.items():
            parsed_file = self.index.files.get(file_path)
            active_keys = {f"{f.file_path}::{f.qualname}" for f in active_fns}
            header_lines = [f"# === File: {file_path} ==="]

            if parsed_file is not None:
                # Include compact module-level globals/config (e.g. SECRET_KEY, seeded state)
                preamble = _extract_module_preamble(parsed_file)
                if preamble:
                    preamble_block = f"# --- Module Globals ({file_path}) ---\n{preamble}"
                    preamble_tokens = estimate_tokens(preamble_block)
                    if used_tokens + preamble_tokens <= max_tokens // 2:
                        header_lines.append(preamble_block)
                        used_tokens += preamble_tokens

                # Fold unrelated functions in the same file as compact signatures
                folded = [
                    f"# (folded) {other.signature}"
                    for other in parsed_file.functions
                    if f"{other.file_path}::{other.qualname}" not in active_keys
                ]
                if folded:
                    header_lines.extend(folded[:12])

            file_chunks = ["\n".join(header_lines)]
            for fn in active_fns:
                chunk = f"# lines {fn.start_line}-{fn.end_line}\n{fn.source}"
                chunk_tokens = estimate_tokens(chunk)
                if used_tokens + chunk_tokens > max_tokens and sections:
                    file_chunks.append(f"# (truncated due to token budget) {fn.signature}")
                    continue
                file_chunks.append(chunk)
                used_tokens += chunk_tokens

            # Include compact app startup/seed hooks (critical for multi-tenant/auth context)
            if parsed_file is not None:
                for other in parsed_file.functions:
                    o_key = f"{other.file_path}::{other.qualname}"
                    if o_key in active_keys or not _is_startup_hook(other):
                        continue
                    hook_chunk = (
                        f"# startup/seed hook lines {other.start_line}-{other.end_line}\n"
                        f"{other.source}"
                    )
                    hook_tokens = estimate_tokens(hook_chunk)
                    if used_tokens + hook_tokens <= max_tokens and hook_tokens <= 600:
                        file_chunks.append(hook_chunk)
                        used_tokens += hook_tokens

            sections.append("\n\n".join(file_chunks))
            files_included.append(file_path)

        return "\n\n".join(sections), files_included
