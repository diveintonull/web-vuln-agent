"""Static code analysis, AST parsing, and route-to-sink slicing."""

from web_vuln_agent.analysis.callgraph import (
    CallGraphSlicer,
    RepositoryIndex,
    estimate_tokens,
)
from web_vuln_agent.analysis.diff_impact import (
    DiffChange,
    DiffImpactAnalyzer,
    parse_unified_diff,
)
from web_vuln_agent.analysis.multilang import (
    GoASTParser,
    JavaScriptASTParser,
    extract_go_routes,
    extract_js_routes,
)
from web_vuln_agent.analysis.parser import (
    ParsedCall,
    ParsedFile,
    ParsedFunction,
    ParsedImport,
    PythonASTParser,
    extract_python_routes,
)
from web_vuln_agent.analysis.sinks import (
    detect_sinks_in_function,
    infer_suspected_vulns,
    score_candidate,
)
from web_vuln_agent.analysis.taint import PythonTaintAnalyzer

__all__ = [
    "CallGraphSlicer",
    "DiffChange",
    "DiffImpactAnalyzer",
    "GoASTParser",
    "JavaScriptASTParser",
    "ParsedCall",
    "ParsedFile",
    "ParsedFunction",
    "ParsedImport",
    "PythonASTParser",
    "PythonTaintAnalyzer",
    "RepositoryIndex",
    "detect_sinks_in_function",
    "estimate_tokens",
    "extract_go_routes",
    "extract_js_routes",
    "extract_python_routes",
    "infer_suspected_vulns",
    "parse_unified_diff",
    "score_candidate",
]
