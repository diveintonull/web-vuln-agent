"""Static code analysis, AST parsing, and route-to-sink slicing."""

from web_vuln_agent.analysis.callgraph import (
    CallGraphSlicer,
    RepositoryIndex,
    estimate_tokens,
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

__all__ = [
    "CallGraphSlicer",
    "ParsedCall",
    "ParsedFile",
    "ParsedFunction",
    "ParsedImport",
    "PythonASTParser",
    "RepositoryIndex",
    "detect_sinks_in_function",
    "estimate_tokens",
    "extract_python_routes",
    "infer_suspected_vulns",
    "score_candidate",
]
