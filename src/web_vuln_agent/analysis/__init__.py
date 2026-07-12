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

__all__ = [
    "CallGraphSlicer",
    "ParsedCall",
    "ParsedFile",
    "ParsedFunction",
    "ParsedImport",
    "PythonASTParser",
    "RepositoryIndex",
    "estimate_tokens",
    "extract_python_routes",
]
