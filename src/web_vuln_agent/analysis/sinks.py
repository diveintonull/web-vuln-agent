"""Sensitive sink detection and risk prioritization for web routes."""

from __future__ import annotations

import re

from web_vuln_agent.analysis.parser import ParsedFunction
from web_vuln_agent.models import RouteInfo, SinkHit, VulnType

_SINK_PATTERNS: dict[str, tuple[str, ...]] = {
    "sql": (
        ".execute",
        ".executemany",
        ".executescript",
        ".raw",
        ".query",
        ".queryrow",
        ".exec",
        "sqlalchemy.text",
        "cursor.execute",
    ),
    "http": (
        "urlopen",
        "urlretrieve",
        "urllib.request",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.request",
        "session.get",
        "session.post",
        "aiohttp.clientsession",
        "http.get",
        "http.post",
        "http.newrequest",
        "axios.get",
        "axios.post",
        "fetch",
    ),
    "exec": (
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "exec.command",
        "child_process.exec",
        "eval",
        "exec",
    ),
    "file": (
        "open",
        "send_file",
        "send_from_directory",
        ".read_text",
        ".read_bytes",
        ".write_text",
        "shutil.copy",
        "os.readfile",
        "ioutil.readfile",
        "os.open",
        "fs.readfile",
        "fs.readfilesync",
        "etree.fromstring",
        "etree.parse",
        "etree.xmlparser",
        "minidom.parse",
        "minidom.parsestring",
    ),
    "template": (
        "render_template_string",
        "jinja2.template",
        "template",
        "from_string",
    ),
    "deserialization": (
        "pickle.loads",
        "pickle.load",
        "yaml.load",
        "marshal.loads",
    ),
}

_PATH_ID_RE = re.compile(r"(?:<[^:>]*:?\w*id\w*>|\{\w*id\w*\}|:\w*id\w*)", re.IGNORECASE)

_CATEGORY_WEIGHTS: dict[str, float] = {
    "exec": 9.5,
    "deserialization": 9.0,
    "template": 8.5,
    "sql": 8.0,
    "http": 7.5,
    "file": 7.0,
}


def detect_sinks_in_function(fn: ParsedFunction) -> list[SinkHit]:
    """Identify sensitive sink calls inside a parsed function."""
    hits: list[SinkHit] = []
    for call in fn.calls:
        callee_lower = call.callee.lower()
        for category, patterns in _SINK_PATTERNS.items():
            matched = False
            for pat in patterns:
                if pat.startswith("."):
                    if callee_lower.endswith(pat):
                        matched = True
                        break
                elif callee_lower == pat or callee_lower.endswith(f".{pat}"):
                    matched = True
                    break
            if matched:
                hits.append(
                    SinkHit(
                        category=category,
                        expression=call.expression,
                        file_path=fn.file_path,
                        line=call.line,
                        function_name=fn.qualname,
                    )
                )
                break
    return hits


def infer_suspected_vulns(route: RouteInfo, sinks: list[SinkHit]) -> list[VulnType]:
    """Infer candidate vulnerability classes from route shape and reachable unsafe sinks."""
    unsafe_sinks = [s for s in sinks if not s.is_parameterized]
    categories = {s.category for s in unsafe_sinks}
    vulns: list[VulnType] = []

    if _PATH_ID_RE.search(route.path) or any("id" in p.lower() for p in route.parameters):
        vulns.append(VulnType.IDOR)
    if "sql" in categories:
        vulns.append(VulnType.SQLI)
    if "http" in categories:
        vulns.append(VulnType.SSRF)
    if "file" in categories:
        vulns.append(VulnType.PATH_TRAVERSAL)
    if "exec" in categories:
        vulns.append(VulnType.CMD_INJECTION)
    if "template" in categories:
        vulns.append(VulnType.SSTI)
    if "deserialization" in categories:
        vulns.append(VulnType.DESERIALIZATION)

    if not route.auth_decorators and route.path != "/health" and unsafe_sinks:
        vulns.append(VulnType.AUTHZ_BYPASS)

    return vulns


def score_candidate(route: RouteInfo, sinks: list[SinkHit], has_auth: bool) -> float:
    """Compute heuristic risk score prioritizing tainted/unsafe sinks over parameterized ones."""
    score = 0.0
    seen_categories: set[str] = set()
    for sink in sinks:
        if sink.is_parameterized:
            continue
        if sink.category not in seen_categories:
            score += _CATEGORY_WEIGHTS.get(sink.category, 4.0)
            seen_categories.add(sink.category)
        else:
            score += 0.5
        if sink.tainted:
            score += 2.0

    if _PATH_ID_RE.search(route.path):
        score += 3.5
    if route.method in ("POST", "PUT", "DELETE", "PATCH"):
        score += 1.5
    if not has_auth and route.path not in ("/health", "/healthz", "/metrics"):
        score += 2.0

    return round(score, 2)
