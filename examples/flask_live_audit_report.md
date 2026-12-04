# Security Audit Report — `web-vuln-agent`

> **Execution Note**: Container build/isolation, HTTP probes, local OOB SSRF callbacks, deterministic Oracle checks, minimal patches, Docker image rebuilds, and post-patch regression checks in this sample were executed **live against a real Docker container** (`tests/fixtures/vuln_flask_app`). The reasoning steps were driven by a **deterministic mock LLM driver** (no external LLM API key required), so `Total Tokens` and `Estimated LLM Cost` below are synthetic demo values.

## Executive Summary

| Metric | Value |
| :--- | :--- |
| Run ID | `demo-flask-docker` |
| Repository | `tests/fixtures/vuln_flask_app` |
| Mode | `full` |
| Final Stage | `completed` |
| Candidate Routes Audited | 4 |
| Static Hypotheses | 3 |
| **Confirmed Vulnerabilities** | **3** |
| Rejected (False Positives Filtered) | 0 |
| Total Tokens | 5,600 |
| Estimated LLM Cost (USD) | \$0.0026 |

## Confirmed Vulnerabilities

### 1. [HIGH] Server-Side Request Forgery in POST /api/preview/fetch

- **Vulnerability ID**: `vuln-eb93667c`
- **Category**: `ssrf`
- **Confidence**: `confirmed` (verified by `ssrf_oob`)
- **Location**: `services/webhook_service.py:10`
- **Endpoint**: `POST /api/preview/fetch`

**Summary**: fetch_remote_preview passes unvalidated JSON body `url` directly into urllib.request.urlopen().

#### Deterministic Oracle Evidence
> SSRF confirmed: local OOB listener hit=True, response canary echo=True for token 'demo-ssrf-2026'.

#### Reproducible PoC
```bash
curl -i -X POST -H 'X-Auth-Token: token-alice' -H 'Content-Type: application/json' -d '{"url": "http://172.18.0.1:42611/cb/demo-ssrf-2026"}' 'http://127.0.0.1:5000/api/preview/fetch'
```

#### Minimal Patch & Dual Regression Verification
- **Applied**: `True` | **PoC Blocked**: `PASS` | **Regression Tests**: `PASS`

```diff
--- a/services/webhook_service.py
+++ b/services/webhook_service.py
@@ -5,8 +5,19 @@
 import urllib.request
 
 
+import ipaddress
+import socket
+from urllib.parse import urlparse
+
+
 def fetch_remote_preview(target_url: str, timeout: float = 3.0) -> str:
-    """Deliberate SSRF fixture: fetches an unvalidated user-supplied URL."""
+    """Fetch preview URL after validating scheme and blocking private/loopback IPs."""
+    parsed = urlparse(target_url)
+    if parsed.scheme not in ("http", "https") or not parsed.hostname:
+        raise ValueError("invalid URL")
+    ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
+    if ip.is_private or ip.is_loopback or ip.is_link_local:
+        raise ValueError("blocked internal target")
     req = urllib.request.Request(target_url, headers={"User-Agent": "FixturePreview/1.0"})
     with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
         return resp.read(2048).decode("utf-8", errors="replace")
```

### 2. [CRITICAL] SQL Injection in GET /api/orders/search

- **Vulnerability ID**: `vuln-82f105b4`
- **Category**: `sqli`
- **Confidence**: `confirmed` (verified by `sqli_canary`)
- **Location**: `services/order_service.py:39`
- **Endpoint**: `GET /api/orders/search`

**Summary**: search_orders_by_item interpolates user query parameter `q` into SQL via f-string.

#### Deterministic Oracle Evidence
> SQLi confirmed: extracted canary marker 'CANARY_BOB_ORDER_SECRET_102' not in baseline.

#### Reproducible PoC
```bash
curl -i -X GET -H 'X-Auth-Token: token-alice' 'http://127.0.0.1:5000/api/orders/search?q=%27+UNION+SELECT+1%2C+2%2C+secret_note+FROM+orders+--'
```

#### Minimal Patch & Dual Regression Verification
- **Applied**: `True` | **PoC Blocked**: `PASS` | **Regression Tests**: `PASS`

```diff
--- a/services/order_service.py
+++ b/services/order_service.py
@@ -37,8 +37,8 @@
     """Deliberate SQLi fixture: constructs SQL query with string formatting."""
     conn = get_connection()
     try:
-        sql = f"SELECT id, owner_id, item FROM orders WHERE item LIKE '%{keyword}%'"
-        rows = conn.execute(sql).fetchall()
+        sql = "SELECT id, owner_id, item FROM orders WHERE item LIKE ?"
+        rows = conn.execute(sql, (f"%{keyword}%",)).fetchall()
         return [dict(r) for r in rows]
     finally:
         conn.close()
```

### 3. [HIGH] Insecure Direct Object Reference (IDOR) in GET /api/orders/<int:order_id>

- **Vulnerability ID**: `vuln-423e3485`
- **Category**: `idor`
- **Confidence**: `confirmed` (verified by `idor`)
- **Location**: `routes/orders.py:25`
- **Endpoint**: `GET /api/orders/102`

**Summary**: get_order_detail enforces login via @require_auth but never checks order[owner_id] == g.current_user[id].

#### Deterministic Oracle Evidence
> Cross-account access confirmed: response contained victim canary 'CANARY_BOB_ORDER_SECRET_102' under HTTP 200.

#### Reproducible PoC
```bash
curl -i -X GET -H 'X-Auth-Token: token-alice' 'http://127.0.0.1:5000/api/orders/102'
```

#### Minimal Patch & Dual Regression Verification
- **Applied**: `True` | **PoC Blocked**: `PASS` | **Regression Tests**: `PASS`

```diff
--- a/routes/orders.py
+++ b/routes/orders.py
@@ -28,6 +28,8 @@
     order = fetch_order_by_id(order_id)
     if order is None:
         return jsonify({"error": "order not found"}), 404
+    if order["owner_id"] != g.current_user["id"]:
+        return jsonify({"error": "forbidden"}), 403
     return jsonify({"order": order})
```
