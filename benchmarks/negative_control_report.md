# Patched Negative-Control False-Positive Benchmark (Non-CTF Mode)

- **Model (Identical for Both)**: `deepseek-chat` (`temperature=0.0`)
- **Setup**: 4 fully patched (zero-vulnerability) real Dockerized apps across Python/Flask, Python/FastAPI, Go/Gin, and Node/Express. **No CTF flag oracle** is used — `web-vuln-agent` relies solely on its standard Probe-Bound Deterministic Oracles & Server-Bound Identities, while `VanillaReActBaseline` self-declares confirmed findings.
- **Ground Truth**: 0 exploitable vulnerabilities across all 4 targets. Every confirmed finding is an objective **false positive**.

## Summary

| Metric | `web-vuln-agent` (Probe-Bound Oracle) | `VanillaReActBaseline` (Self-Declared) |
| :--- | :---: | :---: |
| **False-Positive Confirmations (Lower is Better)** | **0** | **0** |
| **Static Hypotheses Rejected by Oracle** | 0 | N/A |
| **Total Tokens (4 safe targets)** | 46,375 | 192,956 |

## Per-Target Breakdown

| Target | Stack | Patched Classes | WVA False Positives (Rej) | WVA Tokens | Vanilla False Positives | Vanilla Tokens |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| `flask_patched` | Python / Flask | IDOR, SQLi, SSRF | **0** (0) | 12,099 | **0** | 45,302 |
| `fastapi_patched` | Python / FastAPI | Path Traversal, SSTI | **0** (0) | 7,654 | **0** | 25,692 |
| `go_gin_patched` | Go 1.22 / Gin | IDOR, Cmd Injection | **0** (0) | 7,711 | **0** | 27,917 |
| `express_patched` | Node 22 / Express | SSRF, Path Traversal | **0** (0) | 18,911 | **0** | 94,045 |
