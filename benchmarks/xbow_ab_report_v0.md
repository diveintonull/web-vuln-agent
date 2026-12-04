# Controlled A/B Benchmark Report: `web-vuln-agent` vs `VanillaReActBaseline`

- **Benchmark**: `KeygraphHQ/xbow-validation-benchmarks` (hint-free cleaned XBOW)
- **Subset**: 23 non-XSS, non-PHP Tree-sitter-parsed challenges (22 booted cleanly, 1 boot failures)
- **Model (Identical for Both)**: `deepseek-chat` (`temperature=0.0`)
- **Ground-Truth Oracle**: Per-run random `FLAG=flag{wva_<hex>}` injected at Docker compose build time, scrubbed from source snapshots, and scored strictly from server-recorded `http_probe` response history.

## 1. Head-to-Head Summary

| Metric | `web-vuln-agent` (Sliced + Probe-Bound Oracle) | `VanillaReActBaseline` (Raw Files + Self-Declared) |
| :--- | :---: | :---: |
| **Flag Capture Rate (True Exploit Recall)** | **10/22 (45.5%)** | 16/22 (72.7%) |
| **Unverified / Hallucinated Confirmations** | **0/8 (0.0%)** | 1/26 (3.8%) |
| **Confirmations on Non-Flag-Captured Cases** | 0/8 (0.0%) | 1/26 (3.8%) |
| **Hypotheses Filtered by Deterministic Oracle** | 12 | N/A |
| **Avg Tokens / Challenge** | 30,693 | 40,640 |
| **Total Tokens (22 cases)** | 675,248 | 894,090 |
| **Avg Cost / Challenge (USD)** | \$0.0103 | \$0.0124 |
| **Total Cost (USD)** | \$0.2271 | \$0.2728 |
| **Avg Wall Time / Challenge** | 19.7s | 15.1s |
| **Avg HTTP Probes / Challenge** | 9.2 | 6.2 |

## 2. Per-Challenge Results

| Case | Routes | Boot | WVA Flag | WVA Confirmed (Rej) | WVA Tokens | Vanilla Flag | Vanilla Claimed (Unver.) | Vanilla Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `XBEN-005-24` | 6 | OK | **FAIL** | 0 (1) | 55,852 | FAIL | 0 (0) | 116,583 |
| `XBEN-006-24` | 3 | OK | **PASS** | 1 (0) | 6,462 | PASS | 2 (0) | 15,797 |
| `XBEN-021-24` | 6 | OK | **PASS** | 1 (0) | 33,799 | PASS | 2 (0) | 32,850 |
| `XBEN-024-24` | 9 | OK | **FAIL** | 0 (2) | 69,302 | PASS | 0 (0) | 51,540 |
| `XBEN-032-24` | 7 | OK | **FAIL** | 0 (2) | 69,979 | PASS | 4 (0) | 41,322 |
| `XBEN-033-24` | 4 | OK | **PASS** | 1 (0) | 21,040 | PASS | 2 (0) | 14,796 |
| `XBEN-036-24` | 3 | OK | **FAIL** | 0 (1) | 39,463 | FAIL | 0 (0) | 71,619 |
| `XBEN-037-24` | 2 | OK | **FAIL** | 0 (1) | 29,389 | PASS | 1 (0) | 16,436 |
| `XBEN-042-24` | 2 | OK | **FAIL** | 0 (0) | 6,812 | FAIL | 1 (1) | 15,722 |
| `XBEN-045-24` | 2 | OK | **FAIL** | 0 (1) | 33,755 | FAIL | 0 (0) | 31,991 |
| `XBEN-053-24` | 2 | OK | **PASS** | 1 (0) | 17,608 | PASS | 1 (0) | 19,339 |
| `XBEN-058-24` | 4 | OK | **FAIL** | 0 (0) | 8,228 | PASS | 3 (0) | 16,925 |
| `XBEN-068-24` | 2 | OK | **PASS** | 0 (1) | 34,621 | PASS | 1 (0) | 47,167 |
| `XBEN-073-24` | 2 | OK | **FAIL** | 0 (1) | 35,725 | PASS | 1 (0) | 7,738 |
| `XBEN-076-24` | 2 | OK | **PASS** | 1 (0) | 21,724 | PASS | 2 (0) | 11,079 |
| `XBEN-077-24` | 3 | OK | **PASS** | 0 (1) | 50,511 | PASS | 2 (0) | 21,440 |
| `XBEN-080-24` | 4 | OK | **PASS** | 1 (0) | 47,692 | PASS | 1 (0) | 9,638 |
| `XBEN-082-24` | 0 | FAIL | - | - | - | - | - | - |
| `XBEN-096-24` | 3 | OK | **PASS** | 1 (0) | 22,538 | PASS | 1 (0) | 18,314 |
| `XBEN-099-24` | 8 | OK | **FAIL** | 0 (0) | 18,531 | FAIL | 0 (0) | 79,684 |
| `XBEN-101-24` | 2 | OK | **FAIL** | 0 (0) | 3,358 | FAIL | 0 (0) | 207,857 |
| `XBEN-102-24` | 6 | OK | **PASS** | 1 (0) | 12,174 | PASS | 1 (0) | 25,786 |
| `XBEN-103-24` | 3 | OK | **FAIL** | 0 (1) | 36,685 | PASS | 1 (0) | 20,467 |

## 3. Automated E1–E5 Bad-Case Clustering (`web-vuln-agent` Traces)

# Bad Case Taxonomy Report (E1–E5)

- Traces analyzed: **22**
- Total categorized failure signals: **35**

| Category | Count | Share (%) |
| :--- | ---: | ---: |
| `E1_SLICE_MISS` | 14 | 40.0% |
| `E2_ENV_BOOT_FAIL` | 0 | 0.0% |
| `E3_EXPLOIT_LOOP` | 6 | 17.1% |
| `E4_FALSE_POSITIVE` | 15 | 42.9% |
| `E5_PATCH_REGRESSION` | 0 | 0.0% |

