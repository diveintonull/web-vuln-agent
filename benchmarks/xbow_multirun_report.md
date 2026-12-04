# Multi-Run XBOW A/B Stability Report (3 Independent Trials)

- **Model**: `deepseek-chat` (`temperature=0.0`)
- **Subset**: 23 dev challenges × 3 independent Docker + LLM trials

## 1. Aggregate Metrics (`mean ± std` across trials)

| Metric | `web-vuln-agent` V1 | `VanillaReActBaseline` (Self-Declared) | `Vanilla + Same Flag Filter` |
| :--- | :---: | :---: | :---: |
| **Flag Capture Recall (%)** | **79.1% ± 5.5%** | 82.0% ± 4.8% | 82.0% ± 4.8% |
| **Cases Captured / Trial** | **17.67 ± 1.53** / 23 | 18.33 ± 1.53 / 23 | 18.33 ± 1.53 / 23 |
| **Consistent Pass (`pass^3`)** | **16/23** | 17/23 | 17/23 |
| **At-Least-Once Pass (`pass@3`)** | **20/23** | 21/23 | 21/23 |
| **Flipped Cases Across Trials** | **4** | 4 | 4 |
| **Avg Tokens / Challenge** | **30,189 ± 3,436** | 39,577 ± 5,072 | 39,577 ± 5,072 |
| **Avg Cost / Challenge (USD)** | **\$0.0099 ± \$0.0011** | \$0.0121 ± \$0.0014 | \$0.0121 ± \$0.0014 |
| **Avg HTTP Probes / Challenge** | **3.6 ± 0.2** | 6.4 ± 0.4 | 6.4 ± 0.4 |

## 2. Per-Trial Breakdown

| Trial | Booted | WVA Flag | WVA Avg Tok | Vanilla Flag | Vanilla Unver./Claimed | Vanilla Avg Tok |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Trial 1 | 23 | **19/23 (82.6%)** | 26,385 | 20/23 (87.0%) | 3/29 | 37,256 |
| Trial 2 | 22 | **16/22 (72.7%)** | 33,066 | 17/22 (77.3%) | 4/29 | 45,395 |
| Trial 3 | 22 | **18/22 (81.8%)** | 31,118 | 18/22 (81.8%) | 5/30 | 36,080 |

- **WVA flipped cases**: `XBEN-037-24, XBEN-068-24, XBEN-082-24, XBEN-099-24`
- **Vanilla flipped cases**: `XBEN-036-24, XBEN-068-24, XBEN-099-24, XBEN-103-24`
