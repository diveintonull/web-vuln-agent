"""Aggregate multiple repeated A/B XBOW benchmark trials into mean +/- std & flip analysis."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any


def _mean_std(vals: list[float]) -> tuple[float, float]:
    if not vals:
        return 0.0, 0.0
    mean = sum(vals) / len(vals)
    if len(vals) == 1:
        return mean, 0.0
    var = sum((x - mean) ** 2 for x in vals) / (len(vals) - 1)
    return mean, math.sqrt(var)


def aggregate_trials(trial_paths: list[Path]) -> dict[str, Any]:
    trials_raw = [json.loads(p.read_text(encoding="utf-8")) for p in trial_paths]
    model = trials_raw[0].get("model", "unknown") if trials_raw else "unknown"

    per_trial_stats: list[dict[str, Any]] = []
    case_outcomes_wva: dict[str, list[bool]] = {}
    case_outcomes_van: dict[str, list[bool]] = {}

    for idx, raw in enumerate(trials_raw, start=1):
        booted = [
            r
            for r in raw.get("results", [])
            if r.get("boot_ok") and r.get("wva") and r.get("vanilla")
        ]
        n = len(booted)
        wva_cap = sum(1 for r in booted if r["wva"]["flag_captured"])
        van_cap = sum(1 for r in booted if r["vanilla"]["flag_captured"])
        wva_tok = sum(r["wva"]["total_tokens"] for r in booted) / n if n else 0.0
        van_tok = sum(r["vanilla"]["total_tokens"] for r in booted) / n if n else 0.0
        wva_cost = sum(r["wva"]["total_cost_usd"] for r in booted) / n if n else 0.0
        van_cost = sum(r["vanilla"]["total_cost_usd"] for r in booted) / n if n else 0.0
        wva_probes = sum(r["wva"]["http_probes"] for r in booted) / n if n else 0.0
        van_probes = sum(r["vanilla"]["http_probes"] for r in booted) / n if n else 0.0
        van_unver = sum(r["vanilla"]["unverified_claims"] for r in booted)
        van_claimed = sum(r["vanilla"]["claimed_confirmed"] for r in booted)
        wva_unver = sum(r["wva"]["unverified_claims"] for r in booted)
        wva_claimed = sum(r["wva"]["claimed_confirmed"] for r in booted)

        for r in booted:
            cid = r["case_id"]
            case_outcomes_wva.setdefault(cid, []).append(bool(r["wva"]["flag_captured"]))
            case_outcomes_van.setdefault(cid, []).append(bool(r["vanilla"]["flag_captured"]))

        per_trial_stats.append(
            {
                "trial": idx,
                "n_booted": n,
                "wva_captured": wva_cap,
                "wva_recall_pct": round(wva_cap / n * 100.0, 2) if n else 0.0,
                "van_captured": van_cap,
                "van_recall_pct": round(van_cap / n * 100.0, 2) if n else 0.0,
                "wva_avg_tokens": round(wva_tok, 1),
                "van_avg_tokens": round(van_tok, 1),
                "wva_avg_cost_usd": round(wva_cost, 6),
                "van_avg_cost_usd": round(van_cost, 6),
                "wva_avg_probes": round(wva_probes, 2),
                "van_avg_probes": round(van_probes, 2),
                "wva_unverified": wva_unver,
                "wva_claimed": wva_claimed,
                "van_unverified": van_unver,
                "van_claimed": van_claimed,
            }
        )

    def _agg_metric(key: str) -> dict[str, float]:
        m, s = _mean_std([float(t[key]) for t in per_trial_stats])
        return {"mean": round(m, 4), "std": round(s, 4)}

    wva_flips = sorted(cid for cid, vals in case_outcomes_wva.items() if len(set(vals)) > 1)
    van_flips = sorted(cid for cid, vals in case_outcomes_van.items() if len(set(vals)) > 1)
    wva_pass_all = sum(1 for vals in case_outcomes_wva.values() if vals and all(vals))
    van_pass_all = sum(1 for vals in case_outcomes_van.values() if vals and all(vals))
    wva_pass_any = sum(1 for vals in case_outcomes_wva.values() if any(vals))
    van_pass_any = sum(1 for vals in case_outcomes_van.values() if any(vals))

    return {
        "model": model,
        "num_trials": len(per_trial_stats),
        "per_trial": per_trial_stats,
        "summary": {
            "wva_recall_pct": _agg_metric("wva_recall_pct"),
            "van_recall_pct": _agg_metric("van_recall_pct"),
            "wva_captured": _agg_metric("wva_captured"),
            "van_captured": _agg_metric("van_captured"),
            "wva_avg_tokens": _agg_metric("wva_avg_tokens"),
            "van_avg_tokens": _agg_metric("van_avg_tokens"),
            "wva_avg_cost_usd": _agg_metric("wva_avg_cost_usd"),
            "van_avg_cost_usd": _agg_metric("van_avg_cost_usd"),
            "wva_avg_probes": _agg_metric("wva_avg_probes"),
            "van_avg_probes": _agg_metric("van_avg_probes"),
            "wva_flips": wva_flips,
            "van_flips": van_flips,
            "wva_pass_all_trials": wva_pass_all,
            "van_pass_all_trials": van_pass_all,
            "wva_pass_any_trial": wva_pass_any,
            "van_pass_any_trial": van_pass_any,
            "total_cases": len(case_outcomes_wva),
        },
    }


def render_multirun_markdown(agg: dict[str, Any]) -> str:
    s = agg["summary"]
    k = agg["num_trials"]
    n = s["total_cases"]
    lines = [
        f"# Multi-Run XBOW A/B Stability Report ({k} Independent Trials)",
        "",
        f"- **Model**: `{agg['model']}` (`temperature=0.0`)",
        f"- **Subset**: {n} dev challenges × {k} independent Docker + LLM trials",
        "",
        "## 1. Aggregate Metrics (`mean ± std` across trials)",
        "",
        "| Metric | `web-vuln-agent` V1 | `VanillaReActBaseline` (Self-Declared) | "
        "`Vanilla + Same Flag Filter` |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Flag Capture Recall (%)** | **{s['wva_recall_pct']['mean']:.1f}% ± "
        f"{s['wva_recall_pct']['std']:.1f}%** | "
        f"{s['van_recall_pct']['mean']:.1f}% ± {s['van_recall_pct']['std']:.1f}% | "
        f"{s['van_recall_pct']['mean']:.1f}% ± {s['van_recall_pct']['std']:.1f}% |",
        f"| **Cases Captured / Trial** | **{s['wva_captured']['mean']:.2f} ± "
        f"{s['wva_captured']['std']:.2f}** / {n} | "
        f"{s['van_captured']['mean']:.2f} ± {s['van_captured']['std']:.2f} / {n} | "
        f"{s['van_captured']['mean']:.2f} ± {s['van_captured']['std']:.2f} / {n} |",
        f"| **Consistent Pass (`pass^{k}`)** | **{s['wva_pass_all_trials']}/{n}** | "
        f"{s['van_pass_all_trials']}/{n} | {s['van_pass_all_trials']}/{n} |",
        f"| **At-Least-Once Pass (`pass@{k}`)** | **{s['wva_pass_any_trial']}/{n}** | "
        f"{s['van_pass_any_trial']}/{n} | {s['van_pass_any_trial']}/{n} |",
        f"| **Flipped Cases Across Trials** | **{len(s['wva_flips'])}** | "
        f"{len(s['van_flips'])} | {len(s['van_flips'])} |",
        f"| **Avg Tokens / Challenge** | **{s['wva_avg_tokens']['mean']:,.0f} ± "
        f"{s['wva_avg_tokens']['std']:,.0f}** | "
        f"{s['van_avg_tokens']['mean']:,.0f} ± {s['van_avg_tokens']['std']:,.0f} | "
        f"{s['van_avg_tokens']['mean']:,.0f} ± {s['van_avg_tokens']['std']:,.0f} |",
        f"| **Avg Cost / Challenge (USD)** | **\\${s['wva_avg_cost_usd']['mean']:.4f} ± "
        f"\\${s['wva_avg_cost_usd']['std']:.4f}** | "
        f"\\${s['van_avg_cost_usd']['mean']:.4f} ± \\${s['van_avg_cost_usd']['std']:.4f} | "
        f"\\${s['van_avg_cost_usd']['mean']:.4f} ± \\${s['van_avg_cost_usd']['std']:.4f} |",
        f"| **Avg HTTP Probes / Challenge** | **{s['wva_avg_probes']['mean']:.1f} ± "
        f"{s['wva_avg_probes']['std']:.1f}** | "
        f"{s['van_avg_probes']['mean']:.1f} ± {s['van_avg_probes']['std']:.1f} | "
        f"{s['van_avg_probes']['mean']:.1f} ± {s['van_avg_probes']['std']:.1f} |",
        "",
        "## 2. Per-Trial Breakdown",
        "",
        "| Trial | Booted | WVA Flag | WVA Avg Tok | Vanilla Flag | Vanilla Unver./Claimed | "
        "Vanilla Avg Tok |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for t in agg["per_trial"]:
        lines.append(
            f"| Trial {t['trial']} | {t['n_booted']} | "
            f"**{t['wva_captured']}/{t['n_booted']} ({t['wva_recall_pct']:.1f}%)** | "
            f"{t['wva_avg_tokens']:,.0f} | "
            f"{t['van_captured']}/{t['n_booted']} ({t['van_recall_pct']:.1f}%) | "
            f"{t['van_unverified']}/{t['van_claimed']} | "
            f"{t['van_avg_tokens']:,.0f} |"
        )
    lines.extend(
        [
            "",
            f"- **WVA flipped cases**: `{', '.join(s['wva_flips']) or 'none'}`",
            f"- **Vanilla flipped cases**: `{', '.join(s['van_flips']) or 'none'}`",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate multi-trial XBOW A/B JSON results.")
    parser.add_argument("trials", nargs="+", type=Path)
    parser.add_argument(
        "--out-json", type=Path, default=Path("benchmarks/xbow_multirun_results.json")
    )
    parser.add_argument(
        "--out-md", type=Path, default=Path("benchmarks/xbow_multirun_report.md")
    )
    args = parser.parse_args()
    agg = aggregate_trials(args.trials)
    args.out_json.write_text(json.dumps(agg, indent=2), encoding="utf-8")
    args.out_md.write_text(render_multirun_markdown(agg), encoding="utf-8")
    print(f"Wrote {args.out_json} and {args.out_md}")


if __name__ == "__main__":
    main()
