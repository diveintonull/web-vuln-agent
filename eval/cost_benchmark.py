"""Multi-model accuracy, false-positive, and per-case cost (USD / CNY) comparison runner."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from eval.manifest_runner import BenchmarkSummary, ManifestSuiteRunner
from web_vuln_agent.llm.client import AsyncLLMClient, ModelRegistry


@dataclass
class ModelBenchmarkRow:
    model_name: str
    version_tag: str
    total_cases: int
    detection_rate_pct: float
    false_positive_rate_pct: float
    patch_success_rate_pct: float
    avg_tokens: float
    avg_cost_usd: float
    avg_cost_cny: float


def build_comparison_rows(
    summaries: list[BenchmarkSummary],
    registry: ModelRegistry,
) -> list[ModelBenchmarkRow]:
    rows: list[ModelBenchmarkRow] = []
    for s in summaries:
        rows.append(
            ModelBenchmarkRow(
                model_name=s.model_name,
                version_tag=s.version_tag,
                total_cases=s.total_cases,
                detection_rate_pct=round(s.detection_rate * 100.0, 1),
                false_positive_rate_pct=round(s.false_positive_rate * 100.0, 1),
                patch_success_rate_pct=round(s.patch_success_rate * 100.0, 1),
                avg_tokens=s.avg_tokens_per_case,
                avg_cost_usd=round(s.avg_cost_usd_per_case, 5),
                avg_cost_cny=registry.usd_to_rmb(s.avg_cost_usd_per_case),
            )
        )
    rows.sort(key=lambda r: (-r.detection_rate_pct, r.avg_cost_cny))
    return rows


def render_comparison_table(rows: list[ModelBenchmarkRow]) -> str:
    """Render a clean Markdown benchmark comparison table across models and versions."""
    lines = [
        "# Multi-Model Benchmark Comparison",
        "",
        "| Model | Version | Cases | Detection Rate | FP Rate | Patch Verified | "
        "Avg Tokens | Avg Cost (USD) | Avg Cost (CNY) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| `{r.model_name}` | `{r.version_tag}` | {r.total_cases} | "
            f"{r.detection_rate_pct:.1f}% | {r.false_positive_rate_pct:.1f}% | "
            f"{r.patch_success_rate_pct:.1f}% | {r.avg_tokens:,.0f} | "
            f"\\${r.avg_cost_usd:.4f} | ¥{r.avg_cost_cny:.4f} |"
        )
    return "\n".join(lines) + "\n"


async def run_multi_model_benchmark(
    manifest_path: Path,
    model_names: list[str],
    models_config: Path = Path("configs/models.yaml"),
    version_tag: str = "V1",
    output_dir: Path = Path("reports/benchmark"),
) -> list[ModelBenchmarkRow]:
    """Execute the same local benchmark manifest across multiple models and persist comparison."""
    registry = ModelRegistry.from_yaml(models_config)
    cases = ManifestSuiteRunner.load_manifest(manifest_path)
    summaries: list[BenchmarkSummary] = []

    for model_name in model_names:
        spec = registry.get(model_name)
        client = AsyncLLMClient(spec)
        runner = ManifestSuiteRunner(
            traces_dir=output_dir / "traces" / f"{model_name}-{version_tag}"
        )
        summary = await runner.run_suite(cases, client, version_tag=version_tag)
        summaries.append(summary)
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / f"{model_name}_{version_tag}.json").write_text(
            summary.to_json(), encoding="utf-8"
        )

    rows = build_comparison_rows(summaries, registry)
    (output_dir / f"comparison_{version_tag}.md").write_text(
        render_comparison_table(rows), encoding="utf-8"
    )
    return rows


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Compare models on a benchmark manifest.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--models", nargs="+", default=["deepseek-chat", "qwen-max"])
    parser.add_argument("--version", default="V1")
    args = parser.parse_args()
    asyncio.run(run_multi_model_benchmark(args.manifest, args.models, version_tag=args.version))
