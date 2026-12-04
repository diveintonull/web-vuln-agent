"""Unified OpenAI-compatible async LLM client with token and cost accounting."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml  # type: ignore[import-untyped]
from openai import AsyncOpenAI

from web_vuln_agent.config import load_dotenv_file


@dataclass
class ModelSpec:
    name: str
    provider: str
    model_id: str
    base_url: str
    api_key_env: str
    input_price_per_1m_usd: float
    output_price_per_1m_usd: float
    max_context_tokens: int = 64000

    def compute_cost_usd(self, prompt_tokens: int, completion_tokens: int) -> float:
        in_cost = (prompt_tokens / 1_000_000.0) * self.input_price_per_1m_usd
        out_cost = (completion_tokens / 1_000_000.0) * self.output_price_per_1m_usd
        return round(in_cost + out_cost, 6)


@dataclass
class LLMUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0

    def add(self, other: LLMUsage) -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.total_tokens += other.total_tokens
        self.cost_usd = round(self.cost_usd + other.cost_usd, 6)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    content: str
    model: str
    usage: LLMUsage = field(default_factory=LLMUsage)
    latency_ms: float = 0.0
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_tool_calls: list[dict[str, Any]] = field(default_factory=list)


class LLMClientProtocol(Protocol):
    """Protocol allowing real AsyncLLMClient or deterministic mock clients in tests."""

    model_name: str
    total_usage: LLMUsage

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse: ...


class ModelRegistry:
    """Loads multi-model definitions and pricing from configs/models.yaml."""

    def __init__(self, models: dict[str, ModelSpec], usd_to_cny: float = 7.25) -> None:
        self.models = models
        self.usd_to_cny = usd_to_cny

    @classmethod
    def from_yaml(cls, path: Path) -> ModelRegistry:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        usd_to_cny = float(data.get("usd_to_cny", 7.25))
        specs: dict[str, ModelSpec] = {}
        for name, raw in (data.get("models") or {}).items():
            specs[name] = ModelSpec(
                name=name,
                provider=str(raw.get("provider", "openai-compatible")),
                model_id=str(raw.get("model_id", name)),
                base_url=str(raw.get("base_url", "https://api.openai.com/v1")),
                api_key_env=str(raw.get("api_key_env", "OPENAI_API_KEY")),
                input_price_per_1m_usd=float(raw.get("input_price_per_1m_usd", 0.0)),
                output_price_per_1m_usd=float(raw.get("output_price_per_1m_usd", 0.0)),
                max_context_tokens=int(raw.get("max_context_tokens", 64000)),
            )
        return cls(models=specs, usd_to_cny=usd_to_cny)

    def get(self, name: str) -> ModelSpec:
        if name not in self.models:
            available = ", ".join(sorted(self.models))
            raise KeyError(f"Unknown model '{name}'. Available: {available}")
        return self.models[name]

    def usd_to_rmb(self, usd: float) -> float:
        return round(usd * self.usd_to_cny, 4)


class AsyncLLMClient:
    """OpenAI-compatible async chat client with automatic token & cost accounting."""

    def __init__(
        self,
        spec: ModelSpec,
        api_key: str | None = None,
        client: AsyncOpenAI | None = None,
    ) -> None:
        self.spec = spec
        self.model_name = spec.name
        self.total_usage = LLMUsage()
        load_dotenv_file()
        resolved_key = api_key or os.environ.get(spec.api_key_env, "")
        self._client = client or AsyncOpenAI(
            api_key=resolved_key or "EMPTY",
            base_url=spec.base_url,
            timeout=60.0,
        )

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.spec.model_id,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if response_format is not None:
            kwargs["response_format"] = response_format
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = tool_choice or "auto"

        start = time.monotonic()
        completion = await self._client.chat.completions.create(**kwargs)
        latency_ms = round((time.monotonic() - start) * 1000.0, 2)

        choice = completion.choices[0]
        content = choice.message.content or ""

        parsed_tool_calls: list[ToolCall] = []
        raw_tool_calls: list[dict[str, Any]] = []
        for tc in choice.message.tool_calls or []:
            fn = getattr(tc, "function", None)
            if fn is None:
                continue
            raw_args = getattr(fn, "arguments", "{}") or "{}"
            try:
                args_dict = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                if not isinstance(args_dict, dict):
                    args_dict = {}
            except json.JSONDecodeError:
                args_dict = {}
            tc_id = str(getattr(tc, "id", ""))
            tc_name = str(getattr(fn, "name", ""))
            parsed_tool_calls.append(ToolCall(id=tc_id, name=tc_name, arguments=args_dict))
            raw_tool_calls.append(
                {
                    "id": tc_id,
                    "type": "function",
                    "function": {"name": tc_name, "arguments": json.dumps(args_dict)},
                }
            )

        raw_usage = completion.usage
        prompt_tokens = int(raw_usage.prompt_tokens) if raw_usage else 0
        completion_tokens = int(raw_usage.completion_tokens) if raw_usage else 0
        total_tokens = (
            int(raw_usage.total_tokens) if raw_usage else prompt_tokens + completion_tokens
        )
        cost_usd = self.spec.compute_cost_usd(prompt_tokens, completion_tokens)
        usage = LLMUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cost_usd=cost_usd,
        )
        self.total_usage.add(usage)

        return LLMResponse(
            content=content,
            model=self.spec.model_id,
            usage=usage,
            latency_ms=latency_ms,
            tool_calls=parsed_tool_calls,
            raw_tool_calls=raw_tool_calls,
        )
