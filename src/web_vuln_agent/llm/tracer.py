"""Structured JSONL execution tracer compatible with mcp-guard telemetry format."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class TraceEvent(BaseModel):
    run_id: str
    seq: int
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    actor: str
    event_type: str
    tool_name: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    result_summary: dict[str, Any] = Field(default_factory=dict)
    status: str = "ok"
    latency_ms: float = 0.0
    tokens: int = 0
    cost_usd: float = 0.0
    error: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExecutionTracer:
    """Appends structured agent and MCP tool call events to a JSONL trace file."""

    def __init__(self, run_id: str, trace_path: Path) -> None:
        self.run_id = run_id
        self.trace_path = trace_path
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self.events: list[TraceEvent] = []

    def record(
        self,
        *,
        actor: str,
        event_type: str,
        tool_name: str = "",
        arguments: dict[str, Any] | None = None,
        result_summary: dict[str, Any] | None = None,
        status: str = "ok",
        latency_ms: float = 0.0,
        tokens: int = 0,
        cost_usd: float = 0.0,
        error: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> TraceEvent:
        self._seq += 1
        event = TraceEvent(
            run_id=self.run_id,
            seq=self._seq,
            actor=actor,
            event_type=event_type,
            tool_name=tool_name,
            arguments=arguments or {},
            result_summary=result_summary or {},
            status=status,
            latency_ms=latency_ms,
            tokens=tokens,
            cost_usd=cost_usd,
            error=error,
            metadata=metadata or {},
        )
        self.events.append(event)
        with self.trace_path.open("a", encoding="utf-8") as fp:
            fp.write(event.model_dump_json() + "\n")
        return event


def load_trace(path: Path) -> list[TraceEvent]:
    """Load all TraceEvent records from an execution JSONL file."""
    if not path.is_file():
        return []
    events: list[TraceEvent] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            events.append(TraceEvent.model_validate_json(stripped))
    return events
