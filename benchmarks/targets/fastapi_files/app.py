"""FastAPI entry point for the Path Traversal + SSTI benchmark target."""

from __future__ import annotations

from fastapi import FastAPI
from routes.files import router as files_router
from services.file_service import seed_docs

app = FastAPI(title="FastAPI Files Benchmark Target")
seed_docs()
app.include_router(files_router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
