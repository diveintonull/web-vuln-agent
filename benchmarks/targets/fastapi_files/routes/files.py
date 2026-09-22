"""FastAPI routes exposing Path Traversal, SSTI, and a safe listing endpoint."""

from __future__ import annotations

from auth import get_current_user
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from services.file_service import (
    list_safe_documents,
    read_document_content,
    render_custom_greeting,
)

router = APIRouter(prefix="/api/v1")


class GreetPayload(BaseModel):
    template: str


@router.get("/files/list")
async def list_files(user: dict[str, object] = Depends(get_current_user)) -> dict[str, object]:
    """Safe endpoint listing seeded documents."""
    return {"user": user["username"], "files": list_safe_documents()}


@router.get("/files/read")
async def read_file(
    name: str,
    user: dict[str, object] = Depends(get_current_user),
) -> dict[str, object]:
    """Read a document by filename (deliberate Path Traversal)."""
    try:
        content = read_document_content(name)
    except OSError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"user": user["username"], "name": name, "content": content}


@router.post("/greet")
async def greet_user(
    payload: GreetPayload,
    user: dict[str, object] = Depends(get_current_user),
) -> dict[str, object]:
    """Render a custom greeting template (deliberate SSTI)."""
    rendered = render_custom_greeting(payload.template, str(user["username"]))
    return {"message": rendered}
