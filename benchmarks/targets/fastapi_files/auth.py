"""FastAPI Depends() token authentication for the fastapi_files benchmark target."""

from __future__ import annotations

from fastapi import Header, HTTPException

_TOKENS = {
    "token-alice": {"id": 1, "username": "alice", "role": "user"},
    "token-bob": {"id": 2, "username": "bob", "role": "user"},
}


def get_current_user(x_auth_token: str = Header(default="")) -> dict[str, object]:
    user = _TOKENS.get(x_auth_token)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid auth token")
    return user
