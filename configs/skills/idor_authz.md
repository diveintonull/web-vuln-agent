# Audit Skill: IDOR & Authorization Bypass

## Whitebox Audit Checklist
1. Identify the authentication decorator or middleware (e.g. `@require_auth`, `Depends(get_current_user)`) and verify what it actually enforces — authentication alone does NOT enforce object ownership.
2. Trace object identifiers from URL path parameters, query parameters, or JSON request bodies into database or service lookups.
3. Verify whether the query or handler compares `resource.owner_id == current_user.id` (or checks an explicit admin/tenant role).
4. Inspect state-changing endpoints (`PUT`, `PATCH`, `DELETE`) and indirect references (e.g. parent/child resource IDs) for missing tenant/owner scoping.

## Sandbox Verification Strategy
- Prepare two isolated user sessions (`user_a` and `user_b`) with distinct seeded records and canary values.
- Confirm `user_a` can read their own record (baseline 200).
- Send a request as `user_a` referencing `user_b`'s record ID.
- Confirm via `check_oracle(vuln_type="idor")` only when HTTP 2xx returns `user_b`'s canary value.

## Minimal Remediation Pattern
- Scope database queries by both resource ID and authenticated owner ID (`WHERE id = ? AND owner_id = ?`), or verify ownership explicitly and return HTTP `403 Forbidden` / `404 Not Found`.
- Preserve existing behavior for authorized owners and admin roles.
