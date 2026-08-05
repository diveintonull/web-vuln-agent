# Audit Skill: SQL Injection & NoSQL Injection

## Whitebox Audit Checklist
1. Inspect every database sink (`execute`, `executemany`, `raw`, `text`, ORM filter/query builders) reachable from route parameters.
2. Flag string formatting (`f"..."`, `%`, `.format()`, string concatenation `+`) used to construct SQL clauses (`WHERE`, `ORDER BY`, `LIKE`, `LIMIT`).
3. Check for unvalidated dict/operator passthrough in NoSQL queries (e.g. `$ne`, `$gt`, `$regex` from raw JSON body).
4. Confirm whether any sanitization or allowlist middleware intercepts the parameter before reaching the sink.

## Sandbox Verification Strategy
- First capture a clean baseline request and response (`baseline_body`, `baseline_ms`) using benign input.
- Probe with controlled sandbox input targeting seeded canary rows or harmless syntax/boolean checks.
- Confirm via `check_oracle(vuln_type="sqli")` using strict differential evidence (canary row absent from baseline, database syntax error absent from baseline, or deterministic time delta).

## Minimal Remediation Pattern
- Replace string-interpolated SQL with parameterized placeholders (`?`, `%s`, or bound named parameters).
- For dynamic identifiers (`ORDER BY` column names), enforce a strict static allowlist mapping.
