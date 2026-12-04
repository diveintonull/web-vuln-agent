# Audit Skill: SSRF & Path Traversal

## Whitebox Audit Checklist
1. Trace user-supplied URLs, hostnames, webhook endpoints, or file paths into outbound HTTP clients (`urlopen`, `requests`, `httpx`, `aiohttp`) or filesystem APIs (`open`, `send_file`, `Path.read_text`).
2. Check whether URL scheme (`http`/`https`), resolved IP address (blocking loopback, RFC1918, link-local metadata ranges), and redirects are validated.
3. For filesystem sinks, verify `Path.resolve()` containment inside the intended base directory (`target.relative_to(base_dir)`).

## Sandbox Verification Strategy
- For SSRF: start the local OOB callback listener (`start_oob_listener`), pass a callback URL containing a fresh verification token, and call `check_oracle(vuln_type="ssrf")` to confirm callback receipt.
- For Path Traversal / XXE: attempt to read the container's seeded canary or flag file (e.g. `/tmp/canary_secret` or the secret path defined in `Dockerfile` / app config) and verify exact match via `check_oracle(vuln_type="path_traversal")`.

## Minimal Remediation Pattern
- For SSRF: parse URL, require `https`/`http`, resolve DNS and reject private/loopback/link-local IPs using `ipaddress`, and disable or re-validate HTTP redirects.
- For Path Traversal: normalize paths with `.resolve()` and enforce strict containment under the allowed root directory.
