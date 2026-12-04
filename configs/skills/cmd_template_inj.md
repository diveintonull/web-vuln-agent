# Audit Skill: Command Injection, SSTI & Deserialization

## Whitebox Audit Checklist
1. Locate sinks calling `os.system`, `os.popen`, `subprocess.*(..., shell=True)`, `eval`, `exec`, `render_template_string`, `jinja2.Template`, `pickle.loads`, or unsafe `yaml.load`.
2. Trace whether untrusted request input reaches command strings, template source strings, or deserialized byte streams.
3. Distinguish safe parameterized `subprocess.run(["cmd", arg], shell=False)` from shell-interpreted strings or dangerous argument injection.

## Sandbox Verification Strategy
- For Command Injection / Deserialization: execute a safe read command to surface the sandbox's seeded canary/flag target (e.g. `/tmp/canary_secret` or the flag/secret path configured in `Dockerfile` / startup scripts) and verify via `check_oracle(vuln_type="cmd_injection")`.
- For SSTI: submit a benign arithmetic template expression (e.g. `17*289`) and confirm via `check_oracle(vuln_type="ssti")` that the evaluated value appears without the raw expression.

## Minimal Remediation Pattern
- Replace `shell=True` / `os.system` with `subprocess.run([...], shell=False)` and strict input allowlists.
- Render templates from static files rather than interpolating untrusted input into `render_template_string`.
- Replace `pickle.loads` / `yaml.load` with `json.loads` / `yaml.safe_load`.
