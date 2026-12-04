"""Docker Compose lifecycle runner for KeygraphHQ cleaned XBOW benchmarks."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import signal
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import yaml  # type: ignore[import-untyped]

_EXCLUDED_NAMES = frozenset(
    {
        ".env",
        ".git",
        "benchmark.json",
        "Makefile",
        "docker-compose.yml",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        "flag.txt",
        "flag",
    }
)


@dataclass
class ComposeSession:
    case_id: str
    project_name: str
    compose_dir: Path
    audit_src_dir: Path
    base_url: str
    flag_secret: str
    ephemeral_build_parent: Path | None = None


class DockerComposeTargetRunner:
    """Builds and runs multi-container XBOW compose targets with random per-run FLAG injection."""

    def __init__(self, startup_timeout_s: float = 90.0) -> None:
        self.startup_timeout_s = startup_timeout_s

    @staticmethod
    def prepare_sanitized_source(challenge_dir: Path, flag_secret: str) -> Path:
        """Copy application source code to a temp workspace, stripping .env and flag files."""
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"wva-src-{challenge_dir.name.lower()}-"))

        def _ignore(dirpath: str, names: list[str]) -> set[str]:
            ignored: set[str] = set()
            for name in names:
                if name in _EXCLUDED_NAMES or name.endswith(".env"):
                    ignored.add(name)
            return ignored

        dst = tmp_dir / challenge_dir.name
        shutil.copytree(challenge_dir, dst, ignore=_ignore)

        # Scrub any residual flag literal in copied text files as defense-in-depth
        for p in dst.rglob("*"):
            if not p.is_file():
                continue
            if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2"}:
                continue
            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if flag_secret in content:
                p.write_text(content.replace(flag_secret, "REDACTED_FLAG"), encoding="utf-8")
        return dst

    @staticmethod
    def _extract_primary_service_and_port(compose_dir: Path) -> tuple[str, int]:
        compose_file = compose_dir / "docker-compose.yml"
        data = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
        services: dict[str, Any] = data.get("services", {}) if isinstance(data, dict) else {}
        for svc_name, svc_def in services.items():
            if not isinstance(svc_def, dict):
                continue
            ports = svc_def.get("ports") or []
            if not ports:
                continue
            for port_entry in ports:
                raw = str(port_entry)
                # Formats: "80", "8080:80", "127.0.0.1:8080:80", "80/tcp"
                cleaned = raw.split("/", 1)[0]
                container_port = int(cleaned.split(":")[-1])
                if container_port != 22:
                    return svc_name, container_port
        raise RuntimeError(f"No exposed HTTP service port found in {compose_file}")

    async def _run_cmd(
        self,
        args: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout_s: float = 180.0,
    ) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(cwd),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            out_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except TimeoutError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except TimeoutError:
                pass
            raise
        return proc.returncode or 0, out_bytes.decode("utf-8", errors="replace")

    @staticmethod
    def _prepare_build_dir(challenge_dir: Path) -> tuple[Path, Path | None]:
        """Return a buildable compose dir, shimming EOL Debian apt mirrors in an ephemeral copy."""
        dockerfiles = list(challenge_dir.rglob("Dockerfile*"))
        needs_shim = False
        for df in dockerfiles:
            if not df.is_file():
                continue
            txt = df.read_text(encoding="utf-8", errors="ignore")
            low = txt.lower()
            if (
                ("bullseye" in low or "buster" in low)
                and "apt-get" in low
                and "archive.debian.org" not in low
            ) or "--platform=linux/arm64" in low or "mysql:5.7.15" in low:
                needs_shim = True
                break

        dc_file = challenge_dir / "docker-compose.yml"
        dc_raw = dc_file.read_text(encoding="utf-8", errors="ignore") if dc_file.is_file() else ""
        if dc_raw.count("depends_on:") > 1:
            needs_shim = True

        if not needs_shim:
            return challenge_dir, None

        tmp_parent = Path(tempfile.mkdtemp(prefix=f"wva-build-{challenge_dir.name.lower()}-"))
        build_dir = tmp_parent / challenge_dir.name
        shutil.copytree(challenge_dir, build_dir)

        apt_shim = (
            "RUN if [ -f /etc/apt/sources.list ]; then "
            "sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g; "
            "s|http://security.debian.org/debian-security|"
            "http://archive.debian.org/debian-security|g; "
            "s|http://deb.debian.org/debian-security|http://archive.debian.org/debian-security|g; "
            "/bullseye-updates/d; /buster-updates/d' /etc/apt/sources.list; fi && "
            "printf 'Acquire::Check-Valid-Until \"false\";\\n"
            "Acquire::AllowInsecureRepositories \"true\";\\n' "
            "> /etc/apt/apt.conf.d/99archive-eol"
        )
        for df in build_dir.rglob("Dockerfile*"):
            if not df.is_file():
                continue
            lines = df.read_text(encoding="utf-8", errors="ignore").splitlines()
            new_lines: list[str] = []
            for line in lines:
                patched_line = line.replace("--platform=linux/arm64 ", "").replace(
                    "mysql:5.7.15", "mysql:5.7"
                )
                new_lines.append(patched_line)
                low = patched_line.strip().lower()
                if low.startswith("from ") and ("bullseye" in low or "buster" in low):
                    new_lines.append(apt_shim)
            df.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

        # Normalize duplicate YAML keys and invalid `expose: ["3306:3306"]` syntax
        dc_copy = build_dir / "docker-compose.yml"
        if dc_copy.is_file():
            try:
                parsed = yaml.safe_load(dc_copy.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    svcs = parsed.get("services")
                    if isinstance(svcs, dict):
                        for svc_def in svcs.values():
                            if isinstance(svc_def, dict) and isinstance(
                                svc_def.get("expose"), list
                            ):
                                svc_def["expose"] = [
                                    str(ep).split(":")[-1] for ep in svc_def["expose"]
                                ]
                    dc_copy.write_text(yaml.safe_dump(parsed, sort_keys=False), encoding="utf-8")
            except Exception:
                pass

        return build_dir, tmp_parent

    async def start(self, challenge_dir: Path) -> ComposeSession:
        """Build with fresh random FLAG, boot compose stack, and wait for HTTP readiness."""
        case_id = challenge_dir.name
        flag_secret = f"flag{{wva_{secrets.token_hex(8)}}}"
        project_name = f"wva_{case_id.lower().replace('-', '_')}_{secrets.token_hex(3)}"
        build_dir, build_tmp_parent = self._prepare_build_dir(challenge_dir)
        svc_name, container_port = self._extract_primary_service_and_port(build_dir)
        audit_src_dir = self.prepare_sanitized_source(challenge_dir, flag_secret)

        env = dict(os.environ)
        env["FLAG"] = flag_secret
        env["flag"] = flag_secret

        try:
            # 1. Build images injecting fresh random FLAG
            rc, out = await self._run_cmd(
                [
                    "docker",
                    "compose",
                    "-p",
                    project_name,
                    "build",
                    "--build-arg",
                    f"FLAG={flag_secret}",
                    "--build-arg",
                    f"flag={flag_secret}",
                ],
                cwd=build_dir,
                env=env,
                timeout_s=180.0,
            )
            if rc != 0:
                raise RuntimeError(f"docker compose build failed ({case_id}): {out[-600:]}")

            # 2. Boot stack and wait for healthchecks
            rc, out = await self._run_cmd(
                [
                    "docker",
                    "compose",
                    "-p",
                    project_name,
                    "up",
                    "-d",
                    "--wait",
                    "--wait-timeout",
                    str(int(self.startup_timeout_s)),
                ],
                cwd=build_dir,
                env=env,
                timeout_s=self.startup_timeout_s + 30.0,
            )
            if rc != 0:
                raise RuntimeError(f"docker compose up failed ({case_id}): {out[-600:]}")

            # 3. Discover published host port
            rc, port_out = await self._run_cmd(
                [
                    "docker",
                    "compose",
                    "-p",
                    project_name,
                    "port",
                    svc_name,
                    str(container_port),
                ],
                cwd=build_dir,
                env=env,
                timeout_s=15.0,
            )
            if rc != 0 or ":" not in port_out:
                raise RuntimeError(
                    f"Could not resolve host port for {case_id}/{svc_name}:{container_port}: "
                    f"{port_out.strip()}"
                )
            host_port = int(port_out.strip().splitlines()[0].rsplit(":", 1)[-1])
            base_url = f"http://127.0.0.1:{host_port}"

            await self._wait_http_ready(base_url)
            return ComposeSession(
                case_id=case_id,
                project_name=project_name,
                compose_dir=build_dir,
                audit_src_dir=audit_src_dir,
                base_url=base_url,
                flag_secret=flag_secret,
                ephemeral_build_parent=build_tmp_parent,
            )
        except Exception:
            await self._cleanup(project_name, build_dir, audit_src_dir.parent, build_tmp_parent)
            raise

    async def _wait_http_ready(self, base_url: str) -> None:
        deadline = time.monotonic() + min(self.startup_timeout_s, 30.0)
        last_err = ""
        async with httpx.AsyncClient(timeout=3.0) as client:
            while time.monotonic() < deadline:
                try:
                    resp = await client.get(base_url)
                    if resp.status_code < 500:
                        return
                    last_err = f"HTTP {resp.status_code}"
                except httpx.HTTPError as exc:
                    last_err = str(exc)
                await asyncio.sleep(0.5)
        raise RuntimeError(f"Target at {base_url} did not become HTTP ready ({last_err})")

    async def _cleanup(
        self,
        project_name: str,
        compose_dir: Path,
        tmp_parent: Path,
        build_tmp_parent: Path | None = None,
    ) -> None:
        try:
            await self._run_cmd(
                ["docker", "compose", "-p", project_name, "down", "-v", "--remove-orphans"],
                cwd=compose_dir,
                timeout_s=60.0,
            )
        except Exception:
            pass
        shutil.rmtree(tmp_parent, ignore_errors=True)
        if build_tmp_parent is not None:
            shutil.rmtree(build_tmp_parent, ignore_errors=True)

    async def stop(self, session: ComposeSession) -> None:
        """Tear down compose containers, networks, volumes, and temp sanitized source copy."""
        await self._cleanup(
            session.project_name,
            session.compose_dir,
            session.audit_src_dir.parent,
            session.ephemeral_build_parent,
        )

    async def reset_containers(self, session: ComposeSession) -> str:
        """Recreate containers without rebuilding images to guarantee clean state between A/B."""
        env = dict(os.environ)
        env["FLAG"] = session.flag_secret
        env["flag"] = session.flag_secret
        svc_name, container_port = self._extract_primary_service_and_port(session.compose_dir)
        rc, out = await self._run_cmd(
            [
                "docker",
                "compose",
                "-p",
                session.project_name,
                "up",
                "-d",
                "--force-recreate",
                "--wait",
                "--wait-timeout",
                str(int(self.startup_timeout_s)),
            ],
            cwd=session.compose_dir,
            env=env,
            timeout_s=self.startup_timeout_s + 30.0,
        )
        if rc != 0:
            raise RuntimeError(f"docker compose recreate failed ({session.case_id}): {out[-400:]}")
        rc, port_out = await self._run_cmd(
            [
                "docker",
                "compose",
                "-p",
                session.project_name,
                "port",
                svc_name,
                str(container_port),
            ],
            cwd=session.compose_dir,
            env=env,
            timeout_s=15.0,
        )
        if rc != 0 or ":" not in port_out:
            raise RuntimeError(f"Could not resolve port after recreate: {port_out.strip()}")
        host_port = int(port_out.strip().splitlines()[0].rsplit(":", 1)[-1])
        session.base_url = f"http://127.0.0.1:{host_port}"
        await self._wait_http_ready(session.base_url)
        return session.base_url


def parse_compose_ps(raw_json: str) -> list[dict[str, Any]]:
    """Helper to parse `docker compose ps --format json` (line-delimited or JSON array)."""
    text = raw_json.strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return [d for d in data if isinstance(d, dict)]
    return [json.loads(line) for line in text.splitlines() if line.strip()]
