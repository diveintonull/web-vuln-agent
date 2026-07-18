"""Isolated Docker container runner with strict resource and network sandboxing."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import docker
import httpx
from docker.errors import DockerException, NotFound


class SandboxError(RuntimeError):
    """Raised when sandbox build, boot, or execution fails."""


@dataclass
class SandboxConfig:
    container_port: int = 5000
    health_path: str = "/health"
    startup_timeout_s: float = 30.0
    health_poll_interval_s: float = 0.5
    mem_limit: str = "512m"
    cpu_period: int = 100_000
    cpu_quota: int = 50_000
    pids_limit: int = 128
    read_only_root: bool = True
    tmpfs_size: str = "64m"
    drop_all_caps: bool = True
    disable_outbound: bool = True
    canary_secret_path: str = "/tmp/canary_secret"
    extra_env: dict[str, str] = field(default_factory=dict)


@dataclass
class SandboxSession:
    session_id: str
    container_id: str
    image_tag: str
    network_name: str
    base_url: str
    canary_secret: str
    repo_path: str


class DockerSandboxRunner:
    """Manages hardened Docker containers for target web applications."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        docker_client: Any | None = None,
    ) -> None:
        self.config = config or SandboxConfig()
        self._client = docker_client

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    def build_container_kwargs(
        self,
        image_tag: str,
        session_id: str,
        network_name: str,
        canary_secret: str,
    ) -> dict[str, Any]:
        """Build hardened docker-py container creation arguments."""
        env = {
            "PORT": str(self.config.container_port),
            "WVA_CANARY_SECRET": canary_secret,
            **self.config.extra_env,
        }
        kwargs: dict[str, Any] = {
            "image": image_tag,
            "name": f"wva-sandbox-{session_id}",
            "detach": True,
            "environment": env,
            "network": network_name,
            "ports": {f"{self.config.container_port}/tcp": ("127.0.0.1", None)},
            "mem_limit": self.config.mem_limit,
            "cpu_period": self.config.cpu_period,
            "cpu_quota": self.config.cpu_quota,
            "pids_limit": self.config.pids_limit,
            "read_only": self.config.read_only_root,
            "tmpfs": {"/tmp": f"rw,noexec,nosuid,size={self.config.tmpfs_size}"},
            "security_opt": ["no-new-privileges:true"],
            "labels": {
                "managed_by": "web-vuln-agent",
                "wva_session": session_id,
            },
        }
        if self.config.drop_all_caps:
            kwargs["cap_drop"] = ["ALL"]
        return kwargs

    async def start(self, repo_path: Path, dockerfile: str = "Dockerfile") -> SandboxSession:
        """Build target image, launch isolated container, seed canary, and wait for health."""
        resolved_repo = repo_path.resolve()
        if not (resolved_repo / dockerfile).is_file():
            raise SandboxError(f"Dockerfile not found at {resolved_repo / dockerfile}")

        session_id = secrets.token_hex(6)
        image_tag = f"wva-target-{session_id}:latest"
        network_name = f"wva-net-{session_id}"
        canary_secret = f"CANARY_SECRET_{secrets.token_hex(8).upper()}"

        await asyncio.to_thread(
            self.client.images.build,
            path=str(resolved_repo),
            dockerfile=dockerfile,
            tag=image_tag,
            rm=True,
        )

        network: Any = None
        container: Any = None
        try:
            network = await asyncio.to_thread(
                self.client.networks.create,
                network_name,
                driver="bridge",
                internal=self.config.disable_outbound,
                labels={"managed_by": "web-vuln-agent", "wva_session": session_id},
            )

            kwargs = self.build_container_kwargs(
                image_tag, session_id, network.name, canary_secret
            )
            container = await asyncio.to_thread(self.client.containers.run, **kwargs)
            await asyncio.to_thread(container.reload)

            host_port = self._extract_host_port(container)
            base_url = f"http://127.0.0.1:{host_port}"

            # Seed canary file inside container tmpfs for file-read / RCE oracle checks
            await asyncio.to_thread(
                container.exec_run,
                [
                    "sh",
                    "-c",
                    f"printf '%s' '{canary_secret}' > {self.config.canary_secret_path}",
                ],
            )

            await self._wait_until_healthy(base_url)

            return SandboxSession(
                session_id=session_id,
                container_id=container.id,
                image_tag=image_tag,
                network_name=network_name,
                base_url=base_url,
                canary_secret=canary_secret,
                repo_path=str(resolved_repo),
            )
        except Exception as exc:
            await self._safe_cleanup(container=container, network=network)
            if isinstance(exc, SandboxError):
                raise
            raise SandboxError(f"Sandbox startup failed: {exc}") from exc

    async def _safe_cleanup(
        self,
        container: Any | None = None,
        network: Any | None = None,
    ) -> None:
        if container is not None:
            try:
                await asyncio.to_thread(container.remove, force=True)
            except (NotFound, DockerException):
                pass
        if network is not None:
            try:
                await asyncio.to_thread(network.remove)
            except (NotFound, DockerException):
                pass

    @asynccontextmanager
    async def session(
        self, repo_path: Path, dockerfile: str = "Dockerfile"
    ) -> AsyncIterator[SandboxSession]:
        """Async context manager guaranteeing container and network teardown."""
        sess = await self.start(repo_path, dockerfile=dockerfile)
        try:
            yield sess
        finally:
            await self.stop(sess)

    def _extract_host_port(self, container: Any) -> int:
        port_key = f"{self.config.container_port}/tcp"
        ports = container.attrs.get("NetworkSettings", {}).get("Ports", {})
        bindings = ports.get(port_key)
        if not bindings or not bindings[0].get("HostPort"):
            raise SandboxError(f"Container {container.id} did not bind port {port_key}")
        return int(bindings[0]["HostPort"])

    async def _wait_until_healthy(self, base_url: str) -> None:
        health_url = f"{base_url.rstrip('/')}/{self.config.health_path.lstrip('/')}"
        deadline = time.monotonic() + self.config.startup_timeout_s
        last_error = ""
        async with httpx.AsyncClient(timeout=2.0) as client:
            while time.monotonic() < deadline:
                try:
                    resp = await client.get(health_url)
                    if resp.status_code < 500:
                        return
                    last_error = f"HTTP {resp.status_code}"
                except httpx.HTTPError as exc:
                    last_error = str(exc)
                await asyncio.sleep(self.config.health_poll_interval_s)
        raise SandboxError(
            f"Target failed health check at {health_url} within "
            f"{self.config.startup_timeout_s}s: {last_error}"
        )

    async def exec_in_container(self, session: SandboxSession, cmd: list[str]) -> tuple[int, str]:
        """Run a command inside a running sandbox container."""
        container = await asyncio.to_thread(self.client.containers.get, session.container_id)
        exit_code, output = await asyncio.to_thread(container.exec_run, cmd)
        text = (
            output.decode("utf-8", errors="replace")
            if isinstance(output, bytes)
            else str(output)
        )
        return int(exit_code), text

    async def stop(self, session: SandboxSession) -> None:
        """Stop and remove sandbox container and its isolated network safely."""
        container = None
        network = None
        try:
            container = await asyncio.to_thread(self.client.containers.get, session.container_id)
        except (NotFound, DockerException):
            pass
        try:
            network = await asyncio.to_thread(self.client.networks.get, session.network_name)
        except (NotFound, DockerException):
            pass
        await self._safe_cleanup(container=container, network=network)
