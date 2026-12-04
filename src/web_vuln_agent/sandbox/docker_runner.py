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
from docker.credentials.errors import StoreError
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
    allow_host_oob: bool = True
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
    dockerfile: str = "Dockerfile"
    gateway_ip: str = "127.0.0.1"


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
        if self.config.allow_host_oob:
            kwargs["extra_hosts"] = {"host.docker.internal": "host-gateway"}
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

        await self._build_image(resolved_repo, dockerfile, image_tag)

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

            await asyncio.to_thread(network.reload)
            base_url, gateway_ip = self._extract_endpoint(container, network)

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
                dockerfile=dockerfile,
                gateway_ip=gateway_ip,
            )
        except Exception as exc:
            await self._safe_cleanup(container=container, network=network)
            if isinstance(exc, SandboxError):
                raise
            raise SandboxError(f"Sandbox startup failed: {exc}") from exc

    async def _build_image(self, repo_path: Path, dockerfile: str, image_tag: str) -> None:
        """Build image via docker-py, falling back to Docker CLI if credsStore is broken (WSL2)."""
        try:
            await asyncio.to_thread(
                self.client.images.build,
                path=str(repo_path),
                dockerfile=dockerfile,
                tag=image_tag,
                rm=True,
            )
            return
        except StoreError:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "build",
                "-f",
                str(repo_path / dockerfile),
                "-t",
                image_tag,
                str(repo_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out_bytes, _ = await proc.communicate()
            if proc.returncode != 0:
                msg = out_bytes.decode("utf-8", errors="replace")[-1000:]
                raise SandboxError(f"docker build failed (exit {proc.returncode}): {msg}") from None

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

    def _extract_endpoint(self, container: Any, network: Any) -> tuple[str, str]:
        """Resolve reachable base URL and host-side bridge IP for the running container."""
        network_name = str(getattr(network, "name", network))
        net_settings = container.attrs.get("NetworkSettings", {})
        networks = net_settings.get("Networks", {})
        net_info: dict[str, Any] = networks.get(network_name) or next(iter(networks.values()), {})
        container_ip = str(net_info.get("IPAddress", ""))
        gateway_ip = str(net_info.get("Gateway", ""))

        # On internal=True networks, container Gateway is empty; read the bridge IPAM gateway
        if not gateway_ip:
            ipam_configs = getattr(network, "attrs", {}).get("IPAM", {}).get("Config") or []
            if ipam_configs and isinstance(ipam_configs[0], dict):
                gateway_ip = str(ipam_configs[0].get("Gateway", ""))
        if not gateway_ip and container_ip and "." in container_ip:
            octets = container_ip.split(".")
            if len(octets) == 4:
                gateway_ip = ".".join([*octets[:3], "1"])
        if not gateway_ip:
            gateway_ip = "127.0.0.1"

        # Prefer container bridge IP on internal networks (where host NAT mapping is inactive)
        if self.config.disable_outbound and container_ip:
            return f"http://{container_ip}:{self.config.container_port}", gateway_ip

        port_key = f"{self.config.container_port}/tcp"
        bindings = net_settings.get("Ports", {}).get(port_key)
        if bindings and bindings[0].get("HostPort"):
            host_port = int(bindings[0]["HostPort"])
            return f"http://127.0.0.1:{host_port}", gateway_ip

        if container_ip:
            return f"http://{container_ip}:{self.config.container_port}", gateway_ip

        raise SandboxError(f"Container {container.id} did not expose port {port_key} or bridge IP")

    async def exec_in_container(
        self,
        session: SandboxSession,
        command: list[str],
        timeout_s: float = 60.0,
    ) -> tuple[int, str]:
        """Execute a command strictly inside the active hardened sandbox container."""
        container = await asyncio.to_thread(self.client.containers.get, session.container_id)
        exec_result = await asyncio.wait_for(
            asyncio.to_thread(container.exec_run, command, demux=False),
            timeout=timeout_s,
        )
        exit_code = int(exec_result.exit_code if exec_result.exit_code is not None else 1)
        output = (
            exec_result.output.decode("utf-8", errors="replace")
            if isinstance(exec_result.output, bytes)
            else str(exec_result.output or "")
        )
        return exit_code, output

    async def rebuild_and_restart(self, session: SandboxSession) -> SandboxSession:
        """Rebuild the target image after a source patch and launch a fresh isolated container."""
        repo_path = Path(session.repo_path)
        dockerfile = session.dockerfile
        await self.stop(session)
        return await self.start(repo_path, dockerfile=dockerfile)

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
