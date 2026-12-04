"""Unit and mock tests for DockerSandboxRunner, LocalOOBListener, and DeterministicOracle."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from web_vuln_agent.models import VulnType
from web_vuln_agent.sandbox.docker_runner import (
    DockerSandboxRunner,
    SandboxConfig,
    SandboxError,
)
from web_vuln_agent.sandbox.oracle import DeterministicOracle, LocalOOBListener


def test_container_hardening_kwargs() -> None:
    runner = DockerSandboxRunner(SandboxConfig(mem_limit="256m", pids_limit=64))
    kwargs = runner.build_container_kwargs(
        image_tag="wva-target:test",
        session_id="abc123",
        network_name="wva-net-abc123",
        canary_secret="CANARY_XYZ",
    )
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["read_only"] is True
    assert kwargs["mem_limit"] == "256m"
    assert kwargs["pids_limit"] == 64
    assert "no-new-privileges:true" in kwargs["security_opt"]
    assert "/tmp" in kwargs["tmpfs"]
    assert kwargs["environment"]["WVA_CANARY_SECRET"] == "CANARY_XYZ"


async def test_startup_timeout_cleans_up_container_and_network(
    vuln_flask_app_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_container = MagicMock()
    fake_container.id = "cid-001"
    fake_container.attrs = {
        "NetworkSettings": {"Ports": {"5000/tcp": [{"HostPort": "54321"}]}}
    }
    fake_network = MagicMock()
    fake_network.name = "wva-net-test"

    fake_client = MagicMock()
    fake_client.images.build.return_value = (MagicMock(), [])
    fake_client.networks.create.return_value = fake_network
    fake_client.containers.run.return_value = fake_container

    runner = DockerSandboxRunner(
        config=SandboxConfig(startup_timeout_s=0.1, health_poll_interval_s=0.05),
        docker_client=fake_client,
    )

    async def always_fail_health(_base_url: str) -> None:
        raise SandboxError("simulated health timeout")

    monkeypatch.setattr(runner, "_wait_until_healthy", always_fail_health)

    with pytest.raises(SandboxError, match="simulated health timeout"):
        await runner.start(vuln_flask_app_path)

    fake_container.remove.assert_called_once_with(force=True)
    fake_network.remove.assert_called_once()


async def test_local_oob_listener_and_ssrf_oracle() -> None:
    listener = LocalOOBListener()
    await listener.start()
    try:
        token = "ssrf-tok-9981"
        url = listener.make_callback_url(token)
        async with httpx.AsyncClient() as client:
            resp = await client.get(url)
        assert resp.status_code == 200
        assert listener.has_hit(token)

        oracle = DeterministicOracle()
        confirmed = oracle.verify(
            VulnType.SSRF,
            status_code=200,
            body=resp.text,
            expected_token=token,
            oob_listener=listener,
        )
        assert confirmed.confirmed is True
        assert confirmed.matched_canary == token

        rejected = oracle.verify(
            VulnType.SSRF,
            status_code=200,
            body="normal page",
            expected_token="untriggered-token",
            oob_listener=listener,
        )
        assert rejected.confirmed is False
    finally:
        await listener.stop()


def test_deterministic_oracles_confirm_and_reject() -> None:
    oracle = DeterministicOracle()

    # IDOR positive & negative
    idor_ok = oracle.verify(
        VulnType.IDOR,
        status_code=200,
        body='{"order": {"secret_note": "CANARY_BOB_ORDER_SECRET_102"}}',
        victim_canary="CANARY_BOB_ORDER_SECRET_102",
        attacker_canary="ALICE_PRIVATE_NOTE_101",
    )
    assert idor_ok.confirmed is True

    idor_denied = oracle.verify(
        VulnType.IDOR,
        status_code=403,
        body='{"error": "forbidden"}',
        victim_canary="CANARY_BOB_ORDER_SECRET_102",
    )
    assert idor_denied.confirmed is False

    # SQLi canary extraction vs baseline false-positive rejection
    sqli_ok = oracle.verify(
        VulnType.SQLI,
        status_code=200,
        body='[{"item": "CANARY_BOB_ORDER_SECRET_102"}]',
        baseline_body='[{"item": "Mechanical Keyboard"}]',
        canary_markers=["CANARY_BOB_ORDER_SECRET_102"],
    )
    assert sqli_ok.confirmed is True

    sqli_fp = oracle.verify(
        VulnType.SQLI,
        status_code=200,
        body='[{"item": "CANARY_BOB_ORDER_SECRET_102"}]',
        baseline_body='[{"item": "CANARY_BOB_ORDER_SECRET_102"}]',
        canary_markers=["CANARY_BOB_ORDER_SECRET_102"],
    )
    assert sqli_fp.confirmed is False

    # File / RCE canary & SSTI
    rce_ok: Any = oracle.verify(
        VulnType.CMD_INJECTION,
        status_code=200,
        body="output: CANARY_SECRET_AABBCC",
        canary_secret="CANARY_SECRET_AABBCC",
    )
    assert rce_ok.confirmed is True

    ssti_ok = oracle.verify(
        VulnType.SSTI,
        status_code=200,
        body="Hello 599329!",
        baseline_body="Hello world!",
        raw_expr="{{739*811}}",
        evaluated_marker="599329",
    )
    assert ssti_ok.confirmed is True

    ssti_low_entropy = oracle.verify(
        VulnType.SSTI,
        status_code=200,
        body="Hello 4!",
        baseline_body="Hello world!",
        raw_expr="{{2*2}}",
        evaluated_marker="4",
    )
    assert ssti_low_entropy.confirmed is False

    ssti_in_baseline = oracle.verify(
        VulnType.SSTI,
        status_code=200,
        body="Build 599329",
        baseline_body="Build 599329",
        raw_expr="{{739*811}}",
        evaluated_marker="599329",
    )
    assert ssti_in_baseline.confirmed is False

    ssti_reflected = oracle.verify(
        VulnType.SSTI,
        status_code=200,
        body="Hello {{739*811}} 599329",
        baseline_body="Hello world!",
        raw_expr="{{739*811}}",
        evaluated_marker="599329",
    )
    assert ssti_reflected.confirmed is False
