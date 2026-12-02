"""Unit tests for the NetPulse CLI.

The CLI is exercised end-to-end through ``main`` with a stubbed transport, so no
network access is required.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from netpulse_cli import main
from netpulse_sdk import NetPulseAPIError


class _StubTransport:
    def __init__(self, response: Any) -> None:
        self.response = response

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        return self.response


@pytest.fixture()
def stub_client(monkeypatch: pytest.MonkeyPatch):
    def _install(response: Any) -> None:
        transport = _StubTransport(response)
        monkeypatch.setattr(
            "netpulse_cli.cli._build_client",
            lambda args: __import__("netpulse_sdk").NetPulseClient(
                "http://stub", transport=transport
            ),
        )

    return _install


def test_health_human_output(stub_client, capsys: pytest.CaptureFixture[str]) -> None:
    stub_client({"status": "ok"})
    code = main(["health"])
    out = capsys.readouterr().out
    assert code == 0
    assert "ok" in out


def test_devices_json_output(stub_client, capsys: pytest.CaptureFixture[str]) -> None:
    stub_client({"items": [{"id": "d1"}, {"id": "d2"}]})
    code = main(["--json", "devices"])
    out = capsys.readouterr().out
    assert code == 0
    assert json.loads(out)["items"][0]["id"] == "d1"


def test_topology_summary(stub_client, capsys: pytest.CaptureFixture[str]) -> None:
    stub_client({"nodes": [{"id": "n1"}], "links": [{"id": "l1"}, {"id": "l2"}]})
    code = main(["topology"])
    out = capsys.readouterr().out
    assert code == 0
    assert "1 node(s), 2 link(s)" in out


def test_alerts_with_status(stub_client, capsys: pytest.CaptureFixture[str]) -> None:
    stub_client({"items": []})
    code = main(["alerts", "--status", "firing"])
    assert code == 0
    assert "0 alert(s)" in capsys.readouterr().out


def test_api_error_returns_exit_code_1(
    stub_client, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _ErrTransport:
        def request(self, *a: Any, **k: Any) -> Any:
            raise NetPulseAPIError("boom", status=500)

    monkeypatch.setattr(
        "netpulse_cli.cli._build_client",
        lambda args: __import__("netpulse_sdk").NetPulseClient(
            "http://stub", transport=_ErrTransport()
        ),
    )
    code = main(["health"])
    err = capsys.readouterr().err
    assert code == 1
    assert "boom" in err


def test_parser_requires_command() -> None:
    with pytest.raises(SystemExit):
        main([])