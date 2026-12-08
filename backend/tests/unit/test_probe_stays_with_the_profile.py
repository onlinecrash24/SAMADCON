"""With free servers switched off, the probe asks only configured hosts (A-14).

Reported by Rowie against 0.6.36. ``SAMADCON_ALLOW_CUSTOM_SERVERS=0`` is the
operator saying: this console talks to my domain controllers and to nothing
else. The probe refused a free host only when no profile came with it — and
profile ids are listed before sign-in. So anyone could have the container
knock on 389 and 636 of any host it reaches and read back what answered.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from samadcon.auth.session import reset_auth_state

PROFILE = SimpleNamespace(
    id="p1", hosts=("dc1.example.lan", "dc2.example.lan"), ca_file=None, insecure=False
)


@pytest.fixture
def client():
    from samadcon.main import app

    with TestClient(app) as test_client:
        yield test_client
    reset_auth_state()


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The hosts the probe really went to."""
    from samadcon.ad import discovery, targets
    from samadcon.api.v1 import servers
    from samadcon.core.ratelimit import probe_limiter

    asked: list[str] = []

    def probe(host: str, settings: Any, **kwargs: Any) -> Any:
        asked.append(host)
        return SimpleNamespace(
            describe=lambda: {"realm": "EXAMPLE.LAN"},
            ldaps_reachable=False,
            ldaps_certificate_trusted=None,
        )

    monkeypatch.setattr(discovery, "probe", probe)
    monkeypatch.setattr(targets, "find_profile", lambda settings, profile_id: PROFILE)
    monkeypatch.setattr(probe_limiter, "check", lambda key: None)
    monkeypatch.setattr(servers, "get_settings", lambda: SimpleNamespace(allow_custom_servers=False))
    return asked


def _probe(client: TestClient, **body: Any) -> Any:
    return client.post("/api/v1/servers/probe", json=body)


def test_a_foreign_host_is_refused_even_with_a_profile(client, probed) -> None:
    response = _probe(client, profile_id="p1", host="192.0.2.1")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "custom_servers_disabled"
    assert probed == []


def test_one_of_the_profile_s_own_hosts_may_be_named(client, probed) -> None:
    assert _probe(client, profile_id="p1", host="DC2.example.lan.").status_code == 200
    assert probed == ["dc2.example.lan"]


def test_the_profile_alone_probes_its_first_host(client, probed) -> None:
    assert _probe(client, profile_id="p1").status_code == 200
    assert probed == ["dc1.example.lan"]


def test_with_free_servers_allowed_nothing_changes(client, probed, monkeypatch) -> None:
    from samadcon.api.v1 import servers

    monkeypatch.setattr(servers, "get_settings", lambda: SimpleNamespace(allow_custom_servers=True))
    assert _probe(client, profile_id="p1", host="192.0.2.1").status_code == 200
    assert probed == ["192.0.2.1"]
