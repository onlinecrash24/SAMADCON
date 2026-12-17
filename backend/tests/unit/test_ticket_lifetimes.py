"""SAMADCON_TICKET_LIFETIME and SAMADCON_RENEW_LIFETIME reach krb5.conf.

Both were documented and written by the entrypoint, but the application
rewrites krb5.conf on first use and wrote its own 10h and 7d there, so
neither setting had any effect after the first sign-in. Both values go into
the file as written, which makes them a way into it: anything that is not a
plain Kerberos duration stops the start.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import ValidationError

from samadcon.auth import krb5conf
from samadcon.config import Settings, get_settings


def _settings(monkeypatch: pytest.MonkeyPatch, **env: str) -> Settings:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    # An .env file in the working directory must not leak into the test.
    return Settings(_env_file=None)  # type: ignore[call-arg]


@pytest.fixture
def fresh() -> Iterator[None]:
    get_settings.cache_clear()
    krb5conf.reset_krb5_configuration()
    yield
    get_settings.cache_clear()
    krb5conf.reset_krb5_configuration()


def test_the_lifetimes_default_to_what_the_readme_says(monkeypatch: pytest.MonkeyPatch):
    settings = _settings(monkeypatch)

    assert settings.ticket_lifetime == "10h"
    assert settings.renew_lifetime == "7d"


def test_an_empty_lifetime_is_the_default(monkeypatch: pytest.MonkeyPatch):
    settings = _settings(monkeypatch, SAMADCON_TICKET_LIFETIME="", SAMADCON_RENEW_LIFETIME=" ")

    assert settings.ticket_lifetime == "10h"
    assert settings.renew_lifetime == "7d"


@pytest.mark.parametrize("value", ["8h", "3600", "1h30m", "1d", "2d12h", "90s"])
def test_a_kerberos_duration_is_accepted(monkeypatch: pytest.MonkeyPatch, value: str):
    assert _settings(monkeypatch, SAMADCON_TICKET_LIFETIME=value).ticket_lifetime == value


@pytest.mark.parametrize(
    "value",
    [
        "10h\n[realms]",
        "10h\r\n    EVIL = {",
        "10h }",
        "10h # comment",
        "10 h",
        "ten hours",
        "h",
        "10x",
        "1m1h",
    ],
)
def test_anything_else_stops_the_start(monkeypatch: pytest.MonkeyPatch, value: str):
    with pytest.raises(ValidationError, match="SAMADCON_TICKET_LIFETIME"):
        _settings(monkeypatch, SAMADCON_TICKET_LIFETIME=value)
    with pytest.raises(ValidationError, match="SAMADCON_RENEW_LIFETIME"):
        _settings(monkeypatch, SAMADCON_RENEW_LIFETIME=value)


def test_the_configured_lifetimes_are_written_to_krb5_conf(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fresh: None
):
    monkeypatch.setenv("SAMADCON_KRB5_CONFIG", str(tmp_path / "krb5.conf"))
    monkeypatch.setenv("SAMADCON_REALM", "")
    monkeypatch.setenv("SAMADCON_SERVERS_FILE", "")
    monkeypatch.setenv("SAMADCON_TICKET_LIFETIME", "4h")
    monkeypatch.setenv("SAMADCON_RENEW_LIFETIME", "1d")

    rendered = krb5conf.get_krb5_configuration().render()

    assert "    ticket_lifetime = 4h\n" in rendered
    assert "    renew_lifetime = 1d\n" in rendered


def test_a_lifetime_that_would_break_the_file_is_refused_where_it_is_written(tmp_path: Path):
    """The settings check it first; this is the last line before the file."""
    with pytest.raises(ValueError, match=r"krb5\.conf"):
        krb5conf.Krb5Configuration(tmp_path / "krb5.conf", ticket_lifetime="10h\n[realms]")
