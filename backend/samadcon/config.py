"""Runtime configuration.

Everything is driven by SAMADCON_* environment variables; the entrypoint derives
the Samba configuration from the same values before the application starts.

A realm is no longer required here: administrators can point SAMADCON at a
domain when they sign in. Configuring one only sets the default that the
sign-in form pre-fills.
"""

from __future__ import annotations

import functools
import json
import logging
import re
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from samadcon.ad import values
from samadcon.ad.target import is_domain_name, is_host

logger = logging.getLogger(__name__)

#: The interface languages, as frontend/src/i18n/messages.ts has them.
LANGUAGES = ("de", "en")

_HEADER_TOKEN = re.compile(r"[A-Za-z0-9-]{1,64}")

# A Kerberos duration in the two plainest of the forms krb5 reads: seconds, or
# days, hours, minutes and seconds in that order (10h, 7d, 1h30m). The value
# goes into krb5.conf as written, so this is deliberately narrower than what
# krb5 itself accepts — no spaces, no colons, nothing else.
_KRB5_DURATION = re.compile(
    r"[0-9]{1,9}"
    r"|(?=[0-9])([0-9]{1,6}d)?([0-9]{1,6}h)?([0-9]{1,6}m)?([0-9]{1,9}s)?"
)


def _is_dn(text: str) -> bool:
    """Every component a type and a value, as ad/write_guard.py compares them."""
    rest: str | None = text
    while rest:
        component = values.rdn_of(rest)
        kind, equals, value = component.partition("=")
        if not (equals and kind.strip() and value.strip()):
            return False
        rest = values.parent_dn(rest)
    return True


class ServerProfile(BaseModel):
    """A pre-configured domain, offered in the sign-in form.

    Loaded from the JSON file named by SAMADCON_SERVERS_FILE::

        [
          {
            "id": "prod",
            "label": "Production",
            "hosts": ["dc1.example.lan", "dc2.example.lan"],
            "realm": "EXAMPLE.LAN",
            "ca_file": "/etc/samadcon/ca/example.pem"
          }
        ]

    ``id`` is required, and at least one of ``hosts`` and ``realm``. With hosts
    the realm is discovered from the server; with a realm alone the controllers
    are found through the domain's SRV records, which needs a resolver that
    serves it. With neither there is nothing to sign in against, and the
    profile is refused — logged and skipped, as any invalid profile is.
    """

    id: str
    label: str | None = None
    hosts: list[str] = Field(default_factory=list)
    realm: str | None = None
    ca_file: Path | None = None
    insecure: bool = False

    @field_validator("hosts", mode="before")
    @classmethod
    def _accept_single_host(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("realm", mode="after")
    @classmethod
    def _upper_realm(cls, value: str | None) -> str | None:
        realm = value.strip().upper() if value else None
        if realm and not is_domain_name(realm):
            raise ValueError(f"{realm!r} is not a domain name such as EXAMPLE.LAN.")
        return realm

    @field_validator("hosts", mode="after")
    @classmethod
    def _plain_hosts(cls, value: list[str]) -> list[str]:
        for host in value:
            if not is_host(host):
                raise ValueError(f"{host!r} is not a host name or an address.")
        return value

    @model_validator(mode="after")
    def _something_to_reach(self) -> ServerProfile:
        if not self.hosts and not self.realm:
            raise ValueError("A server profile needs hosts, a realm, or both.")
        return self


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SAMADCON_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Default domain (optional) ----------------------------------------
    # Empty is fine: the sign-in form then asks for a server address.
    realm: str = Field(default="", description="Default Kerberos realm, e.g. EXAMPLE.LAN")
    workgroup: str = Field(default="", description="NetBIOS name; derived from the realm if empty")
    # NoDecode is essential: without it pydantic-settings tries to json.loads
    # the environment value before any validator runs, and a plain
    # "dc1,dc2" blows up at startup.
    dc_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Explicit DC list, comma-separated; empty means DNS SRV discovery",
    )
    servers_file: Path | None = Field(
        default=None, description="JSON file with pre-configured server profiles"
    )
    allow_custom_servers: bool = Field(
        default=True,
        description="Whether administrators may type an arbitrary server address",
    )
    # The interface language for someone who has not picked one. Unset keeps
    # the browser's language, as before; a choice made with the DE/EN switch
    # always wins over both.
    default_language: str | None = Field(
        default=None,
        description="Interface language when the user has chosen none: de or en",
    )

    # --- LDAP -------------------------------------------------------------
    ldap_ca_file: Path | None = Field(
        default=None, description="CA bundle validating the DCs' LDAPS certificates"
    )
    ldap_insecure: bool = Field(
        default=False,
        description="Lab only: skip LDAPS certificate validation",
    )
    # Which transports may be tried, in the order they are tried. The default
    # is what the connection did before this was configurable.
    #
    # Not a "secure/insecure" switch: both entries encrypt. ldap does it with
    # the Kerberos session key, with sign-and-seal required rather than
    # requested, and the DC proves itself by decrypting the ticket. ldaps does
    # it with TLS, which only proves anything when the certificate is
    # validated. Restricting to one is a policy decision, not an upgrade.
    ldap_transports: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["ldap", "ldaps"],
        description="Transports to try, in order; comma-separated",
    )
    ldap_timeout_seconds: int = 30

    # Samba's own administrative templates, unpacked into the image from the
    # `samba` package. They describe the policies samba-gpupdate applies on
    # Linux members — smb.conf, the Unix cron scripts, sudo rights — which is
    # the half of group policy no Microsoft template covers.
    bundled_admx_dir: Path = Field(
        default=Path("/usr/share/samba/admx"),
        description="Administrative templates shipped inside the image",
    )
    ldap_page_size: int = 500

    # --- Sessions ---------------------------------------------------------
    ccache_dir: Path = Path("/dev/shm/samadcon-ccache")
    session_idle_minutes: int = 60
    login_max_attempts: int = 5
    login_lockout_minutes: int = 5
    cookie_name: str = "samadcon_session"
    cookie_secure: bool = True

    # --- An identity provider in front -------------------------------------
    # A forward-auth proxy (Authelia, Authentik, oauth2-proxy for Keycloak)
    # names the user it signed in in a header. nginx passes it on as
    # X-Samadcon-Idp-User, only from a proxy in SAMADCON_TRUSTED_PROXIES
    # (docker/proxy-user-conf.sh), and the audit log records it beside the
    # directory account. Read here only to be checked: nginx is configured
    # from the same variables before the application starts.
    proxy_user_header: str | None = Field(
        default=None, description="Header the proxy names its user in, e.g. Remote-User"
    )
    proxy_user_required: bool = Field(
        default=False,
        description="Refuse a sign-in that did not come through the proxy with a user",
    )
    trusted_proxies: str = Field(
        default="", description="The proxies nginx believes; see docker/entrypoint.sh"
    )

    # Names SAMADCON will not hand out and OUs it only shows (ad/write_guard.py).
    # A help inside SAMADCON, not protection: the same administrator reaches
    # these objects with samba-tool or ADUC. The directory's own rights are
    # what protects them. Asked for by a tester whose internal services run on
    # accounts named havora-….
    reserved_prefixes: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Prefixes refused for sAMAccountName, UPN, mail and proxyAddresses",
    )
    reserved_names: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Names refused there; one with @ stands for a whole address",
    )
    # Separated by semicolons: a DN is full of commas.
    protected_ous: Annotated[list[str], NoDecode] = Field(
        default_factory=list, description="OUs whose objects SAMADCON shows but does not change"
    )
    # Where the console opens after sign-in, instead of the domain root. A
    # convenience for a domain whose people live in one OU: it changes where
    # the list starts, not what may be seen. Relative to the domain
    # ("OU=Staff,OU=Example") or a full DN; ad/start.py resolves it.
    start_dn: str = Field(default="", description="Container the console opens at")

    # --- Samba ------------------------------------------------------------
    smb_conf: Path = Path("/etc/samadcon/smb.conf")
    krb5_config: Path = Path("/etc/samadcon/krb5.conf")
    # What every ticket is asked for, written into [libdefaults]. The
    # application rewrites krb5.conf on first use, so these have to come from
    # here; the entrypoint's copy only covers the time before that.
    ticket_lifetime: str = Field(default="10h", description="Kerberos ticket lifetime, e.g. 10h")
    renew_lifetime: str = Field(default="7d", description="How long a ticket may be renewed")
    samba_log_level: int = 0

    # --- Runtime ----------------------------------------------------------
    log_level: str = "INFO"
    audit_file: Path = Path("/var/log/samadcon/audit.jsonl")
    worker_threads: int = 8
    operation_timeout_seconds: int = 120
    dev_mode: bool = False
    # /api/docs and /api/openapi.json. Off: they answer before sign-in.
    api_docs: bool = False

    @field_validator("realm", mode="after")
    @classmethod
    def _upper_realm(cls, value: str) -> str:
        # Written into krb5.conf and smb.conf: a domain name or nothing.
        realm = value.strip().upper()
        if realm and not is_domain_name(realm):
            raise ValueError(
                f"SAMADCON_REALM: {realm!r} is not a domain name such as EXAMPLE.LAN."
            )
        return realm

    @field_validator("default_language", mode="before")
    @classmethod
    def _known_language(cls, value: object) -> object:
        """Empty is unset, as compose leaves an unset variable; anything else
        must be a language the interface has. A typo refused at start-up beats
        an interface that silently ignores the setting."""
        if value is None:
            return None
        text = str(value).strip().lower()
        if not text:
            return None
        if text not in LANGUAGES:
            raise ValueError(f"SAMADCON_DEFAULT_LANGUAGE must be one of {', '.join(LANGUAGES)}")
        return text

    @field_validator("ldap_ca_file", "servers_file", mode="before")
    @classmethod
    def _empty_path_is_none(cls, value: object) -> object:
        """Treat an empty environment variable as "not set".

        docker compose substitutes an unset variable with an empty string, and
        pydantic would turn that into ``Path(".")`` — which would make us pass
        the working directory to Samba as the CA bundle.
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("dc_hosts", mode="before")
    @classmethod
    def _split_hosts(cls, value: object) -> object:
        # Compose passes a comma-separated string; pydantic would otherwise
        # try to read it as JSON.
        if isinstance(value, str):
            return [host.strip() for host in value.split(",") if host.strip()]
        return value

    @field_validator("dc_hosts", mode="after")
    @classmethod
    def _plain_dc_hosts(cls, value: list[str]) -> list[str]:
        for host in value:
            if not is_host(host):
                raise ValueError(
                    f"SAMADCON_DC_HOSTS: {host!r} is not a host name or an address. "
                    "Separate several with commas."
                )
        return value

    @field_validator("ldap_transports", mode="before")
    @classmethod
    def _split_transports(cls, value: object) -> object:
        if isinstance(value, str):
            return [name.strip().lower() for name in value.split(",") if name.strip()]
        return value

    @field_validator("ldap_transports", mode="after")
    @classmethod
    def _known_transports(cls, value: list[str]) -> list[str]:
        """Refuse a name we cannot honour, at startup, by name.

        Silently dropping an unknown entry would leave someone believing they
        had restricted something. Silently keeping the default when the whole
        list is unusable would be worse — that is the failure this setting
        exists to prevent.
        """
        known = ("ldap", "ldaps")
        wrong = [name for name in value if name not in known]
        if wrong:
            raise ValueError(
                f"SAMADCON_LDAP_TRANSPORTS: {', '.join(wrong)} is not a transport. "
                f"Use {' and/or '.join(known)}."
            )
        if not value:
            raise ValueError(
                "SAMADCON_LDAP_TRANSPORTS is empty, which permits no way of reaching "
                "a domain controller. Name at least one of ldap, ldaps."
            )
        # Order is meaningful and duplicates are not, so the first mention wins.
        seen: set[str] = set()
        return [name for name in value if not (name in seen or seen.add(name))]

    @field_validator("ticket_lifetime", "renew_lifetime", mode="before")
    @classmethod
    def _krb5_duration(cls, value: object, info: ValidationInfo) -> object:
        """Empty is the default, as compose leaves an unset variable; anything
        else must be a plain duration. A newline here would start a new line in
        krb5.conf — a [realms] block naming another KDC — so it stops the
        start rather than reaching the file."""
        field = info.field_name or ""
        default = cls.model_fields[field].default
        if value is None:
            return default
        text = str(value).strip()
        if not text:
            return default
        if not _KRB5_DURATION.fullmatch(text):
            raise ValueError(
                f"SAMADCON_{field.upper()} must be a duration such as 10h, 7d, 1h30m or 3600."
            )
        return text

    @field_validator("log_level", mode="after")
    @classmethod
    def _upper_log_level(cls, value: str) -> str:
        return value.strip().upper()

    @field_validator("proxy_user_header", mode="before")
    @classmethod
    def _header_token(cls, value: object) -> object:
        """A plain header name or nothing. The entrypoint writes it into
        nginx's configuration as $http_<name>, so anything else would end up
        there as written — docker/proxy-user-conf.sh refuses it as well."""
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        if not _HEADER_TOKEN.fullmatch(text):
            raise ValueError(
                "SAMADCON_PROXY_USER_HEADER must be a header name: letters, digits and dashes."
            )
        return text

    @field_validator("reserved_prefixes", "reserved_names", mode="before")
    @classmethod
    def _split_reserved(cls, value: object, info: ValidationInfo) -> object:
        """Comma-separated, compared without regard to case. A space or a
        control character is a typo nobody could type into a logon name."""
        if not isinstance(value, str):
            return value
        variable = f"SAMADCON_{info.field_name.upper()}"
        entries = [entry.strip().lower() for entry in value.split(",") if entry.strip()]
        for entry in entries:
            if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in entry):
                raise ValueError(f"{variable}: {entry!r} holds a space or a control character.")
        return entries

    @field_validator("protected_ous", mode="before")
    @classmethod
    def _split_protected_ous(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        entries = [entry.strip() for entry in value.split(";") if entry.strip()]
        for entry in entries:
            if not _is_dn(entry):
                raise ValueError(
                    f"SAMADCON_PROTECTED_OUS: {entry!r} is not a DN such as "
                    "OU=Name,DC=example,DC=lan. Separate several with semicolons."
                )
        return entries

    @field_validator("start_dn", mode="before")
    @classmethod
    def _check_start_dn(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        text = value.strip()
        if text and not _is_dn(text):
            raise ValueError(
                f"SAMADCON_START_DN: {text!r} is not a DN such as OU=Staff,OU=Example "
                "or OU=Users,DC=example,DC=lan."
            )
        return text

    @model_validator(mode="after")
    def _proxy_user_reachable(self) -> Settings:
        """A header nginx believes from nobody does nothing, and requiring it
        would refuse every sign-in. Both are refused at start-up, by name."""
        if self.proxy_user_required and not self.proxy_user_header:
            raise ValueError(
                "SAMADCON_PROXY_USER_REQUIRED needs SAMADCON_PROXY_USER_HEADER: "
                "which header names the user."
            )
        if self.proxy_user_header and not self.trusted_proxies.strip():
            raise ValueError(
                "SAMADCON_PROXY_USER_HEADER needs SAMADCON_TRUSTED_PROXIES: the header is "
                "believed only from a proxy named there."
            )
        return self

    @property
    def netbios_name(self) -> str:
        return self.workgroup.strip().upper() or (self.realm.split(".")[0] if self.realm else "")

    @property
    def base_dn(self) -> str:
        """Default naming context derived from the realm.

        Only a fallback: the real value is read from the DC's rootDSE, which is
        authoritative and handles domains whose DN does not mirror the realm.
        """
        if not self.realm:
            return ""
        return ",".join(f"DC={label}" for label in self.realm.lower().split("."))

    @property
    def tls_verify_peer(self) -> str:
        """Value for smb.conf's `tls verify peer`.

        Only an explicit SAMADCON_LDAP_INSECURE=1 turns validation off — dev_mode
        deliberately does not, so a lab setup cannot silently become the
        production default. Individual connections can still opt out, which is
        a per-session decision the administrator makes knowingly.
        """
        return "no_check" if self.ldap_insecure else "ca_and_name"

    # -- connection targets -------------------------------------------------

    @property
    def default_target(self):
        """The container's configured domain, or None if it has none."""
        from samadcon.ad.target import ConnectionTarget

        if not self.realm:
            return None
        return ConnectionTarget(
            realm=self.realm,
            hosts=tuple(self.dc_hosts),
            label=None,
            ca_file=self.ldap_ca_file,
            insecure=self.ldap_insecure,
            profile_id="default",
        )

    def load_profiles(self) -> list[ServerProfile]:
        """Read the server profiles.

        A broken profile file must not stop the application from starting —
        administrators can still type a server address. It is logged loudly
        instead.
        """
        if self.servers_file is None:
            return []
        if not self.servers_file.exists():
            logger.warning("server profile file not found: %s", self.servers_file)
            return []

        try:
            raw = json.loads(self.servers_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.error("cannot read server profiles from %s: %s", self.servers_file, exc)
            return []

        if isinstance(raw, dict):
            raw = raw.get("servers", [])
        if not isinstance(raw, list):
            logger.error("%s must contain a list of server profiles", self.servers_file)
            return []

        profiles: list[ServerProfile] = []
        for entry in raw:
            try:
                profiles.append(ServerProfile.model_validate(entry))
            except Exception as exc:  # noqa: BLE001 — skip the bad one, keep the rest
                logger.error("ignoring invalid server profile %r: %s", entry, exc)
        return profiles


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # values come from the environment
