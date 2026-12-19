# Changelog

Generated from the annotated git tags by `scripts/build_changelog.py` — the
tag is the source, this file is a copy of it. Do not edit it by hand; the next
release overwrites it.

Each entry is the release note as it was written at the time, unedited. Where
one says something was not verified, that sentence is part of the record and
stays.

Images for every version are on GHCR: `ghcr.io/onlinecrash24/samadcon:0.5.9`
pins one exactly, `:0.5` follows the minor series, `:latest` the newest
release.

---

## 0.6.39 — 2026-12-19

Five fixes contributed by ichabot, and two that follow from them.

No security fixes. Upgrading is advised where group policies written by
Windows are edited: the first point below lost settings without a word.

- Security settings: saving any setting rewrote GptTmpl.inf and dropped
  every line that is not key = value, which is all of system services,
  registry permissions and file permissions. Those lines are kept, and
  an entry that carries an equals sign, in a path or a conditional ACE,
  is kept as it is too.
- DNS: a record added to a name that a dynamic update had deleted was
  written but answered with NXDOMAIN, because the name stayed marked as
  tombstoned. The mark is cleared in the same write.
- Group policy window: the list and the link tree show a rename, a
  disabled half and a changed link without a reload.
- Administrative templates: a setting opened again after saving shows
  what was saved, and saving it once more no longer reports a conflict.
- Kerberos: SAMADCON_TICKET_LIFETIME and SAMADCON_RENEW_LIFETIME were
  documented and had no effect once the first sign-in rewrote
  krb5.conf. They are written now, checked as krb5 durations, and the
  kinit fallback asks for the configured renew lifetime instead of 7d.

Measured on the maintainer's instance against Samba 4.22.11: the DNS
case before and after, with a name deleted through nsupdate;
GptTmpl.inf with a service entry and a file entry with an equals sign,
typed by hand, differs in the one changed line only; krb5.conf carries
the configured lifetimes; the two window fixes by hand. Not measured:
a GptTmpl.inf with such entries written by Windows, the kinit fallback
(unit test only), and anything against a Windows domain controller.

pip-audit and npm audit find no known vulnerabilities in what the image
ships. npm audit reports one advisory for the development server of
vite, GHSA-p4f5-76q4-ffq7; vite builds the frontend and is not in the
image. It is not updated in this release.

Images: ghcr.io/onlinecrash24/samadcon:0.6.39, :0.6 and :latest.

---

## 0.6.38 — 2026-12-12

What the second re-check of the review found.

Security: 0.6.37 said the points of the first re-check were corrected.
Not all were. Ronald Wiesinger - IT-Services (rowie.at) read the fixes a
second time, source only, and found one more way each for two of them, a
fallback in a third, and three new points in the bounded table of realms
that 0.6.37 itself brought. Nothing critical or high. Upgrading is
advised.

- Group policy: audit.csv with a broken byte or a byte order mark no
  longer ends the report or the editor (A-4); the copy of a policy writes
  the name that was checked, and GPT.INI refuses a name with a line
  break where it is written (A-6).
- Sign-in, the shared krb5.conf: a realm a ticket was issued in is no
  longer dropped for sixty-four realms that were only named (R-1); the
  addresses a ticket was issued through stay, and stay first, when
  sixteen others are named for the realm (R-2); a sign-in attempt adds
  nothing to a realm the operator configured (R-3).
- DNS: a zone whose name the directory does not give is not deleted; the
  name is no longer read off the DN that was asked for (A-15).

What these do not close: whoever runs a KDC the container can reach gets
a ticket from it, and with that a confirmed realm or address. A ticket
is more than a name in a form and not proof of a domain controller. The
bounds are 64 confirmed realms and 8 confirmed addresses per realm.

SECURITY.md is corrected where it said too much: a profile without a
realm is covered from the first sign-in attempt through it, and again
only from then on after every restart; the table of realms can be filled
by anyone who reaches the form. It lists more as open than before, among
it group members without range retrieval, DNS name checks
without label length, the HTML report served inline, and three
suspicions that were not confirmed.

Measured on the maintainer's instance against Samba 4.22.11: with a
configured realm krb5.conf is as before, with its two KDCs; copying a
policy, saving an audit policy and creating and deleting a zone work as
before. None of the attack paths was tried against a domain controller;
the fixes are covered by unit tests.

pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.38, :0.6 and :latest.

---

## 0.6.37 — 2026-12-11

The fixes from the second outside review, and DNS zones in the console.

Security: Ronald Wiesinger - IT-Services (rowie.at) read 0.6.36, source
only. Nothing critical or high; three medium findings and twenty smaller
ones. A re-check of the fixes found six incomplete and two new points in
the fixes themselves; those are corrected here too. Upgrading is advised.

Medium:
- A stored preference password (cpassword) no longer leaves the server,
  neither in the answers nor in the JSON report (A-1).
- A refused sign-in name no longer leaves its worker behind; enough of
  them had kept everybody from signing in (A-11).
- Editing or deleting a DNS record acts on the node the list showed, not
  on another one with an equivalent name (A-13).

Smaller, by subject:
- Group policy: a link that borrows a policy's GUID is not shown as that
  policy (A-2); names of unreadable policies are escaped (A-3); prepared
  policy files no longer end the report or the tree, a UTF-8 file with a
  broken byte included (A-4); script lines and policy names with a line
  break are refused (A-6); a gPLink that is not fully understood is not
  rewritten (A-7); a policy is bound to CN=Policies and its derived
  folder (A-8); the HTML report is sandboxed (A-10).
- Sign-in: failures count per account and address, with a brake across
  addresses (A-12); the user name is matched in full and a realm is taken
  only as a name (A-10, A-12); a typed address stays out of a configured
  realm's KDCs, the table of learned realms is bounded and makes room
  when full, and configured realms are pinned (A-5, N-1); the probe stays
  with a profile's own hosts (A-14); a CSRF token with other than ASCII
  is answered with 403 (A-9).
- Directory: the delete routes for sites, zones and OUs and the computer
  route take only their kind of object, and a system zone is known by the
  name the directory gives it (A-15, A-21); an ACE's GUID fields take
  only a GUID (A-16); an ACL with a conditional entry is not rewritten
  (A-22); a domain controller's account is not reset (A-20).
- Secrets: the attribute editor names a stored secret without showing it,
  also in the answer to a change (A-19); the audit log redacts more
  attribute names (A-18).
- Smaller corrections to a hint, to certificates that cannot be parsed
  and to the settings' types (A-23).

Not changed: SECURITY.md lists what is accepted and what is still open,
A-17 among the accepted. None of the attack paths was tried against a
domain controller; the fixes are covered by unit tests.

New: DNS zones in the console. A tester asked for it.
- "+ Zone" creates a forward zone by name or a reverse zone from a
  network (/8, /16, /24; no IPv6), replicated to the domain or the forest.
- "Delete zone" asks for the zone's name. The domain's own zone, the
  forest root's and their _msdcs zones are refused.
- Measured on Samba 4.22.11: a new zone carries the same seven
  dNSProperty values as one from samba-tool dns zonecreate, and Samba's
  DNS answers for it at once. Its ACL is the class default, which differs
  in wording from samba-tool's and not in who gets access. Not tried
  against a Windows DNS server.

The image is built anew and takes Debian's current packages with it,
among them dbus 1.16.6-0+deb13u1 (DSA-6692-1: CVE-2026-143951 in libdbus,
CVE-2026-143952 and CVE-2026-128885 in dbus-daemon, as Debian's tracker
lists them). SAMADCON runs no dbus-daemon; the library is in the image.
pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.37, :0.6 and :latest.

---

## 0.6.36 — 2026-12-06

The security policy records the outside review.

No change in what SAMADCON does.

SECURITY.md has a new section, "Security audits":
- November 2026: Ronald Wiesinger - IT-Services (rowie.at) reviewed 0.6.28,
  covering the backend, the policy layer, the front end and the container.
- The findings were fixed the same day in 0.6.29: a GPO's SYSVOL path taken
  from the directory unchecked, the console page sent without its security
  headers, a realm from the sign-in form reaching krb5.conf, and smaller
  ones around sign-in.
- Deferred, and listed under "Known and accepted": pinning the supply chain
  by digest.

The image is built anew and takes Debian's current packages with it.
pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.36, :0.6 and :latest.

---

## 0.6.35 — 2026-12-06

Maintenance: nginx and OpenSSL from Debian, and the support link.

No change in what SAMADCON does. The image is built anew and takes Debian's
security updates with it. Neither concerns SAMADCON as it is configured;
update at your convenience.

nginx 1.26.3-3+deb13u12 (DSA-6677-1, 2 December 2026):
- CVE-2026-132779: with TLS 1.3 early data switched on (ssl_early_data on),
  a crafted connection drives a worker into an endless loop.
- SAMADCON does not set ssl_early_data, and nginx leaves it off by default.
  Not affected.

OpenSSL 3.5.10-1~deb13u1 (DSA-6682-1, 4 December 2026):
- Thirteen issues, all rated low by the OpenSSL project: five in QUIC,
  three in AES-SIV and AES-GCM-SIV, two in CMS/PKCS#7 with CRL checking,
  one in DANE clients, one in TLS 1.3 with a Suite B flag, one in a PEM
  reading function called a particular way.
- SAMADCON configures no HTTP/3, and neither its nginx configuration nor
  its own code uses any of these. Not checked one by one: the ways Samba's
  and Python's libraries call OpenSSL.

The support link now leads to Ko-fi (ko-fi.com/onlinecrash24): the button
in the console, the README badge and GitHub's Sponsor button. The button
keeps its words and its look.

pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.35, :0.6 and :latest.

---

## 0.6.34 — 2026-12-01

Open the console at a container of your choosing.

Contributed by Thorsten Spille (onlinecrash24/SAMADCON#10). Thank you.

New setting SAMADCON_START_DN:
- The directory opens at this container after sign-in, instead of at the
  domain root. For a domain whose people live in one OU, which every
  administrator otherwise clicks down to after each sign-in.
- Relative to the domain ("OU=Staff,OU=Example") or a full DN.
- Only where the list starts. Nothing is hidden or refused because of it.
- A position the tab remembers (F5) still wins.
- Empty by default; without it nothing changes.
- A value that is not a DN stops the start with a message.

When the container cannot be used, the console opens at the root as before,
and the log says why, once per process:
- the container does not exist (not created yet, renamed, or a typo);
- the DN belongs to another domain than the one signed in to;
- the lookup failed.

The setting is one for all domains: with several server profiles, a relative
DN applies wherever a container of that name exists.

Cost: one more lookup at sign-in and with each session probe.

Both compose files carry a commented example line.

pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.34, :0.6 and :latest.

---

## 0.6.33 — 2026-11-21

Eight new security findings about accounts and the domain's own settings.

Prompted by a tester's own audit tool, samaudit, whose catalogue was laid
next to SAMADCON's findings. The idea is taken from there; the rules are
written from scratch. No risk score: a finding says what it was decided
from, and a number would not.

New findings (Diagnostics > Findings > Security, and in the report):
- High: the guest account is enabled.
- High: an account without Kerberos pre-authentication (AS-REP roasting).
- Medium, high on an administrator: a user account with a service name
  (Kerberoasting).
- Medium: an account that may have an empty password (PASSWD_NOTREQD).
- Medium: the krbtgt password is older than a year.
- Medium: Everyone or Anonymous in "Pre-Windows 2000 Compatible Access".
- Low: any user may join computers to the domain (machine account quota
  above zero, the default of every new domain).
- Note: a Samba series the Samba team no longer maintains.

Each rule was measured on a Samba 4.22 domain before it was written, and
skips what a fresh domain looks like:
- krbtgt's own service name, kadmin/changepw;
- the guest account, which carries PASSWD_NOTREQD while disabled;
- disabled accounts altogether;
- Authenticated Users in the pre-Windows 2000 group, which a provision
  puts there;
- a distribution's Samba package. Its maintenance is the distribution's and
  cannot be read from a series number: Debian 13 ships 4.22, fully patched,
  after the Samba team dropped the series. The rule reports only the team's
  own release.

The Samba version is taken from the rootDSE. The DC's computer object
carries one too, written at provision and not at upgrade: 4.17.12 on a DC
running 4.22.11.

The domain report has a new section, "Accounts and domain", with the values
the rules were decided from: when the krbtgt password was last changed,
whether the guest is enabled, the quota. On screen, in Markdown and in JSON.
A file saved by an earlier version shows the section as not read.

Limits:
- Not measured against a Windows DC.
- The table of Samba series reaches 4.25 and is as of 16 October 2026. A
  newer series says nothing.
- Still absent on purpose: passwords that never expire (NIST withdrew the
  advice), and machine passwords never changed (a Samba DC never changes
  its own).

Cost: two more searches and one read per report.

pip-audit and npm audit find no known vulnerabilities.

Images: ghcr.io/onlinecrash24/samadcon:0.6.33, :0.6 and :latest.

---

## 0.6.32 — 2026-11-21

Reports as JSON and Markdown, and the image rebuilt with Debian's updates.

Asked for by a tester who wants to hand a report to a language model.

Reports as files:
- The domain report (Diagnostics > Report) saves as JSON and as Markdown,
  next to printing. The file is named after the domain and the time of the
  reading.
- A policy's settings report saves as Markdown and as JSON, next to HTML.
  New route GET /api/v1/gpos/report.md, in the language of the interface.
- JSON is the reading as it was made, complete. The domain report now says
  which SAMADCON wrote it (samadcon_version) and carries a format number.
- Markdown says what the screen says, section for section, as headings and
  tables. A section that could not be read is named as such.
- Values from the directory and from SYSVOL are escaped: a pipe, a line
  break or a "#" in a policy's name cannot break a table or pose as a
  heading.

A note at the export and in the README: the file holds internals of the
domain (names, DNs, policies), and text in it comes from the directory,
where more accounts can write than one might assume. Escaping protects the
shape of the file, not its reader. SAMADCON itself still sends nothing to a
language model; what happens to the file is the administrator's decision.

No CSV: the reports are nested and do not fit one flat table.

Security updates:
- The image is built anew and takes Debian's current packages with it
  (apt-get upgrade at build time).
- pip-audit and npm audit find no known vulnerabilities; no dependency had
  to be raised.

Images: ghcr.io/onlinecrash24/samadcon:0.6.32, :0.6 and :latest.

---

## 0.6.31 — 2026-11-19

Maintenance: nginx and two Python packages, security updates.

No change in what SAMADCON does. 0.6.30 was tagged for the nginx update
and never published: the dependency audit stopped it over two Python
packages reported since 0.6.29. This release carries both.

nginx 1.26.3-3+deb13u11 from Debian, with the fixes nginx announced with
1.30.7 on 18 November 2026. Checked against SAMADCON's configuration:

- CVE-2026-123007 (HTTP/2 flow control) and CVE-2026-123633 (HTTP/2, use
  after free): SAMADCON serves HTTP/2, so both applied. Anyone who could
  reach the port could crash nginx workers without signing in.
- CVE-2026-125283 (try_files, alias) and CVE-2026-118899 (endless loop
  reading a request body over SSL): SAMADCON uses try_files, TLS and
  uploads; nginx does not say which configurations are affected.
- The others concern HTTP/3, the resolver, the mail proxy and the stream
  module, none of which SAMADCON configures.

Python packages, raised in the lock:

- dnspython 2.9.0 to 2.9.2 (CVE-2026-128089)
- opentelemetry-api 1.45.1 to 1.45.2 (CVE-2026-126360)

pip-audit and npm audit find no known vulnerabilities.

Update recommended, above all where the port is reachable without a
reverse proxy in front.

Not affected: the Apache HTTP Server issue CVE-2026-119618 (mod_http2) and
the PHP security releases of 19 November 2026. The image contains neither.

Images: ghcr.io/onlinecrash24/samadcon:0.6.31, :0.6 and :latest.

---

## 0.6.30 — 2026-11-19

Maintenance: nginx security update in the image.

No change in what SAMADCON does. The image is rebuilt with Debian's nginx
1.26.3-3+deb13u11, published after 0.6.29. It fixes the issues nginx
announced with 1.30.7 on 18 November 2026. Checked against SAMADCON's
configuration:

- CVE-2026-123007 (HTTP/2 flow control) and CVE-2026-123633 (HTTP/2, use
  after free): SAMADCON serves HTTP/2, so both applied. Anyone who could
  reach the port could crash nginx workers without signing in.
- CVE-2026-125283 (try_files, alias) and CVE-2026-118899 (endless loop
  reading a request body over SSL): SAMADCON uses try_files, TLS and
  uploads; nginx does not say which configurations are affected.
- The others concern HTTP/3, the resolver, the mail proxy and the stream
  module, none of which SAMADCON configures.

Update recommended, above all where the port is reachable without a
reverse proxy in front.

Not affected: the Apache HTTP Server issue CVE-2026-119618 (mod_http2) and
the PHP security releases of 19 November 2026. The image contains neither.

Images: ghcr.io/onlinecrash24/samadcon:0.6.30, :0.6 and :latest.

---

## 0.6.29 — 2026-11-07

Security fixes from an outside review.

Rowie (rowie.at) reviewed 0.6.28 — backend, policy layer, front end and
container — and reported the following. Thank you. Update recommended.

High: a GPO's SYSVOL path was taken from the directory unchecked.
- gPCFileSysPath is an attribute anyone who may edit a GPO may set. SAMADCON
  followed it with the signed-in administrator's ticket: a startup script
  saved into a GPO pointed at the Default Domain Controllers Policy landed
  there, and deleting a GPO pointed at the Policies folder deleted every
  policy in the domain.
- The folder now comes from the realm and the GPO's own GUID. A path that
  names another folder is refused for reading, writing and deleting
  (gpo_path_mismatch), shown in the policy's consistency check and as a
  high finding. Deleting such a GPO removes only its own folder.
- Paths with "..", ".", ":" or control characters are refused outright.

Medium: the console page went out without its security headers.
- nginx drops the server's add_header in a location that sets its own, and
  / and /assets/ set Cache-Control. CSP, HSTS and X-Frame-Options now come
  with every page, not only with the API.

Low: krb5.conf could be extended from the sign-in form.
- A realm with a line break went into the process-wide krb5.conf, before
  anyone had signed in. Realm, DNS domain and host names are now checked
  wherever a connection target is built, and once more before the file is
  written. The default domain no longer takes a realm from the form.
  SAMADCON_REALM and SAMADCON_DC_HOSTS are checked at start.

Smaller:
- An unknown account and a wrong password now get the same answer, without
  the KDC's text. The audit log keeps the real reason. Samba's own wording
  for an unknown account was not recognised at all and came out as
  internal_error, in every version before this one.
- A throttled address gets no worker thread, and at most 16 sign-ins wait
  at a time, so hanging attempts can no longer crowd out administrators.
- Before sign-in, /api/v1/servers no longer names domain controllers, and
  /api/docs and /api/openapi.json answer only with SAMADCON_API_DOCS=1.
  A profile without a label is shown by its id.
- Two more POST routes ask for the CSRF token.
- Compose no longer warns about optional variables left empty. The README
  says why an override file does not spare the three required ones.
- SECURITY.md: report vulnerabilities privately through GitHub.

Checked against a domain controller: the headers, the server list, the API
docs, the ignored realm, and the same answer for an unknown account and a
wrong password with the audit log telling them apart.

Images: ghcr.io/onlinecrash24/samadcon:0.6.29, :0.6 and :latest.

---

## 0.6.28 — 2026-11-07

Maintenance: Debian security updates in the image.

No change in what SAMADCON does. The image is rebuilt with three updates
Debian published after 0.6.27:

- zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1 (DSA-6613-1: CVE-2026-27171,
  CVE-2026-76844, CVE-2026-85091). The two heap overflows sit in zlib's
  gz* file-writing functions after a failed write; SAMADCON's uploads and
  nginx's compression go through inflate and deflate instead.
- apt and libapt-pkg7.0 3.0.4 (DSA-6607-1: CVE-2026-109518). It concerns
  apt downloading packages, which happens only while the image is built.

Neither has a known way in through a running container; the update keeps image
scanners quiet and the image current. pip-audit and npm audit find no
known vulnerabilities.

The sshhole OpenSSH issue (musl, no PAM) does not affect SAMADCON: the
image is Debian with glibc and has no SSH server.

Images: ghcr.io/onlinecrash24/samadcon:0.6.28, :0.6 and :latest.

---

## 0.6.27 — 2026-11-01

Reserved names and protected OUs.

Three optional settings for names SAMADCON will not hand out and OUs it
only shows. Without them nothing changes.

- SAMADCON_RESERVED_PREFIXES (e.g. havora-) and SAMADCON_RESERVED_NAMES
  (e.g. havora,svc-backup), separated by commas: SAMADCON refuses them
  in sAMAccountName, userPrincipalName, mail and proxyAddresses, on
  every kind of object. Compared with the part
  before @, regardless of case; a name with @ in it stands for one
  address. A value an account already has may stay, so the reserved
  account itself remains editable.
- SAMADCON_PROTECTED_OUS, separated by semicolons: SAMADCON does not
  change, create, move, rename or delete anything in these OUs, moves
  nothing into them, and does not rename, move or delete a container
  holding one. Adding a protected user to an ordinary group still works;
  only the group changes, as in ADUC.
- A typo in any of them stops the start with a message naming it.

Both are checked where every write goes through, so the dialogs, the
attribute editor, the password reset and the security tab are covered
alike. The security tab used to write past that point; it no longer
does. A refusal is in the audit log with reserved_name or protected_ou.

A help inside SAMADCON, not protection: SAMADCON acts with the signed-in
administrator's ticket, and the same administrator reaches these objects
with samba-tool or ADUC. The directory's own permissions protect them.

Asked for by a tester whose internal services run on accounts with a
common prefix. Checked against a domain controller: a reserved logon
name and mail refused, a move out of a protected OU refused, and a
broken DN stopping the start.

Images: ghcr.io/onlinecrash24/samadcon:0.6.27, :0.6 and :latest.

---

## 0.6.26 — 2026-11-01

Behind an identity provider: OIDC sign-in in front of SAMADCON.

SAMADCON can sit behind a forward-auth proxy such as Authelia, Authentik
or oauth2-proxy (for Keycloak). You sign in at the identity provider
first, with its MFA, and then at SAMADCON with your AD account as
before. There is still no single sign-on without the AD password: every
change runs with the administrator's own Kerberos ticket, and SAMADCON
keeps no privileged account of its own. The README has a new section,
"Behind an identity provider (OIDC)", with the settings, the headers per
provider and a Nginx Proxy Manager example.

- When the identity provider's session expires, the proxy answers with a
  redirect or its own page instead of SAMADCON's. The console now says
  so and offers "Reload": the identity provider's sign-in comes first,
  and the SAMADCON session carries on without signing in to AD again.
  Before, this showed as "Request failed", an empty list, or a jump to
  SAMADCON's sign-in screen.
- SAMADCON_PROXY_USER_HEADER (e.g. Remote-User) names the header that
  carries the identity provider's user. It is written into every audit
  entry of the session as idp_user, and the top bar shows "via <user>".
  nginx takes the header only from SAMADCON_TRUSTED_PROXIES and drops
  it, and any X-Samadcon-Idp-User a client sends itself, from everyone
  else.
- SAMADCON_PROXY_USER_REQUIRED=1 refuses a sign-in without that header
  (idp_user_missing), before the domain controller is asked. That closes
  the way around the proxy, straight to port 8443.
- Startup stops with a clear message if the header is set without
  trusted proxies, or required without a header.

Checked behind Nginx Proxy Manager and Authelia: the user in the audit
log and the top bar, a refused sign-in past the proxy with a forged
header, and the reload after deleting the Authelia cookie. The headers
for Authentik and oauth2-proxy are from their documentation.

Images: ghcr.io/onlinecrash24/samadcon:0.6.26, :0.6 and :latest.

---

## 0.6.25 — 2026-10-25

Maintenance: newer dependencies, Node 24 and current GitHub Actions.

No change in what SAMADCON does. pip-audit and npm audit find no known
vulnerabilities, before or after.

PHP2Shell (CVE-2026-109618, CVE-2026-109619) does not affect SAMADCON:
there is no PHP in the image. The backend is Python, the frontend a
static bundle served by nginx; checked in a running 0.6.24 container.

Python:

- fastapi 0.162.0, starlette 1.10.0, pydantic 2.14.1,
  pydantic-settings 2.16.1, dnspython 2.9.0, httptools 0.9.0,
  websockets 17.3. The declared floors move to these versions.
- FastAPI changed how forms and uploads are read between 0.143 and
  0.162. Nothing here relies on what changed; importing administrative
  templates, with one file input left empty, was checked against a
  domain controller.
- FastAPI 0.162's new operation_spans telemetry switch is off, like
  the others: requests run with an administrator's ticket.

Frontend: Vite 8, Vitest 5, TypeScript 7, React 19.3.1. The bundle is
built by Node 24 (LTS) instead of 22.

CI: the GitHub Actions move to their current major versions.

Images: ghcr.io/onlinecrash24/samadcon:0.6.25, :0.6 and :latest.

---

## 0.6.24 — 2026-10-20

Settings, kept in the domain: mandatory fields for new users, and the CN.

A new Settings tab edits SAMADCON's own settings. They are kept in the
domain it manages, not in the container: CN=SAMADCON,CN=Program Data, an
object of the class AD has for application settings (msDS-App-Configuration),
with one JSON document in msDS-Settings. No schema extension is needed;
this was measured on Samba 4.22.11. Every SAMADCON instance on the domain
reads the same settings, and the domain's backup holds them.

- The object is created on the first save, with a read entry for
  Authenticated Users, so the rules hold for delegated admins too.
  Changing the settings needs write access to it, by default Domain Admins;
  without it the tab is read only and says so.
- A save is refused if someone else saved in the meantime. Keys this
  version does not know are kept. A document that is not JSON is
  reported, not overwritten.

Mandatory fields when creating and copying users:

- A tester registers users for Authelia, which needs a mail address on
  every account. Any typed user field can be made mandatory.
- The New user and Copy dialogs now have a mail field, and an input for
  each other mandatory field. Create waits until they are filled, and the
  footer says in red what is still missing.
- On a copy, what the template carries over counts as filled; it never
  carries the mail address, as in ADUC.
- The server refuses a new or copied user without the mandatory fields,
  before anything is written. A mail address given has to look like one.

What a new user's CN starts as:

- The Full name field, the object's name and the Name column in the list,
  is prefilled either from first and last name, or the logon name without
  them, as ADUC builds it, or from the logon name, as one tester asked.
  Without a saved setting it is ADUC's rule; it was the logon name until
  now, so set "From the logon name" to keep that. It can be typed over
  either way.

Images: ghcr.io/onlinecrash24/samadcon:0.6.24, :0.6 and :latest.

---

## 0.6.23 — 2026-10-18

More of what ADUC and GPMC enforce, compared against Microsoft's documentation and measured against ADUC on Windows 11.

- "User cannot change password" on the Account tab. It is not a bit of
  userAccountControl; ADUC turns the allow entries for SELF and Everyone
  on the "Change Password" right into denies, and SAMADCON now does the
  same, in one write to the ACL with OK or Apply. Clearing it restores
  SELF and Everyone, once each. Measured with ADUC: clearing it there left
  Everyone twice and SELF missing; SAMADCON puts that right when the option
  is set and cleared again.
- "User must change password at next logon" and "User cannot change
  password" cannot be saved together, as in ADUC, with its wording. A
  password reset with "must change" is refused on such an account before
  the password is set.
- Account lockout: with a threshold above 0, "Reset account lockout counter
  after" must not be longer than the lockout duration. This is checked in
  Diagnostics > Password policy and in a GPO's account lockout settings.
- Group scope: the General tab offers only the changes Microsoft allows
  from the current scope, and says why the others are not possible: global
  and domain local only by way of universal, global to universal not while
  the group is a member of a global group, domain local to universal not
  with a domain local member, universal to global not with a universal
  member. The server checks the same before writing.
- The Account tab has ADUC's two options "This account supports Kerberos
  AES 128/256 bit encryption", as bits of msDS-SupportedEncryptionTypes.
  Other bits are kept; an attribute left with none is removed.

Images: ghcr.io/onlinecrash24/samadcon:0.6.23, :0.6 and :latest.

---

## 0.6.22 — 2026-10-18

"Must change password" and "Password never expires" exclude each other.

A tester ticked "User must change password at next logon", saved it with
"Password never expires", and reopened the account with both ticked. A
copy of a template whose password never expires came out the same way.
ADUC does not allow the pair: ticking one clears the other.

- Account tab: ticking one clears the other, and the sentence ADUC shows
  for it appears under the options. An account that already has both says
  so and asks for one to be cleared.
- Copy: the dialog now shows "Password never expires", set as the
  template has it, as ADUC's copy wizard does. If it is set, "must change"
  starts cleared, and the two exclude each other.
- Reset password: on an account whose password never expires, "must
  change" is cleared and locked, with the reason beside it.
- The server refuses the pair when an account is created or copied, when
  "must change" is set, and when a password is reset with it, before
  anything is written. A reset is no longer left half done with the
  password changed and the option refused.
- A copy through the API that does not say whether the password never
  expires: an asked-for "must change" wins over the template's "never
  expires". A password handed to someone should be replaced.

Images: ghcr.io/onlinecrash24/samadcon:0.6.22, :0.6 and :latest.

---

## 0.6.21 — 2026-10-18

Three fixes in how permissions are read and compared.

- A permission that already exists is now recognised when it is added
  again. SAMADCON writes an entry with a hex mask and the trustee's full
  SID; Samba hands the ACL back with right letters and SID aliases, for
  example (A;;RP;;;DA). The two were compared as text, so the same
  permission could be added twice. Entries are now compared by what they
  mean: the rights as a mask, the trustee as a SID, GUIDs without braces or
  case, and the flags in any order. An entry that cannot be taken apart,
  such as a conditional one, is still compared as text.
- Resolved account names (SIDs) have a cache of their own. They used to
  share the schema cache, which holds 32 entries, so a larger ACL pushed
  the schema out and every SID was looked up again for the next one.
- Permissions are read with an explicit sd_flags control (owner, group
  and DACL), instead of whatever the server returns by default for the
  account.

Images: ghcr.io/onlinecrash24/samadcon:0.6.21, :0.6 and :latest.

---

## 0.6.20 — 2026-10-18

A way to support SAMADCON: Buy Me a Coffee.

- The console shows a small "Buy me a coffee" button between the signed-in
  user and Sign out, and the sign-in page shows it under its footer. It
  links to https://buymeacoffee.com/onlinecrash24 and opens in a new tab.
  The cup is drawn by the page itself, so the console's content security
  policy still allows images from the console only. On a narrow window
  only the cup is shown.
- The README, in English and German, carries a Buy Me a Coffee badge.
- The repository has a .github/FUNDING.yml, which gives it GitHub's
  Sponsor button.

Nothing else changed.

Images: ghcr.io/onlinecrash24/samadcon:0.6.20, :0.6 and :latest.

---

## 0.6.19 — 2026-10-18

Nothing written without OK, Apply, Save or a question first.

A tester found that removing an entry on an object's Security tab took
effect at once, with no OK pressed. The attribute editor in the same window
worked the same way.

The property sheet:

- The Security tab queues its changes. Delete strikes an entry through and
  Undo takes it back; added entries and delegations are shown as not saved
  yet and can be discarded. OK or Apply writes them; Cancel discards them.
- The attribute editor queues its edits in the same way.
- What the Security tab queued is written in one go, through the new
  PUT /security/acl: one read, a check against the permissions the tab
  read, and one write. If any part is refused, nothing is written. This
  includes delegations, whose entries were written one by one before, so
  a failure partway could leave some of them behind.

Elsewhere:

- A question first before removing a link from a policy's Links tab,
  stopping a folder redirection, deleting a script file, switching a
  policy's WMI filter, and resetting a computer account. The last is
  asked from the menu and from the row of buttons, as ADUC asks.
- User rights and the members of restricted groups are edited as a draft
  per card, with Save and Discard, like the settings beside them. Each
  account picked or removed was written at once before. Removing a whole
  restricted group asks first.

Unchanged, as in GPMC and ADUC: a policy's enabled halves, a link's
enabled and enforced switches, the order of preference items, and
enabling or unlocking an account still act at once.

Also:

- The favicon reads SAM, AD, CON.
- The functional level's schema step says why it names Windows Server
  2019 for level 2016.

Images: ghcr.io/onlinecrash24/samadcon:0.6.19, :0.6 and :latest.

---

## 0.6.18 — 2026-10-17

The functional level: where it stands, what a raise needs, and the command.

Diagnostics has a new Functional level tab. It shows the domain and forest
level, the level every DC runs at, the schema version and how far
samba-tool domain functionalprep has run. For each higher level it lists
what is still missing, in the order to do it, each with the line or
command to run on the DC:

- the "ad dc functional level" line in smb.conf of each DC that is below
  the level, and a restart;
- samba-tool domain schemaupgrade --schema=2019, before 2016;
- samba-tool domain functionalprep for the level.

Once nothing is missing, it shows the samba-tool domain level raise command
for the chosen level, for the domain and the forest together, the domain
alone, or the forest alone, with a warning that a raise cannot be undone.
"Check again" reads the state anew after each step.

SAMADCON does not raise the level itself. A Samba DC lets nobody change
msDS-Behavior-Version over LDAP, and drops the relax control from an LDAP
request; samba-tool writes it on the DC. This was measured on a throwaway
Samba 4.22 DC.

What functionalprep left is read from CN=ActiveDirectoryUpdate, with the
revisions Samba's own code expects. A domain provisioned with Samba 4.22
already has the 2019 schema and the prep; an older one may not.

On Windows DCs the tab shows the state only.

Also:

- Windows Server 2025 is shown as functional level 10. It was taken for 8
  and shown as "Unknown (10)".
- Diagnostics > Overview reads the levels from the directory, so a raise
  shows without signing in again.

Images: ghcr.io/onlinecrash24/samadcon:0.6.18, :0.6 and :latest.

---

## 0.6.17 — 2026-10-17

Common options and item-level targeting for preference items, in a GPMC-like list.

The GPO editor's Windows Settings and Control Panel Settings tabs now
edit what GPMC shows on an item's Common tab:

- Stop processing items in this extension if an error occurs.
- Run in logged-on user's security context (user half only).
- Remove this item when it is no longer applied. This turns the action
  into Replace, as GPMC does.
- Apply once and do not reapply. This and the remove option exclude
  each other, as in GPMC.
- Item-level targeting by security group, organisational unit, user and
  computer name. Each condition has AND/OR and "is not"; a group or OU
  can be checked against the user or the computer. Groups, OUs and users
  are picked from the directory; SAMADCON writes the name and SID that
  GPMC writes.

Targeting that holds anything else, such as collections or other filter
types, is shown by name and kept as it is; edit it in GPMC.

The file format was taken from GPMC reference files written on Windows
11. Reading and writing them again gives the same bytes. On a Windows 11
client, a drive mapped by SAMADCON with an OU condition was applied as
expected, and GPMC opens the items SAMADCON writes.

The list now looks like GPMC's:

- Each type is a table with name, order, action and the type's own
  column (path, key, target). An item with targeting is marked.
- Double-click or Enter opens the item in a window with the General and
  Common tabs.
- A right-click opens Properties, New, Move up, Move down and Delete.
  Shift+F10 or the menu key does the same, and Delete asks to remove
  the selected item.
- Changes are saved when the window is confirmed, when an item is moved
  and when one is deleted. There is no separate Save button any more.

The drive letter is picked from a list.

Images: ghcr.io/onlinecrash24/samadcon:0.6.17, :0.6 and :latest.

---

## 0.6.16 — 2026-10-17

Samba and Windows domain controllers told apart where the password policy differs.

A tester runs SAMADCON against three classic Windows domains. 0.6.15
said that a GPO's password and lockout settings have no effect on domain
accounts, and offered to edit the domain object's values instead. That
is right on a Samba DC and wrong on a Windows DC: there the DC copies the
Default Domain Policy onto the domain object, and would overwrite an
edit made there at its next policy refresh.

SAMADCON now asks the rootDSE for vendorName and vendorVersion at sign-in.
Samba names itself there ("Samba Team (https://www.samba.org)", measured
on 4.22.11); a Windows DC sends neither, and Microsoft's list of rootDSE
attributes has neither.

- Diagnostics > Password policy offers Edit on a Samba DC only. On a
  Windows DC it says that the DC takes the policy from the Default
  Domain Policy, and where to change it.
- The GPO editor's note that these settings do not reach domain accounts
  is shown on Samba DCs only.
- The API refuses to write the domain password policy on a Windows DC,
  before reading or writing anything, with its own translated message.
- Diagnostics > Overview names the server software: "Samba 4.22.11", or
  "Windows Server".

If you run SAMADCON against Windows DCs and changed the password policy
through Diagnostics in 0.6.15: the Default Domain Policy will have set it
back. Change it in the Default Domain Policy instead.

The Windows side is still to be confirmed against a Windows DC.

Images: ghcr.io/onlinecrash24/samadcon:0.6.16, :0.6 and :latest.

---

## 0.6.15 — 2026-10-16

The domain password policy editable, German error hints, and a stale DN after a delete.

**The domain password policy, editable.** A tester set the password
policy in the Default Domain Policy, created a user, and was held to the
old values. On a Samba DC the policy for domain accounts is the domain
object's own attributes - minPwdLength, pwdProperties, the ages, the
lockout values. A Windows DC copies the Default Domain Policy onto them;
a Samba DC does not.

- Diagnostics > Password policy has an Edit button for all nine values.
  They are written as `samba-tool domain passwordsettings set` writes
  them: the same ranges, 0 as "never" for the maximum age, the lockout
  duration and the reset window, the maximum age kept above the minimum,
  other pwdProperties bits left alone. Only changed values are sent, and
  every change is audited.
- The card also shows the lockout reset window, and "1 Tag" instead of
  "1 Tage".
- In the GPO editor, the password and lockout settings say that a Samba
  DC does not apply them to domain accounts - they do reach the local
  accounts of Windows clients - and where the values in force are edited.
  A password policy in a GPO linked anywhere but the domain, the Default
  Domain Controllers Policy included, has no effect on domain accounts on
  Windows either.

**Deleting the open container.** With an OU open, deleting it worked, and
the list then showed "Das Objekt existiert nicht": it asked the DC for
the children of the OU it had just deleted. Only the selection had been
cleared. The open container now moves to the parent after a delete, and
follows a rename or a move, from the list, the tree, the context menu or
the detail pane, which had also left a deleted object selected.

**German error hints.** 43 error codes came with an English hint from
the server under a German message. All of them are translated, and CI
now fails on a hint without a German one, as it already did for codes.

Checked on a Samba 4.22 DC: the password policy edited from the console
and confirmed with `samba-tool domain passwordsettings show`, an open OU
deleted without an error, a German hint on a protected OU.

Images: ghcr.io/onlinecrash24/samadcon:0.6.15, :0.6 and :latest.

---

## 0.6.14 — 2026-10-14

The image rebuilt with Debian's curl security update.

Debian published DSA-6558-1 for curl on 14 October 2026 (CVE-2026-8286,
CVE-2026-8924, CVE-2026-8927, CVE-2026-92392). The 0.6.13 image, built on
9 October, carries curl and libcurl4t64 8.14.1-2+deb13u5; this one carries
8.14.1-2+deb13u7, the fixed version.

SAMADCON uses curl in one place only: the container's health check, which
asks SAMADCON itself on 127.0.0.1 for its health. curl never talks to an
address anyone outside the container chooses, so the exposure was small -
but the vulnerable version was in the image, and scanners report it.

Nothing else changed. pip-audit and npm audit report no known
vulnerabilities, and CI held the build to having no pending Debian
security update, as it does every build since 0.6.12.

Images: ghcr.io/onlinecrash24/samadcon:0.6.14, :0.6 and :latest.

---

## 0.6.13 — 2026-10-09

No pip in the image, and the frontend's dependencies audited in CI.

A Trivy scan of the 0.6.12 image reported no known vulnerabilities, in
the Debian packages or the Python ones. It did list two things this
release takes care of.

**pip is gone from the running image.** pip 25.1.1 sat in the venv, and
Debian's python3-pip was installed as well, though nothing in the
running container installs anything. Both are gone: python3-pip is no
longer installed, and the venv's own pip is removed once the
dependencies and SAMADCON are in. The build now stops if pip can still
be imported. The test image, which is never shipped, takes pip back to
add pytest.

**The frontend's dependencies are audited.** pip-audit has held the
Python lock in CI for a while; nothing held the npm lock, and Trivy
cannot see those packages in the image - React and the rest arrive as
one built bundle. npm audit now runs over what is bundled. Build tools
are left out: their advisories are mostly about the development server,
which never runs here. Before it went in, the same command was shown to
fail on a package with a known advisory.

Images: ghcr.io/onlinecrash24/samadcon:0.6.13, :0.6 and :latest.

---

## 0.6.12 — 2026-10-05

Debian security updates in the image, sortable policy list, updated dependencies.

**Security updates that never reached the image.** Measured on the
0.6.11 dev image: OpenSSL (libssl3t64, openssl, openssl-provider-legacy)
and PCRE2 were one Debian security update behind. The image's package
layer came out of the CI build cache, which is only invalidated when
Debian republishes its base image - fixes released in between never
arrived, and packages of the base image itself were not even touched by
an install.

- The package layer now upgrades before it installs and is rebuilt at
  most once a day (APT_REFRESH, set by CI to the build date); every other
  build of the day still uses the cache.
- CI now fails if the built image has any pending update from Debian's
  security suite. It failed on the four packages above before the change
  and passes after it.

If you pin an image version: this release carries the updates; earlier
ones keep what they were built with.

**Sorting the policy list.** A tester asked to choose how policies are
sorted. Name and Changed are now clickable column headers, as in the
object list, and the choice is remembered. With a domain or OU picked,
the list shows the link order as its first column - GPMC's "Link Order",
the order that decides which policy wins - and sorts by it unless asked
otherwise. That order is what had looked like "sorted by date".

**Dependencies.** pip-audit and npm audit report no known
vulnerabilities, before or after.

- Python: cryptography 50.0.2 (wheels with OpenSSL 4.0.3), fastapi
  0.142.2, python-dotenv 1.2.4, uvloop 0.23.0, websockets 17.2.
- FastAPI 0.142 brings native OpenTelemetry and a dependency on
  opentelemetry-api; by default it traces every request and sets up OTLP
  export by itself when an OTEL_EXPORTER_OTLP_* endpoint is set and the
  SDK is installed. The image has no SDK, so nothing would have left it;
  SAMADCON now switches all of it off explicitly regardless.
- Frontend: React 19.3.0, React Query 5.104.1.

Images: ghcr.io/onlinecrash24/samadcon:0.6.12, :0.6 and :latest.

---

## 0.6.11 — 2026-10-04

Empty attributes in the attribute editor, and preferences split the way GPMC splits them.

**Attributes without a value.** A tester asked for what RSAT's attribute
editor does: list every attribute an object may have, not only those
that are set. The attribute editor now has a switch, "Leere Attribute
anzeigen" / "Show empty attributes", off by default and remembered by the
browser. With it on, SAMADCON asks the object which attributes it may
have (allowedAttributes) and which of those your account may write
(allowedAttributesEffective), and reads the schema for the rest.

- Empty attributes are listed below the set ones as "not set".
- One can be filled in where your account may write it and it is plain
  text. Constructed attributes (tokenGroups), back links (memberOf),
  system-only attributes (objectGUID), binary values (thumbnailPhoto) and
  attributes SAMADCON edits elsewhere stay read-only; the tooltip says
  why.
- Every attribute now says whether it takes one value or several. For a
  single-valued one the edit dialog accepts one line only, instead of
  leaving the refusal to the DC.

Measured on a Samba 4.22 DC for a user object: 391 attributes allowed,
279 of them writable for the administrator, 38 with a value.

**Preferences in two tabs.** In GPMC, Preferences ("Einstellungen") has
two branches, and the single tab held types from both. It is now two
tabs, as in GPMC:

- "Windows-Einstellungen" / "Windows Settings": drive maps, registry,
  files, folders, shortcuts, environment.
- "Systemsteuerungseinstellungen" / "Control Panel Settings": printers,
  local users and groups, services, scheduled tasks.

Images: ghcr.io/onlinecrash24/samadcon:0.6.11, :0.6 and :latest.

---

## 0.6.10 — 2026-10-04

New policies get their folder permissions without object ACEs, on every DC.

**Confirmed on Synology.** The tester who could not create policies on a
Synology Directory Server reports that 0.6.9 works there.

**What changes.** 0.6.9 removed the "Apply group policy" object ACE from
a new policy's folder permissions only when the DC refused it. Samba's
dsacl2fsacl in 4.21 and 4.22 - the version in the image - puts it there
(Samba bug 14927, fixed in 4.23). A Samba DC accepts it, so there it
stayed. Measured since on a Samba 4.22 DC, that is not harmless: the DC
passes the ACE on to every file and folder created in the policy
afterwards, and the inherited copies come out malformed - Samba's
inheritance of object ACEs is broken (bug 9821). It happens whoever
creates the file: GPMC, samba-tool or SAMADCON.

From this release a new policy's folder gets only the allow and deny
ACEs, as Samba 4.23 writes them, on every DC. With nothing to inherit, a
file GPMC later added to such a policy carried clean permissions.

**What it does not change.** Policies created elsewhere, or reset with
`samba-tool ntacl sysvolreset` on Samba 4.21 or 4.22, still carry the
ACE on their folder, and new files in them still inherit it. That needs
a fix in Samba itself.

**About sysvolcheck.** `samba-tool ntacl sysvolcheck` expects every file
of a policy to carry exactly its folder's permissions. That holds right
after `sysvolreset` and for no file written afterwards, by any tool,
since new files inherit permissions instead. On a 4.21/4.22 DC it also
expects the object ACE on the folder. A report from it about policies
that have been edited, or created by SAMADCON, is therefore expected.

Images: ghcr.io/onlinecrash24/samadcon:0.6.10, :0.6 and :latest.

---

## 0.6.9 — 2026-10-04

New policies can be created on a Synology Directory Server.

A tester on a Synology Directory Server could not create, copy or restore
any policy: "Access denied" every time. 0.6.8 aligned SAMADCON with
samba-tool and removed a stray SACL flag, the first suspect - and it
still failed. Narrowed down on his DC:

- `samba-tool gpo create` on the DC itself (Samba 4.15.13) worked, with
  Kerberos too;
- the same command from the SAMADCON container (Samba 4.22.11) failed
  exactly as SAMADCON did, when setting the policy folder's permissions.

**What happened.** The folder's permissions are derived from the policy
object's with Samba's own dsacl2fsacl. In Samba 4.21 and 4.22 it carries
the object's "Apply group policy" entry - an object ACE, which only means
something in the directory - into the file permissions (Samba bug 14927,
fixed in 4.23). A Samba DC stores it. A Synology Directory Server keeps
permissions in its own ACL system and refuses the whole set.

Measured on his DC with a test folder: the permissions as Samba 4.22
builds them were refused, the same permissions without the object ACE
were accepted.

**The fix.** SAMADCON sets the permissions as before. If the DC refuses
them, it removes the object ACEs - which is what Samba 4.23 writes - and
sets them once more; the log says so. A DC that takes them the first
time, as every Samba DC does, gets them unchanged, and its own
`samba-tool ntacl sysvolcheck` stays clean.

Creating a policy on the Synology itself through SAMADCON is still to be
confirmed by the tester; the permissions it now sets there are the ones
measured as accepted.

Images: ghcr.io/onlinecrash24/samadcon:0.6.9, :0.6 and :latest.

---

## 0.6.8 — 2026-10-03

New policies get their SYSVOL permissions the way samba-tool sets them.

A tester could not create any policy: "Access denied" on every attempt,
while `samba-tool gpo create` with the same account worked. Comparing the
two on a Samba 4.22 DC turned up two differences, and the first one
affected every installation.

**Permissions below the policy's folder.** SAMADCON set the policy's
permissions on its folder after Machine, User and GPT.INI were already in
it - and over SMB, setting a folder's permissions does not reach what it
already holds. So every policy created, copied or restored with SAMADCON
kept the share's general permissions below its top folder:

- security filtering did not apply to the policy's files;
- someone delegated to edit the policy could not write its content;
- `samba-tool ntacl sysvolcheck` stopped at the first such file.

Now the empty folder gets the permissions first, and everything put in it
inherits them. Measured: folder, Machine and GPT.INI carry exactly the
permissions samba-tool gives them.

**A SACL flag without a SACL.** The permissions are derived from the
policy object's own, which SAMADCON read whole, SACL included. Samba's
dsacl2fsacl copies the descriptor's header flags but not the SACL, so the
folder's descriptor claimed one that was not there (type 0x9814 against
samba-tool's 0x9004). Samba passes over that. A Synology Directory Server,
which keeps permissions in its own ACL system, refused it - most likely
the tester's "Access denied". SAMADCON now asks for owner, group and DACL
only, as samba-tool does. Confirmation on Synology is still outstanding.

**If you created, copied or restored policies with SAMADCON before:**
their permissions below the top folder are still the share's. On the DC,
`samba-tool ntacl sysvolreset` sets all SYSVOL permissions anew from the
directory; `samba-tool ntacl sysvolcheck` should then pass. Not on a
Synology Directory Server - its sysvolcheck cannot read the permissions.

Images: ghcr.io/onlinecrash24/samadcon:0.6.8, :0.6 and :latest.

---

## 0.6.7 — 2026-10-03

Multi-line administrative template values no longer take the backend down.

A tester saved "Remove Default Microsoft Store packages from the system"
with a list of package names and got an HTTP 502 - and was signed out,
as was everyone else signed in to that console.

**What happened.** Since 0.6.6 SAMADCON packs Registry.pol itself, and it
handed Samba's preg binding a list for a multi-string (REG_MULTI_SZ). The
binding does not raise on that: it trips a C assertion (PyBytes_Check)
and aborts the process. nginx answered 502, and since sessions live in
the backend's memory, they went with it. Nothing was written - the abort
came before the file was saved - so affected policies are unchanged.

Only values of type REG_MULTI_SZ were affected: the template elements
shown as a multi-line text box. Check boxes, numbers, single-line text
and lists of values were not.

**The fix.** Measured in the image: preg takes and returns a multi-string
as one block of bytes - each string UTF-16LE with its terminator, then one
more. SAMADCON now builds that block when writing and splits it back into
its strings when reading, which it also got wrong.

**Why it got through.** The binding was only exercised by the integration
tests, which CI does not run. A new test now packs and reads back every
value type through Samba's own binding in the CI image. Pushed before the
fix, it aborted CI at the tester's package names; with the fix, it passes.

Checked on a Samba 4.22 DC: a policy with two multi-line fields saved,
edited and saved again - the lines in Registry.pol as entered, the
removed line gone, the version advanced once per save.

Images: ghcr.io/onlinecrash24/samadcon:0.6.7, :0.6 and :latest.

---

## 0.6.6 — 2026-10-02

Administrative templates on a policy whose GPT.INI is hidden.

A tester set an administrative template and was told his account lacked
the permission; saving again went through and the value was there. It
looked like a hiccup. It was worse: the policy's version never moved, so
every client that already had the policy kept the old setting, and no
console said why.

**What happened.** Templates were written through Samba's own
RegistryGroupPolicies. It writes Registry.pol, then the version in
GPT.INI, each with a plain savefile - and SMB refuses that with
ACCESS_DENIED on a file marked hidden or read-only. Registry.pol was
written, GPT.INI was refused. Saving again "worked" only because the
value was already in the file, so there was nothing left to write, the
version included.

**The fix.** Templates now go through the same paths as every other
editor in SAMADCON: Registry.pol merged in SAMADCON (key and value name
compared without case, a value replaced where it stands, new ones
appended, everything else kept), written by SAMADCON's SYSVOL writer -
which has opened hidden files in place since GPMC's hidden scripts.ini -
and the version advanced once, in AD and GPT.INI together.

**If you met this:** after updating, change one setting of the affected
policy and save it. That advances the version, and clients pick up the
earlier changes with it.

Reproduced on a Samba 4.22 DC before the fix: GPT.INI set hidden, the
first save refused, the second accepted, versionNumber and GPT.INI at 0
both times. After the fix: the first save accepted, both at 1, GPT.INI
still hidden.

Images: ghcr.io/onlinecrash24/samadcon:0.6.6, :0.6 and :latest.

---

## 0.6.5 — 2026-09-27

The event logs and the advanced audit policy, in the policy editor.

A tester asked where parts of GPMC's "Windows Settings" had gone. This is
the first of four gaps to be closed, one release each, and like every part
of the editor it was measured before it was built: a reference GPO made in
the German GPMC gave the files and the extension registration, and
`auditpol /list /subcategory:* /v` on Windows 11 gave the sixty
subcategories with their GUIDs. Both files are in the tests, and sha256sum
on the domain controller matched them byte for byte.

**Advanced audit policy.** A new node under Security Settings: nine
categories, sixty subcategories, each not configured, no auditing,
success, failure or both, saved a category at a time. It lives in
audit.csv - UTF-8 without a byte-order mark, CRLF, seven columns, header
and texts in the language of the console that wrote it - so SAMADCON reads
it by column and GUID, never by header name, and keeps rows it does not
edit. "Not configured" and "no auditing" are different: the first leaves
the subcategory out, the second writes it with 0. The file has its own
client-side extension, which is registered on save. The switch that makes
Windows apply the subcategories instead of the nine categories is shown
on its own card above them.

**Event logs.** Size, retention method, days and guest access for the
system, security and application log, in GptTmpl.inf with the other
security settings.

**Two fixes found by the measurement.**
[Registry Values] is now written without spaces around the equals sign,
as GPMC writes it; the rule had come from a file whose section was empty.
And the report did not know audit.csv, so the extension GPMC registers
for it read as surplus, and reconciling offered to remove it - leaving
every client ignoring the policy. The report now names the subcategories.

Verified against the DC and a Windows 11 client: a GPO made in SAMADCON
and linked to a test OU, then gpupdate. auditpol showed the two
subcategories as set; the registry held the new security log size
(MaxSize 0x4000000) while wevtutil still showed the old one, which is
why the editor points at the registry value. GPMC opened the GPO without
error and showed the same values. Unlinking it took both back on the
client.

Images: ghcr.io/onlinecrash24/samadcon:0.6.5, :0.6 and :latest.

---

## 0.6.4 — 2026-09-26

Template uploads above 8 MB, a SYSVOL connection that recovers, and every error in German.

Most of this release came out of testing the template import against the
maintainer's Samba 4.22 DC.

**Uploads above 8 MB failed.** nginx spools a request body above its
memory buffer to disk before the application sees it, and the spool sat
on /run/samadcon - an 8 MB tmpfs in the compose file, sized for a pid
file. Microsoft's 14 MB template MSI met nginx's own HTML 500 ("No space
left on device") and never reached SAMADCON; large downloads such as a
GPO backup used the same spool. The spools now live in /var/lib/nginx.
A new CI step starts the container with that same 8 MB tmpfs and sends
20 MB through it; it was committed first, on its own, and failed with
the error from the DC before the fix made it pass.

An answer that did not come from SAMADCON said only "The upload failed."
It now names the HTTP status, says it was not SAMADCON answering, and
points at nginx's error log.

**A dropped SYSVOL connection is opened again.** `smbcontrol smbd
close-share sysvol` - the README's remedy for a client's lease on the
central store - ended SAMADCON's own connection to the share too. It was
never reopened, and every failure read as "not there": the central store
appeared absent, the editor offered to create one, and configured
policies had no templates to be shown with, until the administrator
signed out. A call the server dropped is now repeated once on a new
connection, and a refused path is reported as refused. Verified on the
DC: close-share, then the store and a policy's settings still shown
without signing in again, and the log naming NETWORK_NAME_DELETED.

**Every error code has German words.** 117 of the 236 codes the backend
can raise had none, and an administrator working in German met them in
English. Where the English sentence names a value - a field, a limit, a
record type, the file - the value now travels in the error's context so
the translation can name it too; a refused template says which file and
why. scripts/check_translations.py reads every code from the backend's
syntax tree and fails the lint job on one without a German entry.

**The interface language can be set for a deployment.**
SAMADCON_DEFAULT_LANGUAGE (en or de) applies to anyone who has not picked
a language with the DE/EN switch; unset, the browser decides as before,
and a picked language always wins. Both compose files carry it commented
out. Anything but en or de stops the container from starting.

Verified on the DC: the 14 MB MSI imported with "skip" (696 skipped) and
with "replace" (696 replaced), a broken .admx refused and not written,
and the SYSVOL reconnect as above. The German texts and the default
language were checked by tests, not yet in a browser against the DC.

Images: ghcr.io/onlinecrash24/samadcon:0.6.4, :0.6 and :latest.

---

## 0.6.3 — 2026-09-26

Choose where a copied account goes.

A follow-up to 0.6.2's onboarding. The copy dialog put the new account in
the template's OU and only said so; the server already accepted another.
"Change..." beside the target now opens a container browser - up one
level, and the containers below - and OK takes the one on screen. The
template's OU stays the default, since that is where a template is kept.

The browser is the one Move uses, taken out of the Move dialog so the
two walk the directory the same way. On the way, Move's "up one level"
now finds the parent with the same escape-aware parsing as the rest of
the interface, instead of cutting at the first comma - a container
whose name holds an escaped comma no longer sends it somewhere wrong.

The rows in the copy dialog that hold buttons are no longer labels: a
click on a label's caption presses the first button inside it, which
would have opened the picker or copied the password.

Verified on a Samba 4.22 DC: a template in one OU, the copy created in
another, with groups, primary group, paths and a generated password
that answered NT_STATUS_PASSWORD_MUST_CHANGE; the audit entry named the
new OU and held no password. Move, which now shares the browser, was
checked on the same DC once the release was out: a user moved into an
OU, back to CN=Users by way of "up one level", and into the OU again.

Images: ghcr.io/onlinecrash24/samadcon:0.6.3, :0.6 and :latest.

---

## 0.6.2 — 2026-09-26

Onboarding: copy a user from a template account.

A user asked for account templates for onboarding - predefined groups,
the password set automatically - after building something like it in
n8n. SAMADCON does it the way ADUC does, with a template account in the
directory, so there is nothing to store and every administrator sees
the same templates.

**The template.** An ordinary, disabled user in the OU new colleagues
belong in, a member of the groups they need, with their department,
company and paths. "Copy..." on any user creates an account from it.

**What comes along.** The groups - each can be left out in the dialog,
and a primary group other than Domain Users comes too - department,
company, manager, the address without the street, profile and home
folder, logon script, logon hours, workstations, expiry date and
account options. A path ending in the template's logon name ends in the
new one: \\server\home\_Template_Sales becomes \\server\home\mmuster.
Description, office, telephone, mail, title and street stay behind.

**The password.** Generated by default, to the domain's policy: at least
16 characters and the domain minimum, a character of every class,
nothing that reads as something else, and never the account's own
names, which complexity would refuse. It must be changed at first
logon, is shown once after the account exists, and is stored nowhere -
not in the audit log either.

**When something fails.** Groups are added once the account exists, one
at a time; a group the signed-in account may not write to is reported
and the account stays.

Also: the BitLocker button now says what it shows, the recovery
password.

Verified on a Samba 4.22 DC with a template whose primary group was not
Domain Users: fields, paths, groups and primary group as expected, the
generated password answered NT_STATUS_PASSWORD_MUST_CHANGE, and the
audit entry held no password. That test found one bug before release -
the copy reported Domain Users as a group it could not join, although
the account ended up in it - fixed in this version.

Images: ghcr.io/onlinecrash24/samadcon:0.6.2, :0.6 and :latest.

---

## 0.6.1 — 2026-09-26

BitLocker recovery keys, beside LAPS.

A user asked for it after trying the console: where Windows clients
store their BitLocker recovery information in the directory, SAMADCON
now shows it, and finds it by key ID.

**On a computer.** Under the LAPS password, the recovery keys stored for
the computer: key ID and date, never the password. Each recovery
password is read by its own request, recorded in the audit log with the
key ID and without the password, and shown with a button to copy it.

**By key ID.** The recovery screen shows the first eight characters of a
key ID and nothing about the computer. The domain's context menu has
"Find BitLocker recovery password", as ADUC does, and finds the key
domain-wide.

**Who may read it is the directory's decision.** The recovery password
is a confidential attribute. On the maintainer's Samba 4.22 DC an
account without the right does not see the recovery object at all and
is told no key is stored; an account that sees the key but not the
password is told it cannot read it, rather than shown an empty key. A
schema without the recovery class says so, instead of reading as no
keys stored.

Verified on a Samba 4.22 DC with a recovery object created for the
test: listing, reveal, search, the audit entry, and an ordinary account
that saw nothing.

Images: ghcr.io/onlinecrash24/samadcon:0.6.1, :0.6 and :latest.

---

## 0.6.0 — 2026-09-26

A new minor series; each release now gets a GitHub release automatically.

The console behaves exactly as 0.5.19 did. What changed is how a
release is made.

v0.5.15 to v0.5.19 went out as tags and images. The repository's
release page still showed 0.5.14 as the latest, because the GitHub
release was a manual step after the tag and was never taken. Those five
releases have been created since, each from its own tag's text.

From now on the workflow does this itself. When a version tag is pushed
and the image has been built and published, a final job creates the
GitHub release. The tag's notes are the release text, and the title
follows the pattern every release has used. A release that already
exists is left alone, so a re-run changes nothing. GitHub decides which
release is "Latest" by version number, so a patch tagged later for an
older line does not become the newest release.

Images: ghcr.io/onlinecrash24/samadcon:0.6.0, :0.6 and :latest. Pin
`0.6` to follow this series.

---

## 0.5.19 — 2026-09-26

An outside code review, acted on and checked against a live DC.

Ten findings and five suggested optimisations. Every finding was read
against the code before anything changed, and each fix has a test that
fails without it. Where a live domain or Docker was needed, the check
was made there.

**Security.**

The password reset built LDIF as a string, with the DN from a query
parameter checked for nothing but its length; a line break in the DN
became further LDIF records, so the directory could do more than the
audit log said. It writes a message now, like every other change, and
every DN parameter refuses control characters — a test walks every
route, and found five DNS routes that went round the check. Verified
on the maintainer's DC: a reset through the console, then a sign-in
with the new password.

**Wrong states shown.**

A lockout that had run out was shown as current, with Unlock offered —
in the detail pane and in the locked-accounts list; the function that
knew better was never called. Both now apply the domain's lockout
duration. Verified on the DC with a one-minute lockout: locked, then
active after the minute, without unlocking. A fine-grained password
policy's own duration is not read.

An upload rejected by nginx surfaced as a JavaScript SyntaxError rather
than "too large", and a network failure during an upload or download
was not reported as one. nginx now allows the multipart framing on top
of the application's 64 MiB, so the application's limit is the one
people meet.

**Deployment.**

An empty SAMADCON_DNS, _DNS_SEARCH or _HTTPS_PORT started the stack
anyway — without a resolver, or on whichever port was free. Compose now
stops and names the missing one; CI proves it for both copies of the
stack.

The image installs its Python dependencies from a hashed lock,
backend/requirements.lock: 25 pins resolved for Linux x86_64 and Python
3.13, every file checked. CI audits the lock itself and holds it to
pyproject.toml.

**Smaller.**

IPv6 DC addresses: Samba's URL parser takes [addr] only with a port
after it, which the review had not seen — on the DC, ldap://[::1] and
ldap://::1 both failed with INVALID_PARAMETER, ldap://[::1]:389 got as
far as the connection. SAMADCON writes the port now. A connection over
IPv6 itself could not be tested; that DC has none.

A search the server abandoned at its own time limit is no longer run a
second time. Copying or backing up a GPO refuses folders nested past
eight levels instead of leaving them out silently, and the report lists
what it did not read. A realm-only server profile keeps its label, and
a profile needs hosts or a realm. Published certificates are listed
without their content, which is fetched when one is viewed or saved,
and downloads no longer release their URL before the browser has it.

---

## 0.5.18 — 2026-09-26

Several domains: a resolver that knows all of them.

A documentation release. Nothing behaves differently; what the console
and the README tell an administrator about name resolution does.

An operator runs one instance for three domains, since August: no dns:
in the container, which inherits the Docker host's resolver — an AdGuard
that forwards each zone to its domain controller. The shipped stack
points dns: at the DC of one domain. That DC says NXDOMAIN for every
other zone, and a second dns: entry does not help, because a resolver
only moves on when the first server does not answer, not when it says a
name does not exist.

The README said the opposite of the code. It claimed signing in by
address works "even without matching DNS records", and that naming the
controllers in SAMADCON_DC_HOSTS skips discovery altogether. The code
has always said otherwise: with only an address, sign-in ends in
dc_name_unknown, because the Kerberos ticket is for ldap/<the DC's
name>; SYSVOL, and with it the policy editor, connects by that name;
and Samba locates a controller with a netlogon ping over the domain's
SRV records. Naming the controllers spares the search, not the
resolving.

The operator's sentence — several domains need a resolver that knows
all of them, not the DC of one — now stands in both READMEs, the comment
above dns: in both compose files, .env.example, the sign-in form's hint
when a domain does not resolve, and the no_logon_servers error hint.
One instance serves several domains with that and nothing more.

Checked with the unit tests (1186 backend, 120 frontend), the compose
check in CI, and the README examples parsed against the shipped stack.
The operator's three-domain setup is theirs; it was not reproduced here.

---

## 0.5.17 — 2026-09-26

Administrative templates imported as Windows ships them, and administrators kept.

**Importing administrative templates.**

The central store has a node of its own in the Group Policy tree,
Administrative Templates, beside All policies: it belongs to the domain,
not to one policy. Its page lists what is installed, in which languages,
and where on SYSVOL. Import templates… there, and in any GPO editor's
bar, takes Microsoft's MSI as downloaded, a ZIP of the PolicyDefinitions
folder, or the folder itself. All three are reshaped by one rule — the
folder holding the .admx files becomes the store's root, de-de becomes
de-DE — while the store's own gate stays exactly as strict as it was.
The MSI is opened with msiextract from msitools, now in the image and
checked at build time. Languages are chosen, de-DE and en-US by default;
templates already there are skipped or replaced.

Before this, the upload form only appeared while a domain had no store,
took a ZIP only in a shape nobody makes, and refused the lot when one
template was already present.

It needed a parser fix that reaches beyond importing. Search.admx is
UTF-16 and declares encoding='unicode'; Windows reads that, Python does
not. Every import of Microsoft's package failed with a server error, and
a store copied from a Windows DC silently lacked the file's 50 policies.

Measured on the Windows 11 25H2 package (v2.0), extracted with msiextract
on Debian trixie: 5,284 files, 22 languages, 97 MB; with two languages
233 templates and 465 texts in 11.6 MB, every file accepted, 3,628
policies.

**Administrators are not taken away by one click.**

Disabling or deleting the built-in Administrator (RID 500, whatever its
name) or any member of Domain, Schema or Enterprise Admins or the
built-in Administrators, nested groups included, asks first, with a box
to tick. The server enforces it on every path — context menu, detail
pane, property sheet — before anything is written, and the audit log
records the confirmation. Membership is read from tokenGroups, which
Samba computes only for a BASE search, which is how SAMADCON asks.

**SAMADCON_BIND is back.**

It narrowed the published port to one address since 0.5.2 and dropped
out of the stack in 0.5.15 unannounced; a value in an old .env did
nothing. It works again. Unset still means every interface, IPv4 and
IPv6. A CI step runs `docker compose config` over both copies of the
stack to prove the line binds where it says. The stack also carries,
commented out, the two lines a multi-domain instance needs for a
servers.json.

**Smaller.**

After enabling, disabling, unlocking or resetting an account from the
context menu, the detail pane beside the list now shows the new state.

**What was verified where.** Against the maintainer's Samba DC: the
administrator confirmation for disabling and deleting, a member of
Administrators alone, nesting through a group, the confirmation in the
audit log, and the refreshed detail pane — two defects found there were
fixed before this release. In CI: the image builds with msiextract, and
the port binding in all four cases. The template import was proven
against the real MSI outside the console; importing through the console
into a live domain's store has not been done yet.

---

## 0.5.16 — 2026-09-25

The sign-in form, for an instance that serves one domain.

A small release: two changes to the sign-in form, both following from
0.5.15's decision that each instance configures one server.

**The domain selector disappears when it has one entry.** With free
entry switched off and a single configured domain, the form showed a
drop-down holding exactly that domain — a control that selects nothing.
The selector now counts what it would render, the default domain, each
profile, and "Anderer Server ..." where free entry is allowed, and
appears only above one. The choice is made the same way as before, and
the line under the button still names the realm, because it reads the
choice rather than the field.

**One sentence per line under the button.** "Anmeldung an <realm>." and
"Alle Änderungen erfolgen mit den Rechten dieses Kontos." were one
paragraph that wrapped in the middle of the second sentence. They are
two strings now, one line each. Measured with the built stylesheet in
the 400 px card, in German and English: one line per sentence, and the
old paragraph reproduces the two-line wrap. On a phone-width screen the
second sentence still wraps; clipping it would be worse.

Checked with tsc, the 103 frontend tests and a build; the sign-in form
itself was not rendered against a live backend from this machine.

---

## 0.5.15 — 2026-09-25

Deployment, and a sign-in form for one domain.

Nothing in the directory, the policy editor or the reports changed. This
release is about the two things around them: how SAMADCON is deployed,
and what the sign-in form asks for.

**The deployment stack.**

There is now one compose file to deploy, `docker-compose.yml`, with a
second copy under `docker/` beside the Dockerfile; `check_versions.py`
holds the two identical from `services:` down, because two files holding
one thing is how this project has gone wrong before. It uses named
volumes rather than bind mounts, which is what a Portainer stack needs:
a stack pasted into the web editor has no directory of its own on the
host, a relative path is resolved by the Docker daemon, and Docker
creates what is missing as root while the container runs as uid 1000.

Its settings come from a `.env`, or from a Portainer stack's environment
fields — the same names either way, listed in the new `.env.example`,
which `check_versions.py` also holds to the compose file in both
directions. A name the stack reads and the example omits is a setting
nobody knows they can change; one left in the example after the stack
stopped reading it is a setting that does nothing, which is worse.

`docker-compose_source_build.yml` is gone. Building from source is a
`docker build -f docker/Dockerfile .` and a `docker run`, written out in
the README. Seven settings were documented in that file and nowhere else
— TICKET_LIFETIME, RENEW_LIFETIME, SESSION_IDLE_MINUTES,
LOGIN_MAX_ATTEMPTS, AUDIT_FILE, DEV_MODE, WORKGROUP — so "What has to be
configured" is now a reference table of every setting with its default,
read out of config.py and entrypoint.sh rather than remembered.

The Quick start is three examples: the shortest stack that works, the
same stack with its values in a `.env`, and the source build.

**One instance per domain.**

The sign-in form offered a choice that a single-domain deployment does
not have. The list of servers this browser signed in to before is gone
from the code, not hidden: its module is deleted, nothing writes it and
nothing reads it, so the entries already in a browser are simply never
looked at again. The suffix "(vorkonfiguriert)" goes with it.
`SAMADCON_ALLOW_CUSTOM_SERVERS` is a literal "0" in the shipped stack,
which also means a Portainer environment field cannot reach it —
changing it means editing the file. Set it to 1 for an instance meant to
reach several domains; that path is unchanged.

**One correction.**

The hint shown when Kerberos rejects a ticket over clock skew told the
reader to synchronise the container's clock by NTP. Nobody can do that:
`cap_drop: ALL` takes CAP_SYS_TIME, the image carries no NTP client, and
the clock a container reads is the host's. It now names the Docker host,
and the PDC emulator as the source a domain already follows. The test
covering it asserted only that "ntp" appeared in the hint, which the
wrong wording satisfied; it now insists on the host.

**Not verified against a live domain.** Everything here was checked by
reading the code, by the unit tests — 1112 backend, 103 frontend — and
by parsing every compose file and README example. The compose files
themselves were never started against a domain controller from this
machine, and that sentence belongs in the record.

---

## 0.5.14 — 2026-09-20

Published Certificates — the last item on the tester's list, and with it the
list is done.

ADUC's tab shows the X.509 certificates on an account: issued to, issued by,
intended purposes, expiry, with View, Add from Store, Add from File, Remove
and Copy to File. This release has that tab, less one button.

The one left out is Add from Store. In ADUC it reaches into the Windows
certificate store on the administrator's own machine, and a browser has no
such thing to reach into. A button that cannot work is worse than the line
that now says why. Add from File takes DER or PEM; Copy to File hands the
DER back as a .cer; View shows everything down to the PEM.

Add and Remove queue in the draft and reach the directory with OK or Apply,
like every other tab since 0.5.12. A file picked is parsed by the server
first — one round trip that writes nothing — so the row shows what ADUC
shows before anything is committed, and a file that is not a certificate is
refused when it is picked rather than at OK. The same certificate twice is
refused by fingerprint, on the server and in the draft.

Each certificate is identified by its SHA-256 fingerprint rather than its
position in the attribute: two certificates for the same name are not the
same certificate, and an index into a multi-valued attribute does not survive
a write. Removal deletes exactly the one value with that fingerprint. A value
on the attribute that will not parse is listed as such rather than hidden.

X.509 parsing comes from `cryptography`, a new runtime dependency and the
first in some time. Its floor is 50.0.0: pip-audit on the floors — the check
the CI runs — reported six advisories at 46.0.0 and none at 50, so the floor
was raised before the first commit rather than found by a reader afterwards.
The tests generate their certificates rather than paste them, so they cannot
rot. The build with the new dependency is green in all three jobs.

Not verified against a live domain: the add and remove writes on
userCertificate. The tests prove the message the writer builds; the check is
to add a .cer to an account, press OK, and find one value in the attribute
editor whose Copy to File returns the same bytes.

With this, the seven pages of feedback that opened 0.5.10 are closed:
the paging, the sort, the containers, the two logon names, the UPN suffixes,
the manager, the column chooser, the sheet on ADUC's model, the primary
group, the "Other…" lists, and the certificates. What remains is what the
domain will find.

---

## 0.5.13 — 2026-09-20

Three more of the tester's list, all in the direction of ADUC: the primary
group, the "Other…" lists, and the column chooser.

**The primary group can be set.** A tester with Linux clients asked: the
primary group is what POSIX sees, and the sheet showed which one it was with
no way to change it. Member Of now has ADUC's line naming the primary group,
with its note that only Macintosh and POSIX care, and "Set Primary Group" on
every row that is a member and not primary already. It queues in the draft
like everything else — the row says "becomes primary" — and OK or Apply
writes it after the additions, because the directory insists the account
already be a member and a group added in the same draft is one by then. The
server refuses with a reason what the directory would refuse with
"constraint violation": a non-member, a group from another domain. Six
tests on a fake with real SIDs in wire form.

**"Other…" beside the numbers and the web page.** The directory keeps a
second, multi-valued attribute beside telephone, home, pager, mobile, fax, IP
phone and the web page, and ADUC shows it in a small list dialog. Seven such
fields now, read as lists and written as lists; a list sent to a
single-valued field is refused with a code rather than mangled into one. The
button carries a count when the list is not empty, and opens the original's
dialog: new value and Add, current values, Edit and Remove, OK and Cancel.
The dialog edits a copy and hands it to the draft; the draft waits for the
sheet's OK. Two levels of "not yet", nested as ADUC nests them.

**The columns can be chosen.** ADUC's Add/Remove Columns, under "Columns…"
in the list toolbar: available on the left, displayed on the right, Add and
Remove between, Move Up and Move Down beside, Restore Defaults. A catalogue
of 24 — the three a row always carries and 21 more, from display name and
both logon names through the address fields to operating system and last
logon. The server reads only the columns asked for, so a list of 10 000 rows
does not carry twenty attributes each for the three that are shown, and
every column sorts on the server by a click on its header. Name stays first
and cannot be removed. Remembered like the ceiling and the sort; a column a
later version no longer offers is dropped, so the list shrinks rather than
breaks after an upgrade.

With display name available as a column, the list can show both:
labuser000140 under Name, as ADUC does, and "Peter Richter" beside it.

Measured: the column dialog at a desktop width is 760px with 211px per list,
enough for the longest label. Not verified against a live domain: the
primary-group write and the server sort on the new columns — the tests
prove the requests, and the LabUsers OU with Department added and clicked is
the check.

---

## 0.5.12 — 2026-09-20

The property sheet is ADUC's now. This is the release the tester's list was
really about.

A tester who used the console in production for a while wrote down where it
did not behave like the RSAT it replaces, and the heaviest item was this:
changes must not happen the moment a control is touched, the sheet as a whole
must write with OK or Apply, and everything else is confusing. They were
describing three rules on one window. The editable fields waited for a Save
button; "must change password", the account expiry and every membership
change wrote on the click. The difference was invisible until something had
already changed.

There is one rule now. The property window holds one draft for everything on
it — fields, account options, expiry, unlock, group scope and type,
memberships, protection from deletion — and nothing reaches the directory
until OK or Apply. Cancel discards. The footer is fixed with the three buttons
in ADUC's order; the tabs scroll above it.

The tabs are ADUC's, in ADUC's order, with ADUC's fields in ADUC's layout.
Users: General, Address, Account, Profile, Telephones, Organization, Member
Of, Object, Security, Attribute Editor. Groups: General with scope and type as
radio groups, Members, Member Of, Managed By, Object, Security, Attribute
Editor. Computers and OUs their subsets. First name beside initials, city
beside state, the home folder as "local path" or "connect drive to", the
expiry as "never" or "end of".

Apply writes in steps — fields and options in one call, then each thing with
an endpoint of its own, memberships last because they touch other objects. A
step that fails stops the rest: what was written leaves the draft, what was
not stays where it was typed, and the error names the step. "Half of it
happened" is something the screen says.

Membership shows what the directory will hold after OK: a pending addition
carries a badge, a pending removal stays in the list struck through with
"Keep" beside it. The Object tab is new — canonical name, class, created,
changed, both update sequence numbers, and protection from accidental
deletion for every type, not only OUs. The pane beside the list is read-only,
as ADUC's list pane is: the overview and the commands, with Properties a
double-click away.

Two smaller things from the same days of feedback. The new-user dialog has
two logon names, because the directory has two: the user principal name as
name @ suffix, and the pre-Windows-2000 name (sAMAccountName) beneath it —
required, capped at 20, unique, and following the first until edited by hand.
And the forest's UPN suffixes can be managed, as a fourth tab under Sites and
Services, laid out as RSAT's Domains and Trusts lays it out: a field, Add,
the list of alternative suffixes, Remove, written on Save. A suffix is
checked as a DNS name first, and a domain's own name is refused.

The draft model is pure and has 13 tests of its own. Measured against the
built stylesheet in a 520px window: the footer sits at the same pixel before
and after scrolling to the end, and the last field is fully visible with
nothing behind it.

Verified against a live domain by the tester: the sheet opens with the tabs,
and edits across them apply. Two tabs still write on their own dialogs'
confirmation, the attribute editor and the security tab — ADUC's do the same.

---

## 0.5.11 — 2026-09-20

One change, and it is the other half of 0.5.10's paging fix.

The tester's screenshot after 0.5.10 showed two things at once. The paging
holds against Samba — "more than 500 objects" can only be said once a second
page was fetched, and before 0.5.10 the list stopped at 500 and said nothing.
And the numbers still jumped: user 000140, then 000497, then 000581, in a
list that claimed to be sorted by name.

That was the same bug from the other side. The list was cut at the ceiling in
whatever order the server returned, and sorted by name afterwards — so "the
first 500" were 500 arbitrary objects, alphabetically. ADUC's first 500 are
the first 500 because it asks the server to sort before it cuts.

So the server sorts now. Both the container list and the search send the LDAP
server-side sort control — `server_sort:<critical>:<reverse>:<attribute>`,
read out of ldb_controls.c — and Samba's AD DC loads the `server_sort` module
in its chain, checked in samba_dsdb.c rather than assumed. Not critical: a
server without it answers unsorted, which is what this had. The re-sort by
name that ran afterwards is gone, because it would have undone a sort by
anything else; containers still come first, by a stable partition that leaves
the server's order intact within each half. Six tests, all red without.

In the list, the three column headers are buttons. A new column sorts
ascending; the same one again flips. The choice is a request parameter and
part of both query keys, remembered like the ceiling, and read back as
untrusted. `aria-sort` on the cell; one arrow, on the sorted column only.
Measured against the built stylesheet: the header is 29px with the button and
without, same face, no chrome.

Name sorts on the RDN, as ADUC's Name column is. Type sorts on
objectCategory — single-valued, unlike objectClass, and it groups the classes
the way the column shows them. Description on description.

One visible change alongside, and a deliberate one: the Name column shows the
RDN, as ADUC's does, where it showed the display name when there was one. For
objects created in RSAT the two are the same string; for a lab built with
`--use-username-as-cn` it now reads labuser000001, labuser000002 — which is
what the tester asked to see, and what their own ADUC screenshot shows. The
display name is on the title. A column of its own for it comes with the
column chooser.

Two testers, independently, called sorting by column essential. This release
is that.

Not verified against a live domain: that Samba honours the control. The tests
prove the request carries it and that nothing here reorders the answer; the
LabUsers OU at a ceiling of 500, sorted by Name, is the test — the
descriptions should read 000001, 000002, 000003, and flip to 010000 downwards
on the second click. A browser sort would only have reversed the 500 it had.

---

## 0.5.10 — 2026-09-20

Two things in one release: a security pass, and the first answers to a tester
who used the console in production for a while and wrote down where it does
not behave like the RSAT it replaces.

**The security pass first, because one item is a real one.** A read-through of
where security is actually decided — sign-in, sessions, CSRF, LDAP filter
building, archive unpacking, SYSVOL paths, subprocesses, nginx — found the
fundamentals sound and six gaps next to them. None was a missing guard; each
was a guard that stopped one step short.

The one that matters: `/auth/login` reached the network probe without the
probe's rate limit. A typed server address makes the container open
connections to it on 389 and 636 before anyone is signed in, and that is why
`/servers/probe` allows 20 a minute per address. Login used the same path with
no limit and recorded nothing on failure — an unauthenticated caller could use
the container as a port scanner at network speed. The limit applies to login
now, only when a server was typed; profiles and the default are the operator's
hosts, not the caller's.

The rest: `/info` told the sign-in page the DC addresses and a live count of
signed-in administrators, which nothing read and anyone could see — gone.
kinit gets `--` before the principal, so a name that begins with a dash is a
name. The naming-context check in `get_ancestors` compared without the comma
and let `OU=xDC=a,DC=b` pass as if it sat under `DC=a,DC=b`. Two throttle
tables grew with attacker-chosen keys and now prune. And three hardenings on
the SYSVOL paths: a colon in a backup member is refused (a drive letter, or an
alternate data stream on vfs_streams), the restore caps the archive's declared
total and not only each member, and the ADMX upload refuses a leading slash
instead of stripping it — which is what its own docstring promised.

Every one of these was proven the way this project proves things: all the
source changes removed at once, twelve tests red, every one of them new;
changes back, all green.

**Then the tester's list.** Seven pages, eighteen screenshots, each point
compared against the code before answering. Two of the heaviest turned out
not to be missing features but bugs that made things look missing.

A container with 100 000 users showed 500 of them and said nothing. The 500 is
`ldap_page_size`. SamDB is opened without ldb's client-side `paged_searches`
module — checked in libldb's source rather than assumed — so the
`paged_results` control reached the server as-is, the server answered with one
page and a cookie for the next, and the cookie was thrown away with the reply.
The truncation notice then compared against a ceiling one page could never
reach. The search walks every page now. The other half is a dial the tester
asked for and ADUC has under View → Filter Options: the list toolbar offers
500 to 10 000, remembered like the pane widths, and the notice names the number.

The advanced view lacked NTDS Quotas and TPM Devices. The tree filter named
five object classes and those two were not among them.

Three smaller ones from the same list. The UPN was a text box saying
"user@domain"; it is name plus a suffix chosen from what the forest offers —
the domain, the forest's other domains, and what was added under Domains and
Trusts — in both the property sheet and the new-user dialog. The manager field
asked for a distinguished name typed by hand; it is a name with Change… and
Clear now, the picker that already existed, and the overview shows direct
reports. And the new-user dialog gained a Full name field that follows the
logon name until overwritten, so the CN can be the logon name without
retyping it — the one deliberate departure from ADUC, at the tester's request.

**Also since 0.5.9,** on the repository rather than in the console: the
README has screenshots and a GIF from a live domain, a status line that says
what the milestone table already said, a changelog generated from these tag
notes, and GitHub Releases for every tag back to 0.5.0. The console names its
licence and links to its source from the sign-in card and the top bar —
AGPL section 13 is the reason. The tab strip puts Group Policy Management
before Diagnostics. And a new logo went through every place the old one was,
with the background plates stripped where the console draws it on a card.

**Not verified against a live domain:** the paging loop. The tests drive a
fake samdb that hands out pages the way libldb prints them and assert the
exact control string of every request; they prove the loop sends what libldb
documents, not that Samba answers it. The LabUsers OU is the test, and it is
the first thing to look at after pulling this.

Along the way, two bugs the new tests caught before anyone else could:
`values.first` hands back raw bytes, so the UPN suffix list had the domain in
it twice; and `nameFromDn` split at the first comma, so `CN=Meyer\, Sarah`
came out as `Meyer\`.

---

## 0.5.9 — 2026-08-22

Two commits, and both of them are about saying out loud what the console
already knew.

**A link's two switches can be set where the tree reports them.** The policy
tree draws both states as badges; setting them meant opening the policy and
finding its Links tab. They are on the link's own menu now, beside removing it.

Both write at once and without asking, unlike removal. Each is one click to
undo, and each entry is named for what pressing it does rather than for the
state it is in — a menu has nowhere to put a tick, and "Enforced" with no mark
beside it says nothing about which way it would go.

The tree grew an error line with them. It had nowhere at all to report a write
that failed, and a switch that silently did not flip is worse than one that
says so.

Which answers a question that came with it: the badges are invisible in a
domain where every link is plain, because there is no badge for the ordinary
case. A row saying "enabled, not enforced" under every policy under every OU is
a column of noise. With these two entries the state can be produced, which is
also the way to see them.

**And the icons.** A set arrived that was made for this console — its
categories match, and one file is named after a tab that was renamed the same
day. Phosphor, regular weight, MIT, one path each on a 256 grid with
fill:currentColor, which is exactly the shape this already used.

The six console tabs had been sharing three icons: Users and Computers looked
like Diagnosis, DNS like Sites and Services, Group Policy like Reports. Half
the strip said nothing about which console you were in. Each has its own now.

That was working by accident. The tabs have always passed an icon *name* into a
prop that resolves an object *type*, and it drew anything at all only because
the three names they used happened to be spelled the same as three object
types. With six distinct names the coincidence runs out, so the lookup accepts
either — deliberately this time.

Managed service accounts stop looking like users, which is the one thing in the
set this console could not previously say.

Status and action icons are deliberately left out. Both are text today, and
text is more exact and better for a screen reader; an icon beside it would be
decoration.

MIT requires its notice to travel with every copy, which for icons compiled
into a bundle means a file in the repository. There was none, so
THIRD-PARTY-NOTICES.md is new, with the licence reproduced in full from the
source rather than from memory, and both READMEs point at it.

Also here: the policy list is a third tighter per row — 48px to 39px, measured
against the built stylesheet. It was using the roomy table while carrying a
GUID under every name, which is two lines of prose spacing for a line and a
label.

Not verified against a live domain: the machine this was built on can reach
neither a DC nor Docker, and the browser pane would not composite a frame, so
the icons were measured rather than looked at — sixteen paths, none malformed,
each filling between 63% and 98% of its grid.

---

## 0.5.8 — 2026-08-22

Group policy management stops being read-only-with-a-drag. Three commits, all
from one observation: the right-click menu worked in Users and Computers and
nowhere else.

**Half of that was an unfinished plan.** The policy tree was meant to offer
"link a policy here" from the start, and the reason is written in the file
itself: a drag cannot be performed from a keyboard, and the fallback it names
is two panes and a window away from the container you are looking at. It was
planned, not built, and not mentioned when the work was called done.

The dialog behind it already knew how to take several targets and report per
target. All it lacked was a way to be opened without a policy in hand, so it
now takes one or asks for one — and opened from a drop it never asks, because
the drop has already said which.

**The policy list had no action on a row at all.** Copying, renaming or
deleting meant opening the policy, doing the thing, and closing it again. Copy
and the delete confirmation lived inside the editor as local components, which
is precisely why the list could not reach them; they are shared now, so there
is one description of "are you sure you want to delete this policy" rather than
two that drift. Rename is new and deliberately not the directory rename dialog:
that one moves an object's RDN, while a policy keeps its GUID for life and
every link and every client refers to it by that. What changes is only what
people call it, and the dialog says so.

**And a link can be removed from the tree that draws it.** Right-clicking a
policy under a container used to open the container's menu, which offered to
link another one — the opposite of what someone aiming at a link wants. That
behaviour is right for a *drop*, where a row indented under its container is a
likely miss and the charitable reading is the container. A right-click is not a
miss. The link rows keep the drop handling and take a menu of their own.

Removing one needed something the tree did not carry: a link entry had a GUID
and no DN, and removal matches on the DN the gPLink attribute holds. That
string was already parsed on the way in and simply not passed on. Deriving it
from the policy object instead would have failed in exactly the case that
matters most — a link whose policy is gone has no object left to look one up
from, and removing it is the reason you are there. Two tests hold that,
including the orphan.

It asks first and names both facts that decide the answer, which policy and
where, because the same policy is usually linked in several places. The hint
adds the part that is easy to assume away: it takes effect at the next refresh
of the machines in scope, not at once.

Four surfaces have menus now — the object list, the directory tree, the policy
tree and the policy list — and every one of them answers Shift+F10 as well as
the mouse. DNS records and sites deliberately have none: they already carry
visible buttons on each row, so a menu there would duplicate what is on screen
rather than reach something that is not.

The enabled and enforced toggles on a link are deliberately absent. The tree
shows both as badges and the same menu is the obvious place for them, but they
are writes that change what applies to machines and nobody asked yet.

Not verified against a live domain: the machine this was built on can reach
neither a DC nor Docker.

---

## 0.5.7 — 2026-08-22

A short release, and an honest one: five of the six commits fix things the
previous release shipped broken, and the sixth removes a feature on the
strength of an argument rather than a defect.

**The model is gone.** A reviewer's position: a frontend should never be able
to perform automatic interactions, and a model belongs in a separate
application if anywhere. Two things turned up while acting on it.

The console labelled KI-Manager was not the model. It is the findings browser —
two dozen rules, each printed with the values it was decided from — the deep
pass over every policy's files on SYSVOL, and the whole printable domain
report. The model was one card at the bottom, inert unless an address was
configured. So the tab is renamed to what it is, **Berichte**, and keeps
everything computed.

And there was never a write path. The router used ad_read and never ad_write;
no tools field, no function calling, no loop. The answer was filtered
server-side against the findings it had been given, reached no audit and no
store, and was rendered as text. What left the container was the findings list,
not the values behind it — no SIDs, no user enumeration, no attributes. The
objection stands as a line worth drawing; it is worth recording that this
removed a capability nobody wanted rather than closed a hole.

httpx moved from the runtime dependencies into the dev extra rather than being
deleted with the client it existed for. Deleting it would have broken the
entire suite at collection, because TestClient is built on it and the extra
never listed it.

**And five defects, all from the window shell in 0.5.6, all of the same
family.** Each is a mechanism that suppresses or removes something running
earlier than the thing it was meant to leave alone — and not one of them is
visible to TypeScript or to a unit test. Every one was reproduced in a browser
against the built stylesheet before being fixed, and measured again after.

*The window buttons did nothing.* Minimise, maximise and close sit in the title
bar, and the title bar captures the pointer on press — so the release never
reached the button and no click was ever produced. They were inert from the
moment they were written.

*Every command in the right-click menu was dead to the mouse.* The menu
dismisses on a capture-phase pointerdown, and the guard against its own presses
was a React handler, which runs in the bubble phase — afterwards. The item was
gone before pointerup. Arrowing to it and pressing Enter always worked, which
is exactly why a keyboard check passed it.

*Hiding a window did nothing.* The hidden attribute carries its display:none
from the browser's own stylesheet, and a window is display:flex, so the author
rule won. Switching console left the policy editor standing in front of the
console just moved to, while the count on the tab correctly said it had been
put away. Minimising was broken the same way.

*A property sheet could not be scrolled*, and worse than reported: the content
grew to its full height, the window clipped it, and the close button went with
it. The same defect hid the close button in a window reporting a deleted
object — the one state where closing is all that is left.

*The Neu submenu opened at the edge of the screen* — thirteen visible pixels of
a hundred and ninety — because it inherits position:fixed, and on a fixed box
left:100% measures against the viewport. And a second dialog darkened the page
anyway: the rule that removes the tint was written immediately before the rule
it overrides, so with equal specificity it lost every time and never once
applied.

**The scrollbar and the form controls follow the theme now.** The page had
never declared a colour scheme, so the browser assumed light and painted
everything it draws itself that way — a white bar down a dark pane, and a white
date field in a dark property sheet. One declaration, both fixed.

Seventeen further claims from the same audit are still unverified and
deliberately untouched. Two of the three checked so far were only obvious once
measured, which is the argument for leaving the rest alone until each can be.

Not verified against a live domain: the machine this was built on can reach
neither a DC nor Docker. The dragging, the window buttons and the console
switch were confirmed against a real domain by the maintainer; the rest was
measured in a browser against the built stylesheet.

---

## 0.5.6 — 2026-08-22

The release that stopped being a web application about a directory and started
being the console people already know. A tester made the argument and it is
better than it first sounds: the RSAT dialogs are no clearer than ours, but
they are *known*, and in a tool this complicated familiarity does the work that
clarity would otherwise have to.

**The consoles are a tab strip.** They were roots of the left-hand tree, which
is MMC's arrangement — and it is not the one anybody arrives already knowing,
because in RSAT each console is a separate program with its own window and its
own tree. The navigation pane now shows one hierarchy and nothing else. Which
panes a console has is stated per console rather than asked as "is this the
directory?", a question that could not express what is true of three of them:
Sites, Diagnosis and the assistant have no tree at all and were being handed a
column to leave empty.

That uncovered a bug present since the two-pane modifier was written. It was a
second class on the same element, so it outranked the media queries on
`.console__panes` — for five of six consoles the 1100px layout never applied,
and at 720px the hidden tree still held its column. Measured in a browser
against the built stylesheet before and after.

**Pane boundaries can be dragged**, remembered per console. The width reaches
the grid as a custom property and never as an inline `grid-template-columns`,
which would beat every media query and quietly disable the narrow layouts the
first time anyone dragged anything. At 980px a pane told to be 460px wide still
lays out at 220px; at 1500px it is 460px. Resetting deletes the property, so
the default stays written down in one place.

**Rows have a right-click menu**, opened by Shift+F10 as well — without that it
is a shortcut for mice rather than an equivalent of the gesture, and the policy
tree already said in its own header that a drag needs a keyboard fallback.

The menu is not the interesting half. The detail pane's row of buttons was the
only place that knew what can be done to a computer, and a menu needs the same
answer; two hand-written lists drift apart the week after they are written,
with nothing failing anywhere. There is one function producing the list and
both surfaces read it, and the button row was moved onto it in the same commit
rather than later, because later is how the second list gets written.

**Property sheets are windows.** Several at once, dragged, resized, maximised,
listed in a taskbar scoped to the console that owns them. Every dialog used to
be a single nullable held by whichever pane was showing, so only one could
exist — and switching console destroyed it without a word.

The trap was found before anything was built on it. A window carries a
z-index, so it creates a stacking context, and a dialog rendered as its child
resolves `z-index: 50` *inside* that context: a confirmation opened from the
window behind paints underneath the window in front. Silently. Reproduced in a
browser, then disproved with the dialog portalled out — on top at every point
tested. Three defects that only appear with a second overlay went with it: one
Escape closed every open dialog, two backdrops compounded to 70% black, and
`aria-modal` was asserted while Tab walked out into the console behind.

**The policy tree GPMC draws.** Where each policy is linked, by place rather
than by policy, in precedence order. Drag a policy onto an OU to link it — it
asks first, adds rather than moves, and can take several targets at once, each
its own write and its own audit record so a failure partway through says which.

It shows only what a policy can actually be linked to. The classes that can
carry a gPLink had been written down in the group policy layer and used by
nothing; they now feed the search, the flag each node is handed, and the
expander probe, so a branch cannot promise children it will not show.
Containers that already carry a link keep their row, muted, because this is the
only view that reports links by location.

**A refresh returns to where you were** — console, container, selected object,
search, the policy container, the DNS zone, and the branches on the way to it.
Kept per browser tab rather than in the address bar: a hash would work equally
well and would put OU and account names into history and screenshots, and
nobody asked for shareable links. Signing in starts at Users and Computers,
which took a second commit: clearing the position on sign-out alone left it
outliving any session that merely lapsed.

**Three things a tester ran into**, all fixed here: a click beside the policy
editor no longer discards everything typed into it, an OU can be moved, and an
OU protected against deletion offers to lift the protection and delete in two
deliberate steps rather than refusing with no way forward.

**The advanced-objects switch** moved into the console it acts on — it had been
in the top bar, visible while someone was in DNS or Group Policy where it does
nothing — and the search now obeys it. It had hidden objects from browsing and
not from finding.

**The frontend has tests.** Fifty-six of them, in CI beside ruff and pytest,
covering the action list two screens share, both storage validators and the
overlay stack. Node environment only, and the config says why: in a stand-in
DOM every measurement reads zero, so the clamps and the edge-flip arithmetic
would be asserting against the stand-in. Those were checked in a real browser
instead.

One of those tests was decorative when written — it claimed to guard the comma
in the domain check and passed with the guard removed, because the example did
not end with the base string at all. Replaced, and confirmed red without the
fix.

Not verified against a live domain: the machine this was built on can reach
neither a DC nor Docker. Everything measurable was measured in a browser
against the built stylesheet; the rest is reported honestly as unverified.

---

## 0.5.5 — 2026-08-22

The release where several things the code had been carefully vague about
became measured, and two of them turned out the other way round.

**Folder redirection clears its registration.** KEEPS_REGISTRATION said
otherwise and said plainly why: nothing had established it, and treating an
unverified extension as kept costs only a finding while the reverse would flag
a healthy policy. Removing the last redirected folder in GPMC and reading the
attribute back gave a single space — the same empty marker scripts and
templates leave. A leftover redirection registration is now reported, and the
reconcile below offers to remove it.

**And clearing one leaves the file, not a marker.** A note had it that a
cleared redirection keeps its section with Flags=4. It does not: GPMC rewrites
fdeploy1.ini down to its preamble, 112 bytes, nothing after
[Folder_Redirection]. That file is checked in unmodified — the only reference
in the repository that needed no sanitising, since a cleared file holds no
domain name, no SID and no path. Our own renderer produces it byte for byte.

**Unix/Scripts/Startup is built.** It was held back because an entry carries a
hash of its script and guessing wrong means the script re-runs on every
refresh, or never. cmd_add_startup computes md5 of the script bytes, upper
case; gp_file_applier compares it against the value cached at the last
application and never against the script — so a stable but unrelated hash
means a changed script never runs again. The digest is computed from the bytes
on the share and is not offered to the caller.

**Registration can be reconciled.** The health tab reported that content and
registration disagree and left you to fix it elsewhere. It now says which
extension each piece of content belongs to — closing a gap
registration_problems had named in its own docstring — shows what would
change, and applies it as a separate step.

**Script files.** Four endpoints had existed since the scripts work and nothing
called them: a script could be scheduled by name with no way to put that name
on the share.

**SAMADCON_LDAP_TRANSPORTS** names which transports may be tried, in order.
Not a "secure option" switch: LDAP here is Kerberos sign-and-seal with the DC
proving itself by decrypting the ticket, LDAPS is TLS which proves something
only when the certificate is validated. The console shows what is permitted
and what the session got, and takes no view.

**Members.** A fifth diagnosis tab: what each computer in the domain may do —
which Kerberos ciphers it can negotiate, and whether it could impersonate
users authenticating to it. Two findings, unconstrained delegation on a member
and a DES cipher. An unset cipher list is deliberately not one: absent leaves
the choice to the KDC, which on anything current includes AES.

The attachable per-policy report is now written in the language the console is
being used in, while the domain's own words — section names, registry keys —
are passed through untouched.

---

## 0.5.4 — 2026-08-22

No application code changed since 0.5.3. This is documentation and packaging,
and worth pulling mainly because one of the corrections is to something the
README told people to do wrong.

**A bare IP in SAMADCON_DC_HOSTS works.** Three files said it fails with
NT_STATUS_INVALID_PARAMETER. It does not: ad/targets.py probes the configured
domain exactly as it probes a typed address, and the DC's own name is read out
of its rootDSE, because Kerberos has no principal for a bare address. The code
and the documentation were written the same day and disagreed from the start,
until someone setting up against a DC by address asked whether their compose
file was right. It was.

**A reverse proxy on another machine** now has a section of its own. The old
one described a proxy on the same host forwarding to 127.0.0.1:8443, which is
one topology and not the common one for anyone running Nginx Proxy Manager.
The four settings involved are set out as a table, including the detail that
costs an evening: a proxy running in Docker arrives as its *host's* address,
not its container's, so read SAMADCON_TRUSTED_PROXIES out of the audit log
after one sign-in rather than working it out.

**Never set SAMADCON_TRUSTED_PROXIES to 0.0.0.0/0.** That does not configure
the setting generously, it switches it off: every host becomes a trusted hop
and the audit log fills with addresses the callers chose for themselves. Worse
than leaving it empty, which merely records the proxy. Said in both READMEs
and beside the setting itself.

**Dependency floors are audited in CI now.** A reader reported
python-multipart>=0.0.9. The CVE named does not apply — it affects <= 0.0.6 —
but three others do, all denial of service and all reachable without signing
in, because FastAPI parses the request body before it solves the dependency
that checks the session. No image was ever exposed: >= resolves to a current
version. That is exactly why it needed a check rather than a fix, and why the
check runs twice: once at what a build gets, once with every floor pinned. The
second pass found two more stale floors than the report did, and then that the
declared floors could not be installed together at all.

The compose block in both READMEs is now the maintainer's own, annotated.

---

## 0.5.3 — 2026-08-21

**v0.5.2 reports itself as 0.5.1.** That is the reason for this release.

Three files carried the version number and the v0.5.2 release commit raised
two of them, missing samadcon/__init__.py — which is the one the code actually
reads. Every v0.5.2 installation therefore shows the wrong version on its
sign-in screen and returns it from /api/v1/health, from samadconctl --version
and in the OpenAPI description. Nothing else is affected: it is a label, not
behaviour. The v0.5.2 tag and its image keep the fault; tags are not moved.

The number is written in one place now. pyproject.toml declares a dynamic
version and reads the attribute out of samadcon/__init__.py, so those two
cannot disagree by construction. frontend/package.json still needs one because
npm requires the field, and it is checked rather than remembered:
scripts/check_versions.py runs in CI on every push, and on a tag build it
compares against the tag as well — which catches the one case no single-source
arrangement can, a tag pushed without the version being raised at all.

Upgrading from 0.5.2 needs nothing. Pull and restart; the console will finally
agree with the tag you pulled.

With thanks to the reviewer who found it. It was found by a reader, not by the
project, and the check now in CI is the answer to that.

---

## 0.5.2 — 2026-08-21

**Read this before pulling: the ports now bind to loopback.**

docker-compose.yml published on every interface of the host, which put a
sign-in form that issues Kerberos tickets for the domain wherever that host is
reachable — without anyone having decided it. The default is 127.0.0.1 now.
If you reach the console from another machine, set SAMADCON_BIND=0.0.0.0 (or
the one address it should answer on) before the next `docker compose up`, or
it will be gone.

The other new setting is SAMADCON_TRUSTED_PROXIES. Behind a reverse proxy
every audit entry recorded the proxy rather than the administrator, so several
administrators working through one became indistinguishable in the record
meant to tell them apart. Name the proxy and the real address is recorded.
It is a list and not a switch because X-Forwarded-For is a plain header anyone
can send; unnamed hops are not believed.

**The KI-Manager grew a second report.** Security and group policies now
answer separately, each with its own rules and its own instructions to the
model. The policy rules find what no other console reports: a policy that
reaches nobody looks exactly like one that works — its settings, versions and
links are all there, and nothing happens. `gpo_linked_but_empty` fires on real
domains, not only constructed ones.

Both reports print. There is no PDF library in the image: the browser already
writes PDFs with selectable text. The print stylesheet forces black on white,
because a reader in dark mode otherwise prints pale grey onto white paper.

**A ticket-expiry bug that would have been hard to place.** klist prints local
time and SAMADCON read it as UTC, correct only while the container had no
timezone. With TZ set and running forward, the session outlived the ticket and
operations failed partway through the work instead of asking for a new
sign-in. TZ is pinned on the call now.

**The GPMC reference files are files.** They were byte literals in the test
modules — a transcription, where a copying slip would have had every assertion
agree with it. They live in backend/tests/data now, with a note recording what
was substituted to publish them and what that costs: the domain's own names
and SIDs are gone, so a byte count no longer proves a file is GPMC's. What is
not in the repository is said plainly rather than implied.

CI built the image and never started it. It now runs the entrypoint and lets
nginx judge the result — which caught a broken include on its first run,
before it reached anyone's container.

---

## 0.5.1 — 2026-08-18

Everything here was settled against a live domain rather than reasoned about,
and three assumptions lost.

Group policy
  * Samba's own administrative templates ship in the image and install into
    the central store from the editor, so smb.conf, the Unix cron scripts and
    sudo rights are editable without adding code for them.
  * Unix/Files: read, written, uploaded and cleaned up, and proven applied on
    a member with the owner and mode it was given.
  * An emptied half is unregistered the way GPMC does it — down to the single
    space it leaves in the attribute — for the extensions GPMC clears, and
    left alone for the ones it keeps. Which is which was verified per
    extension, because Windows does not treat them alike.
  * The settings report reads Samba manifests instead of guessing at them,
    and no longer counts a security template's header sections as settings.
  * The consistency tab reports where content and registration disagree, and
    explains the one case that looks wrong and is not.

Connections
  * Samba no longer writes its own krb5.conf. It was doing so with a KDC it
    found over DNS SRV, ignoring the addresses this container had already
    proven reachable — which failed a sign-in that every other check passed.
  * The transport in use, and whether the DC's certificate was verified, are
    recorded and shown rather than left in the container log.

Licensed AGPL-3.0-or-later.

---

## 0.5.0 — 2026-08-17

First tagged release. Milestone 4 is complete: the Group Policy editor
covers administrative templates (ADMX), security settings, Samba/Linux
VGP policies, all three waves of Group Policy Preferences, and scripts
with folder redirection — each proven applied on a real client rather
than merely written to SYSVOL.

Alongside it: users, groups, computers, OUs and contacts; ACL and
delegation editing; DNS over LDAP; sites and services; diagnostics.

Licensed AGPL-3.0-or-later.
