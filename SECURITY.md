# Security Policy

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/onlinecrash24/SAMADCON/security/advisories/new)**
(Security tab → Report a vulnerability). It is private to you and the
maintainer, and it keeps the report, the discussion and the eventual advisory
in one place.

If you would rather not use GitHub, email **webmaster@onlinecrash24.de** with
`SAMADCON` in the subject. Either way, please do not open a public issue for
anything exploitable.

Useful to include, as far as you have it: the version (top right in the
console, and at the foot of the sign-in card), what an attacker would need to
already have — an account, a delegated right in the directory, network access
to the container — and the smallest reproduction you can manage.

This is a single-maintainer project, so the honest expectation is a reply
within a few days rather than a same-day acknowledgement, and a fix in the next
release rather than an out-of-band one. You will be credited in the release
notes unless you would rather not be.

## Supported versions

Only the latest release. There are no backports and no security-only branches:
if a fix ships, it ships in the next tag. Images are published to
`ghcr.io/onlinecrash24/samadcon`; `:latest` follows the most recent release,
and `:0.6` the most recent 0.6.x.

## What SAMADCON holds, on purpose

Read this before deciding whether something is a vulnerability.

- **No account of its own.** There is no service account, no keytab and no
  stored password. Every administrator signs in with their own AD account;
  SAMADCON obtains a Kerberos ticket into a per-session credential cache on
  tmpfs and runs every LDAP and SMB operation with it. The password is used
  for that and nothing else, and is never stored or logged.
- **So a session is as strong as the account behind it.** A signed-in Domain
  Admin can do in SAMADCON what they can do with `samba-tool` or ADUC. A
  logged-in user deleting an OU is the product working.
- **But what SAMADCON reads from the directory is data, not instruction.**
  Because it acts with the administrator's rights, anything it takes from an
  attribute that a less privileged account may write — a path, a name, a
  link — must not steer those rights somewhere else. A value that does is a
  finding (see v0.6.29: `gPCFileSysPath`).
- **Transport.** LDAP only with GSSAPI sealing, SMB only signed. LDAPS
  certificates are verified unless a profile says otherwise, and the console
  says so on every sign-in.
- **The container runs as an unprivileged user**, with all capabilities
  dropped and `no-new-privileges`; nginx terminates TLS in front of uvicorn.
- **Every write is in the audit log**: who, what, DN, attribute diff, and the
  identity provider's user when one is in front.
- **No telemetry, no phone-home, no auto-update.** SAMADCON makes no outbound
  HTTP requests.

## In scope

- Reaching an authenticated route, or a session, without signing in
- CSRF, XSS, or anything else that makes a signed-in browser act without intent
- Anything read from the directory or SYSVOL that redirects an administrator's
  write, delete or execute to another object or path
- LDAP filter injection, path traversal (SYSVOL, backup restore), injection
  into a generated configuration file (krb5.conf, smb.conf, nginx)
- Leaking passwords, tickets or other credentials into logs, the audit log,
  responses or files
- A guard the server claims and does not enforce (confirmations for
  privileged accounts, reserved names, protected OUs)
- Information given away before sign-in beyond what the form needs

## Not in scope

- **That a signed-in administrator can change the directory.** That is the
  feature; the directory's own permissions decide how far.
- **Reserved names and protected OUs as a security boundary.** They are a help
  inside SAMADCON, documented as such: the same administrator reaches those
  objects with `samba-tool` or ADUC.
- Anything that requires you to already hold an administrator's password, a
  valid ticket, a session cookie, or the container's volumes.
- Running the console on an untrusted network without a reverse proxy or
  identity provider in front, or with `SAMADCON_TRUSTED_PROXIES` set to
  everything.
- Denial of service by asking the console to do expensive work you are already
  authorised to ask for.

## Security audits

- **November 2026** -- independent review of v0.6.28 by Ronald Wiesinger -
  IT-Services ([rowie.at](https://rowie.at/en/security-audits/)), covering
  the backend, the policy layer, the front end and the container. The
  findings -- a GPO's SYSVOL path taken from the directory unchecked, the
  console page sent without its security headers, a realm from the sign-in
  form reaching `krb5.conf`, and smaller ones around sign-in -- were fixed
  the same day in
  [v0.6.29](https://github.com/onlinecrash24/SAMADCON/releases/tag/v0.6.29).
  Deferred: pinning the supply chain by digest, listed below.
- **December 2026** -- the same reviewer read v0.6.36 against that list:
  the November fixes held. The second round found nothing critical or high,
  three medium findings -- a stored preference password (`cpassword`) in
  the answers and the JSON report, a sign-in name that left its worker
  behind until nobody could sign in, and DNS edit and delete landing on
  another node than the one shown -- and twenty smaller ones. Source only,
  nothing executed. A re-check of the fixes before the release found six
  of them incomplete and two new points in the fixes themselves; those are
  corrected in the same release. What is fixed is in
  [v0.6.37](https://github.com/onlinecrash24/SAMADCON/releases/tag/v0.6.37);
  what is not is listed below, as accepted or as open.

## Known and accepted

- **The supply chain is pinned by version, not by digest.** GitHub Actions
  are referenced by major tag and the base images by tag; Python packages
  are locked with hashes and npm packages through `package-lock.json`.
- **The HTTP API is internal.** It follows the console and is neither
  documented nor stable. `/api/docs` is off unless `SAMADCON_API_DOCS=1`.

From the December 2026 review, stated here rather than fixed:

- **A locked, disabled or expired account may answer differently at
  sign-in** than a wrong password (not measured). Unknown account and wrong password are one answer;
  these three are not, so that an administrator learns why they cannot get
  in. The KDC tells anyone who can reach it the same thing.
- **The sign-in brake across addresses is four times
  `SAMADCON_LOGIN_MAX_ATTEMPTS`.** Below that, wrong passwords from one
  address lock the account at that address only. A domain whose own lockout
  threshold is lower than the product is not protected by it against
  attempts spread over many addresses. The brake is itself a way to lock
  an account out of the console: that many wrong passwords from several
  addresses close it from everywhere for the lockout time, and a successful
  sign-in does not reset the count.
- **With `SAMADCON_ALLOW_CUSTOM_SERVERS=1`**, a typed address becomes the
  KDC of the realm it names, before the password is checked -- unless the
  operator configured that realm, whose KDCs stay the configured ones. A
  server profile that names no realm is covered from the first sign-in
  through it, not before. The shipped stack sets `0`; the setting's own
  default is on.
- **The realms learned from sign-ins are bounded** (64, and 16 addresses
  each). When the table is full, the realm named longest ago makes room; a
  session still signed in to it finds its KDC through DNS or signs in
  again. Configured realms are not counted and never dropped.
- **A configured realm asks only its configured KDCs for a ticket.** If
  that domain controller is down and another one of the domain is typed as
  the server, the directory connection goes to the typed address and the
  ticket request does not (whether Kerberos then finds one through DNS is
  not measured). Name every domain controller in `SAMADCON_DC_HOSTS` or in
  the profile.
- **Deleting an OU with everything in it** asks for confirmation once, for
  the OU. It does not ask again for an administrator's account inside it.
- **Reserved names and protected OUs compare text.** An equivalent spelling
  of a DN (hex escapes, an OID for the attribute type, `<GUID=...>` or
  `<SID=...>`, spaces around a value) is not recognised, and a membership
  is checked by the group's DN only. They are a help, as said above, not a
  boundary.
- **The audit log redacts by a list of attribute names**, not by pattern.
  The raw attribute editor takes plain attribute names only, so the list
  cannot be bypassed by an OID; an attribute that holds a secret and is not
  on the list is logged as it is.
- **In the Markdown export, a backslash directly before a pipe** inside a
  code span may split a table cell in some renderers. Doubling it would
  falsify every UNC path in the report.
- **An operation that times out keeps running** on the session's worker; a
  write may take effect after the error was shown. Uploads are limited by
  nginx, so the API run without it (`entrypoint.sh api`) has no limit.

Reported in the same review, not changed and not yet decided:

- A link to a policy's GUID under another domain's `CN=Policies` is shown
  with the name of the policy of that GUID here.
- Deletion protection is recognised without looking at the entry's flags,
  and setting it does not check for a concurrent change.
- The domain controller's own error text reaches the signed-in
  administrator as the detail of an error.
- Write functions for sites other than deleting one do not check the kind
  of object they are given.
- Some request fields have no upper bound, and the caches for SIDs and for
  the rights catalogue are shared by all sessions of the process.
