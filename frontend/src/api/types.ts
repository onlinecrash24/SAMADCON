/**
 * Shapes returned by the SAMADCON API.
 *
 * Directory objects carry whatever the domain's schema defines, so these types
 * describe the envelope and the fields the UI relies on — not every attribute
 * that may show up.
 */

export type ObjectType =
  | 'user'
  | 'computer'
  | 'group'
  | 'contact'
  | 'organizational_unit'
  | 'container'
  | 'domain'
  | 'builtin'
  | 'gpo'
  | 'printer'
  | 'shared_folder'
  | 'managed_service_account'
  | 'unresolved'
  | 'object'

export interface ApiErrorBody {
  code: string
  message: string
  hint?: string
  detail?: string
  context?: Record<string, unknown>
}

export interface DirectoryObject {
  dn: string
  name: string
  type: ObjectType
  /** Extra list columns, present only when the list asked for them. Dates as ISO 8601. */
  columns?: Record<string, string | null>
  display_name: string | null
  description: string | null
  guid: string | null
  sid?: string
  sam_account_name?: string
  upn?: string | null
  mail?: string | null
  disabled?: boolean
  group_scope?: 'global' | 'domain_local' | 'universal' | null
  security_group?: boolean
  primary_group_member?: boolean
  primary_group?: boolean
  is_container: boolean
  advanced_only: boolean
  when_created: string | null
  when_changed: string | null
}

export interface DomainInfo {
  dc_hostname: string
  base_dn: string
  config_dn: string
  schema_dn: string
  root_domain_dn: string
  domain_sid: string | null
  dns_domain: string
  netbios_name: string
  domain_functional_level: number | null
  forest_functional_level: number | null
  /** The rootDSE's vendorName: Samba names itself, a Windows DC sends none. */
  dc_vendor?: string | null
  dc_vendor_version?: string | null
  /**
   * Where the console opens (SAMADCON_START_DN), resolved by the server: an
   * existing container in this domain, else the root. Absent from older servers.
   */
  start_dn?: string
}

export interface ConnectionTargetInfo {
  realm: string
  label: string | null
  hosts: string[]
  dns_domain: string | null
  dc_hostname: string | null
  profile_id: string | null
  insecure: boolean
  ca_file: string | null
}

/** How the directory connection is protected, as established at connect time. */
export interface ConnectionState {
  /** "ldap" (Kerberos-encrypted, port 389) or "ldaps" (TLS, port 636). */
  transport: string
  protection: string
  url: string
  encrypted: boolean
  /** null where no certificate is involved — that is not the same as unverified. */
  certificate_verified: boolean | null
  identity_verified: boolean
}

export interface SessionInfo {
  principal: string
  username: string
  realm: string
  csrf_token: string
  expires_at: string
  ticket_expires_at?: string
  created_at?: string
  domain: DomainInfo
  connection?: ConnectionState | null
  target?: ConnectionTargetInfo
  /** Who signed in at the identity provider in front, when one is configured. */
  idp_user?: string | null
}

export interface ServerProfileInfo {
  id: string
  label: string
  realm: string | null
  insecure: boolean
}

export interface ServerListing {
  profiles: ServerProfileInfo[]
  default: { realm: string; discovery: 'dns' | 'static' } | null
  allow_custom_servers: boolean
}

/** What a domain controller tells us about itself before we authenticate. */
export interface ProbeResult {
  host: string
  dc_hostname: string | null
  realm: string
  dns_domain: string
  base_dn: string
  transport: 'ldap' | 'ldaps'
  supports_gssapi: boolean
  is_domain_controller: boolean
  ldaps_reachable: boolean
  ldaps_certificate_trusted: boolean | null
  /** Whether the container can resolve the DC's own name — Kerberos needs it. */
  dc_hostname_resolves: boolean | null
  /**
   * Whether the container's resolver serves this domain. Samba locates a DC
   * over these records; an /etc/hosts entry carries none, which is why a
   * server that answers on both ports can still fail the sign-in.
   */
  srv_lookups: { query: string; found: number }[]
  domain_functional_level: number | null
  forest_functional_level: number | null
  /** True when LDAPS answers but its certificate does not validate. */
  requires_insecure: boolean
}

export interface LoginOptions {
  server?: string
  realm?: string
  profileId?: string
  insecure?: boolean
}

export interface ChildListing {
  parent: string
  entries: DirectoryObject[]
  truncated: boolean
}

export interface SearchResult {
  base: string
  entries: DirectoryObject[]
  truncated: boolean
}

export interface TreeNode extends DirectoryObject {
  /** null when the server did not determine it — assume it might have some. */
  has_children: boolean | null
}

export interface TreeListing {
  parent: string
  nodes: TreeNode[]
}

/** One published X.509 certificate, as /users/certificates describes it. */
export interface Certificate {
  fingerprint: string
  subject: string | null
  issuer: string | null
  subject_dn?: string
  issuer_dn?: string
  serial?: string
  not_before?: string
  not_after?: string
  purposes?: string[]
  /**
   * The DER, base64, and the PEM. Not in the list, which would carry every
   * certificate twice; fetched one at a time when viewed or saved. A
   * certificate still to be added has them from the inspection.
   */
  der?: string
  pem?: string
  /** A value on the attribute that is not a certificate at all. */
  unparseable?: boolean
}

export interface AccountStatus {
  disabled: boolean
  locked_out: boolean
  lockout_time: string | null
  last_logon: string | null
  logon_count: number
  bad_password_count: number
  bad_password_time: string | null
  must_change_password: boolean
  /** From the ACL (deny on "Change Password" for SELF and Everyone); null if unreadable. */
  cannot_change_password?: boolean | null
  password_last_set: string | null
  password_expires: string | null
  account_expires: string | null
}

export interface UserDetail extends DirectoryObject {
  sam_account_name: string
  attributes: Record<string, string | string[] | null>
  flags: Record<string, boolean>
  user_account_control: number
  status: AccountStatus
  member_of: string[]
  direct_reports: string[]
  primary_group_id: number | null
  /** The primary group resolved to its DN, or null when it could not be. */
  primary_group_dn: string | null
  /** msDS-SupportedEncryptionTypes; null when absent (the domain's default). */
  supported_encryption_types?: number | null
}

export type GroupScope = 'global' | 'domain_local' | 'universal'

export interface GroupDetail extends DirectoryObject {
  sam_account_name: string
  attributes: Record<string, string | string[] | null>
  scope: GroupScope | null
  /** Per scope: null if the group may be moved there, else why not (as ADUC greys it out). */
  scope_changes?: Partial<Record<GroupScope, string | null>>
  security_group: boolean
  group_type: number | null
  member_count: number
  member_of: string[]
}

export interface ComputerDetail extends DirectoryObject {
  sam_account_name: string
  attributes: Record<string, string | string[] | null>
  flags: Record<string, boolean>
  role: string
  operating_system: { name: string | null; version: string | null; service_pack: string | null }
  status: { disabled: boolean; last_logon: string | null; password_last_set: string | null }
  service_principal_names: string[]
  member_of: string[]
}

/** What "Copy…" made, and what it could not do. */
export interface CopyUserResult {
  user: UserDetail
  template: string
  groups_added: string[]
  /** Groups the account could not be added to; the account itself exists. */
  failed_groups: { dn: string; code: string | null; message: string; primary?: boolean }[]
  /** Only when it was generated, and only in this one response. */
  generated_password: string | null
}

/** A BitLocker recovery key as the listing shows it: never the password. */
export interface BitlockerKey {
  dn: string
  /** The recovery GUID, upper case; the recovery screen shows its first eight characters. */
  key_id: string
  key_id_short: string
  volume_id: string | null
  created: string | null
}

export interface BitlockerListing {
  /** False when the schema has no recovery class at all — not the same as no keys. */
  available: boolean
  keys: BitlockerKey[]
}

export interface BitlockerSearch {
  keys: (BitlockerKey & { computer_dn: string; computer: string })[]
  truncated: boolean
}

export interface OuDetail extends DirectoryObject {
  attributes: Record<string, string | string[] | null>
  gp_link: string | null
  block_inheritance: boolean
  child_count: number
  delete_protected: boolean | null
}

export interface AttributeValue {
  text?: string
  /** base64; present instead of `text` for values that are not valid UTF-8. */
  binary?: string
  size?: number
}

export interface AttributeEntry {
  values: AttributeValue[]
  /** False for directory-managed attributes and for binary values. */
  editable: boolean
  /** From the schema; only when empty attributes were asked for. Null if unknown. */
  single_valued?: boolean | null
  /** Allowed for the object but without a value. */
  empty?: boolean
  /** Why an empty attribute cannot be filled in here. */
  note?: AttributeNote | null
  /** A stored secret: how many values there are. They are not sent. */
  withheld?: number
}

export type AttributeNote =
  | 'constructed'
  | 'backlink'
  | 'system_only'
  | 'binary'
  | 'not_permitted'
  | 'protected'
  | 'withheld'
  | 'unknown'

export interface AttributeListing {
  dn: string
  attributes: Record<string, AttributeEntry>
}

/** One thing worth telling an administrator, decided by a rule. */
/** Which set of rules produced a report. */
export type FindingArea = 'security' | 'policies'

export interface Finding {
  id: string
  severity: 'high' | 'medium' | 'low' | 'info'
  area: string
  /** What it is about — a policy's name. Empty for findings about the domain. */
  subject: string
  /** What the rule looked at, so a finding can be checked rather than believed. */
  evidence: Record<string, unknown>
}

export interface FindingsReport {
  findings: Finding[]
  /** Sections that could not be read. Their findings are missing, not clean. */
  unreadable: string[]
}

/** A policy as the report lists it: with the links pointing at it. */
export interface ReportedGpo extends Gpo {
  links: GpoLinkLocation[]
  /** Only where the deep pass walked the files. Null means it did not. */
  status: GpoStatus | null
}

/**
 * Both reports as one reading, for printing.
 *
 * Not assembled from the endpoints the screen uses: those would be read
 * minutes apart, and the timestamp on the page would be true of none of them.
 */
/** What the account rules were decided from. */
export interface AccountExposure {
  accounts: {
    dn: string
    name: string
    enabled: boolean
    privileged: boolean
    spns: string[]
    no_preauth: boolean
    password_not_required: boolean
  }[]
  guest: { name: string; enabled: boolean } | null
  krbtgt_password_last_set: string | null
  machine_account_quota: number | null
  pre_windows_2000_open: string[]
  truncated: boolean
}

export interface DomainReport {
  /** UTC, with its offset — a report is read in a timezone nobody knows here. */
  generated_at: string
  deep: boolean
  /** Which SAMADCON wrote it, and the document's layout: for a saved file. */
  samadcon_version?: string
  format?: number
  domain: DomainSummary
  connection: ConnectionState | null
  roles: FsmoRole[]
  controllers: DomainController[]
  security: {
    policy: PasswordPolicy | null
    replication: ReplicationStatus | null
    /** Absent in a file saved before 0.6.33; null when it could not be read. */
    accounts?: AccountExposure | null
    findings: Finding[]
    unreadable: string[]
  }
  policies: {
    gpos: ReportedGpo[]
    findings: Finding[]
    unreadable: string[]
  }
}

// --- DNS -------------------------------------------------------------------

export interface DnsZone {
  dn: string
  name: string
  partition: 'domain' | 'forest' | 'legacy'
  reverse: boolean
  guid: string | null
  when_changed: string | null
}

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'NS' | 'PTR' | 'MX' | 'SRV' | 'TXT' | 'SOA'

/** Type-specific payload; which keys are present depends on the record type. */
export interface DnsRecordData {
  address?: string
  target?: string
  preference?: number
  exchange?: string
  priority?: number
  weight?: number
  port?: number
  strings?: string[]
  [key: string]: unknown
}

export interface DnsRecord {
  /** Name relative to the zone; '@' is the zone itself. */
  node: string
  /** Fully qualified name. */
  name: string
  type: DnsRecordType | string
  ttl: number
  serial: number
  timestamp: number
  tombstone: boolean
  editable: boolean
  data: DnsRecordData
  display: string
  dn: string
  index: number
}

export interface DnsRecordListing {
  zone: string
  zone_dn: string
  records: DnsRecord[]
}

export interface DnsRecordTypeInfo {
  type: string
  fields: string[]
}

export interface Trustee {
  sid: string
  name: string
  kind: string
  dn?: string
}

export interface ObjectGuidRef {
  guid: string
  kind: 'extended_right' | 'schema' | 'unknown'
  name: string
}

export interface AccessControlEntry {
  index: number
  type: 'allow' | 'deny'
  inherited: boolean
  applies_to_children: boolean
  inherit_only: boolean
  trustee: Trustee
  mask: number
  rights: string[]
  full_control: boolean
  /** The extended right, class or attribute this entry is limited to. */
  object?: ObjectGuidRef
  /** The object class the entry is inherited to. */
  applies_to?: ObjectGuidRef
}

export interface AclListing {
  dn: string
  owner: Trustee | null
  aces: AccessControlEntry[]
  /** Passed back on write so a concurrent change is detected. */
  sddl: string
  inheritance_blocked: boolean
}

export interface DelegationTemplate {
  id: string
  container_only: boolean
  ace_count: number
}

export interface MemberListing {
  dn: string
  members: DirectoryObject[]
  recursive: boolean
}

/**
 * What /info says before anyone is signed in.
 *
 * Deliberately this small. It used to carry the DC addresses, the workgroup,
 * and a live count of signed-in administrators — none of which the sign-in
 * form ever read, all of which anyone reaching the sign-in page could see.
 * The backend stopped sending them; this stopped claiming them.
 */
/** SAMADCON's own settings, kept in the domain (CN=SAMADCON,CN=Program Data). */
export interface AppSettingsView {
  dn: string
  exists: boolean
  /** Whether the signed-in account may change them. */
  writable: boolean
  /** The document as read; sent back on save to catch a concurrent change. */
  stamp: string
  settings: {
    version: number
    /** cn_source: what a new user's CN starts as — first and last name, or the logon name. */
    users: { required_fields: string[]; cn_source?: 'name' | 'logon' }
  }
  requirable_user_fields: string[]
}

export interface ServerInfo {
  version: string
  realm: string
  ldap_insecure: boolean
  /** Transports this deployment permits, in the order they are tried. */
  ldap_transports: string[]
  /** SAMADCON_DEFAULT_LANGUAGE; null leaves the language to the browser. */
  default_language?: 'de' | 'en' | null
}

// ---------------------------------------------------------------------------
// Sites and services
// ---------------------------------------------------------------------------

export interface SiteServer {
  dn: string
  name: string
  dns_name: string | null
  computer_dn: string | null
  is_dc: boolean
  ntds_dn: string | null
  is_global_catalog: boolean
  functional_level?: number | null
  guid?: string | null
}

export interface Site {
  dn: string
  name: string
  description: string | null
  location: string | null
  server_count?: number
  subnet_count?: number
  /** Filled in by the topology call and by the site detail. */
  servers?: SiteServer[]
  subnets?: Subnet[]
  settings?: SiteSettings
}

export interface SiteSettings {
  present: boolean
  options?: number
  /** The server the KCC elected to build the inter-site topology. */
  topology_generator?: string | null
  auto_topology_disabled?: boolean
  inter_site_auto_topology_disabled?: boolean
}

export interface Subnet {
  dn: string
  name: string
  description: string | null
  location: string | null
  site_dn: string | null
  site: string | null
}

export interface SiteLink {
  dn: string
  name: string
  description: string | null
  transport: 'IP' | 'SMTP' | string
  cost: number
  /** Minutes between replication attempts. */
  replication_interval: number
  notify: boolean
  site_dns: string[]
  sites: string[]
}

export interface Topology {
  sites: Site[]
  subnets: Subnet[]
  links: SiteLink[]
  sites_dn: string
}

export interface ReplicationConnection {
  dn: string
  name: string
  from_server: string | null
  from_site: string | null
  /** Built by the KCC rather than by an administrator. */
  generated: boolean
  notify: boolean
  enabled: boolean
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

export interface FsmoRole {
  role: string
  label: string
  scope: 'domain' | 'forest'
  object_dn: string
  owner_dn: string | null
  owner: string | null
  site: string | null
  present: boolean
}

export interface DomainController extends SiteServer {
  site: string
  site_dn: string
  roles: string[]
  operating_system: string | null
  last_logon: string | null
}

export interface ReplicationNeighbour {
  partition: string
  partition_dn: string
  source_dsa: string | null
  source_guid: string
  last_attempt: string | null
  last_success: string | null
  /** 0 means the last attempt succeeded; null means it could not be read. */
  result: number | null
  consecutive_failures: number
}

export interface ReplicationStatus {
  dc: string
  neighbours: ReplicationNeighbour[]
  failing: number
  healthy: boolean
  unreadable_partitions: string[]
}

export interface PasswordSettingsObject {
  dn: string
  name: string
  precedence: number | null
  min_length: number | null
  history_length: number | null
  complexity: boolean | null
  min_age_days: number | null
  max_age_days: number | null
  lockout_threshold: number | null
  lockout_duration_minutes: number | null
  lockout_window_minutes: number | null
  applies_to: string[]
  applies_to_dns: string[]
}

export interface PasswordPolicy {
  min_length: number | null
  history_length: number | null
  min_age_days: number | null
  max_age_days: number | null
  complexity: boolean
  reversible_encryption: boolean
  lockout_threshold: number | null
  lockout_duration_minutes: number | null
  lockout_window_minutes: number | null
  password_settings_objects: PasswordSettingsObject[]
}

/** What PUT /password-policy takes; a field left out stays as it is. */
/** One thing between the domain and a functional level, in the order to do it. */
export type FunctionalLevelStep =
  | { step: 'dc_level'; controllers: string[]; setting?: string }
  | { step: 'schema'; command: string }
  | { step: 'prep'; command: string }

/** A samba-tool command that raises to a level, run on the DC. */
export interface FunctionalLevelRaise {
  scope: 'both' | 'domain' | 'forest'
  command: string
}

export interface FunctionalLevelTarget {
  level: number
  name: string
  /** Whether the domain would move too, or only the forest. */
  domain: boolean
  missing: FunctionalLevelStep[]
  /** Empty on a Windows DC. */
  raise: FunctionalLevelRaise[]
}

export interface FunctionalLevelState {
  is_samba: boolean
  domain_level: number
  domain_level_name: string | null
  forest_level: number
  forest_level_name: string | null
  mixed: boolean
  controllers: { name: string; level: number; level_name: string | null }[]
  /** What functionalprep left on CN=ActiveDirectoryUpdate; 0 when absent. */
  forest_revision: number
  domain_revision: number
  schema_version: number | null
  targets: FunctionalLevelTarget[]
}

export interface PasswordPolicyChanges {
  complexity?: boolean
  reversible_encryption?: boolean
  min_length?: number
  history_length?: number
  min_age_days?: number
  max_age_days?: number
  lockout_threshold?: number
  lockout_duration_minutes?: number
  lockout_window_minutes?: number
}

/** Which Kerberos ciphers a computer says it supports. */
export interface MemberEncryption {
  /** False when the attribute is absent — the KDC decides, which is not a weakness. */
  configured: boolean
  value: number | null
  types: string[]
  /** DES only. Present means broken, not merely dated. */
  weak: string[]
  has_aes: boolean | null
}

export interface DomainMember {
  dn: string
  name: string | null
  dns_host_name: string | null
  operating_system: string | null
  operating_system_version: string | null
  enabled: boolean
  is_domain_controller: boolean
  last_logon: string | null
  encryption: MemberEncryption
  /** 'unconstrained' takes any ticket; 'constrained' only for the named services. */
  delegation: 'unconstrained' | 'constrained' | null
  delegates_to: string[]
}

export interface DomainMembers {
  members: DomainMember[]
  count: number
  /** The search hit its ceiling; what is shown is not all of it. */
  truncated: boolean
}

export interface ProblemAccount {
  dn: string
  name: string
  display_name: string | null
  lockout_time: string | null
  expires: string | null
  password_last_set: string | null
  last_logon: string | null
  must_change_password: boolean
}

export interface AccountProblems {
  locked: ProblemAccount[]
  disabled: ProblemAccount[]
  expired: ProblemAccount[]
  truncated: boolean
  lockout_duration_minutes: number | null
}

export interface DomainSummary {
  dns_domain: string
  netbios_name: string
  base_dn: string
  domain_sid: string | null
  connected_dc: string
  domain_level: number | null
  domain_level_name: string | null
  forest_level: number | null
  forest_level_name: string | null
  is_forest_root: boolean
  dc_vendor?: string | null
  dc_vendor_version?: string | null
  is_samba?: boolean
}

export interface DiagnosticsOverview {
  domain: DomainSummary
  roles: FsmoRole[]
  controllers: DomainController[]
  replication: ReplicationStatus
  policy: PasswordPolicy
}

// ---------------------------------------------------------------------------
// Group policy
// ---------------------------------------------------------------------------

export interface Gpo {
  dn: string
  /** The GUID in braces — what links point at. */
  guid: string
  name: string
  display_name: string | null
  /** UNC path of the SYSVOL half. */
  path: string | null
  version: number
  machine_version: number
  user_version: number
  machine_enabled: boolean
  user_enabled: boolean
  flags: number
  /** Registered client-side extensions; empty means the policy carries nothing. */
  machine_extensions: string | null
  user_extensions: string | null
  wmi_filter: string | null
  created: string | null
  changed: string | null
}

export interface GpoStatus {
  directory_version: number
  sysvol_version: number | null
  sysvol_present: boolean
  consistent: boolean
  /** Empty when both halves agree; otherwise what does not line up. */
  problems: string[]
  /** Correct but surprising states. They never make a policy inconsistent. */
  notes?: string[]
}

export interface GpoLink {
  dn: string
  guid: string
  display_name: string | null
  /** 1 takes precedence, as GPMC counts it. */
  order: number
  options: number
  enabled: boolean
  enforced: boolean
  /** The link points at a policy that no longer exists. */
  missing: boolean
}

/** One link as the management tree lists it, under its container. */
export interface ContainerLink {
  guid: string
  /**
   * The policy as the gPLink attribute names it.
   *
   * What removing a link matches on, and the only form that still works when
   * the policy is gone: there is no object left to look one up from.
   */
  dn: string
  /** null when the link outlived the policy — a real state, kept visible. */
  display_name: string | null
  /** 1 takes precedence, as GPMC counts it. */
  order: number
  enabled: boolean
  enforced: boolean
  /** Carries a policy's GUID but points outside CN=Policies: not that policy. */
  foreign?: boolean
}

/**
 * A tree node as the group policy console sees it.
 *
 * `linkable` is decided on the server, from the one list of classes that can
 * carry a gPLink. Deciding it here would be a second copy of that list, in a
 * vocabulary — object types — that is a translation of it rather than the
 * thing itself.
 */
export interface LinkableNode extends TreeNode {
  linkable: boolean
}

export interface LinkedContainer {
  dn: string
  name: string
  kind: string
  links: ContainerLink[]
}

export interface GpoLinkListing {
  dn: string
  name: string
  links: GpoLink[]
  block_inheritance: boolean
}

export interface GpoLinkLocation {
  container: string
  container_dn: string
  kind: 'domain' | 'organizational_unit' | 'site' | 'container'
  order: number
  enabled: boolean
  enforced: boolean
}

export interface AppliedGpo extends GpoLink {
  source: string
  source_dn: string
  depth: number
  precedence?: number
  /** Only on excluded entries: why it does not apply. */
  reason?: 'blocked' | 'disabled' | 'missing'
}

export interface GpoInheritance {
  dn: string
  chain: { name: string; dn: string; blocked: boolean }[]
  applied: AppliedGpo[]
  excluded: AppliedGpo[]
}

export interface GpoFilterEntry {
  trustee: Trustee
  inherited: boolean
  read: boolean
  apply: boolean
}

export interface GpoFiltering {
  dn: string
  applies_to: GpoFilterEntry[]
  /** Read without apply, or the other way round — always a mistake. */
  incomplete: GpoFilterEntry[]
  sddl: string
}

export interface RegistryValue {
  index: number
  key: string
  value: string
  type: string
  type_id: number
  size: number
  data: string | number | string[]
  display: string
}

export interface RegistryGroup {
  key: string
  values: RegistryValue[]
}

export interface GpoHalfReport {
  registry: RegistryGroup[]
  registry_count: number
  /** Section name -> name/value pairs, straight out of GptTmpl.inf. */
  security: Record<string, { name: string; value: string }[]>
  /** audit.csv: configured advanced audit subcategories. Computer half only. */
  audit?: { guid: string; de: string; en: string; value: number }[]
  /** Section name -> scripts, each with cmdline and parameters. */
  scripts: Record<string, Record<string, string>[]>
  /**
   * Folder redirection, user configuration only — read-only for now, so it is
   * reported here rather than given an editor that could not save.
   */
  redirection: {
    folders?: {
      guid: string
      trustees: string[]
      targets: { sid: string; path: string; options: Record<string, string> }[]
    }[]
  }
  preferences: {
    type: string
    file: string
    items: {
      element: string
      attributes: Record<string, string>
      filters: { element: string; attributes: Record<string, string> }[]
      properties?: { element: string; attributes: Record<string, string> }[]
    }[]
  }[]
  /**
   * Samba policy manifests. `entries` is what the policy holds — empty is a
   * normal state, since samba-tool leaves the file behind when the last entry
   * is removed rather than deleting it.
   */
  vgp: {
    path: string
    name: string
    description: string
    entries: { element: string; fields: { name: string; value: string }[]; text: string }[]
  }[]
  other_files: { path: string; name: string }[]
}

export interface GpoReport {
  gpo: Gpo
  status: GpoStatus
  machine: GpoHalfReport
  user: GpoHalfReport
  /** Files that are there but could not be read — never silently dropped. */
  unreadable: { path: string; reason: string }[]
  empty?: boolean
}

export interface WmiFilter {
  dn: string | null
  id: string
  name: string | null
  description?: string | null
  queries: { namespace: string; query: string }[]
  author?: string | null
  created?: string | null
  changed?: string | null
  /** The policy points at a filter that no longer exists. */
  missing?: boolean
}

// ---------------------------------------------------------------------------
// Administrative templates
// ---------------------------------------------------------------------------

export interface AdmxStore {
  present: boolean
  path: string
  templates: { name: string; size: number }[]
  languages: string[]
  language: string | null
}

/** What a template import did, and with which languages. */
export interface AdmxImportResult {
  path: string
  added: string[]
  replaced: string[]
  skipped: string[]
  /** Every language directory the package carried. */
  languages: string[]
  imported_languages: string[]
  /** Asked for, and not in the package. */
  missing_languages: string[]
  /** Files that were not templates, or not where templates belong. */
  ignored: number
}

/** What happens to a template the store already has. */
export type ExistingTemplates = 'skip' | 'replace'

/** Templates shipped inside the image, ready to be copied into the store. */
export interface AdmxBundled {
  present: boolean
  path: string
  /** File names, e.g. "samba.admx" — no sizes: nothing has been read yet. */
  templates: string[]
  languages: string[]
}

export interface AdmxCategory {
  id: string
  name: string
  display_name: string
  explain: string
  parent: string | null
  child_count: number
  policy_count: number
  /** False means no expander — the same rule as the directory tree. */
  has_children: boolean
}

export interface AdmxPolicySummary {
  id: string
  name: string
  display_name: string
  class: 'Machine' | 'User' | 'Both'
  halves: string[]
  category: string | null
  source: string
  has_elements: boolean
  /** Only present when the listing was asked about a particular GPO. */
  state?: PolicyState
}

export interface AdmxElement {
  id: string
  kind: 'boolean' | 'decimal' | 'longDecimal' | 'text' | 'enum' | 'list' | 'multiText'
  required: boolean
  min?: number | null
  max?: number | null
  max_length?: number | null
  items?: { index: number; label: string }[]
  /** Lists come in two shapes: plain entries, or name/value pairs. */
  explicit_value?: boolean
  additive?: boolean
}

/** One control of the form, as the ADML describes it. */
export interface AdmxControl {
  kind: string
  ref: string | null
  label?: string
  text?: string
  default?: string | boolean
  default_item?: number
}

export interface AdmxPolicy extends AdmxPolicySummary {
  explain: string
  key: string
  value_name: string | null
  /** Null when the template names no requirement, or names one we cannot resolve. */
  supported_on: string | null
  elements: AdmxElement[]
  presentation: AdmxControl[]
}

export interface AdmxTree {
  category: string | null
  path: { id: string; display_name: string }[]
  categories: AdmxCategory[]
  policies: AdmxPolicySummary[]
  language: string
}

export type PolicyState = 'not_configured' | 'enabled' | 'disabled'

export interface AdmxState {
  gpo: string
  policy: string
  half: string
  /** Passed back when saving so a concurrent change is refused. */
  version: number
  state: PolicyState
  values: Record<string, unknown>
}

export interface AdmxApplyResult {
  dn: string
  changed: boolean
  version: number
  written?: number
  removed?: number
}

// ---------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------

export type ScriptEngine = 'cmd' | 'powershell'
export type ScriptEvent = 'Startup' | 'Shutdown' | 'Logon' | 'Logoff'

export interface ScriptEntry {
  engine: ScriptEngine
  command: string
  parameters: string
}

// ---------------------------------------------------------------------------
// Samba's own policies (VGP)
// ---------------------------------------------------------------------------

export type VgpPolicy =
  | 'sudoers'
  | 'symlink'
  | 'files'
  | 'startup'
  | 'motd'
  | 'issue'
  | 'openssh'
  | 'access_allow'
  | 'access_deny'

/** A file sitting beside a policy's manifest, ready for an entry to name it. */
export interface VgpPayload {
  name: string
  size: number
}

/** Each kind has its own entry shape; the tab picks an editor per kind. */
export type VgpEntry = Record<string, unknown>

export interface VgpKind {
  id: VgpPolicy
  path: string
  name: string
  description: string
}

export interface GpoVgp {
  dn: string
  /** Passed back when saving so a concurrent change is refused. */
  version_number: number
  policies: Record<string, { present: boolean; entries: VgpEntry[] }>
}

// ---------------------------------------------------------------------------
// Group policy preferences
// ---------------------------------------------------------------------------

export type PreferenceTypeId =
  | 'drives'
  | 'registry'
  | 'files'
  | 'folders'
  | 'shortcuts'
  | 'environment'
  | 'printers'
  | 'groups'
  | 'services'
  | 'tasks'

/** Create, Replace, Update, Delete — the letters the file carries. */
export type PreferenceAction = 'C' | 'R' | 'U' | 'D'

export interface PreferenceField {
  name: string
  kind: 'text' | 'bool' | 'choice'
  default: string
  choices: string[]
}

/**
 * One kind of element inside a preference file. Every type has exactly one
 * except printers, where a shared, a port and a local printer share a file
 * and do not share a half.
 */
export interface PreferenceKind {
  id: string
  halves: string[]
  /** A service has none: it carries a startup type and a service action. */
  has_action: boolean
  /** False for scheduled tasks — read and edited here, created in GPMC. */
  creatable: boolean
  fields: PreferenceField[]
}

/** One member of a local group. */
export interface PreferenceMember {
  name: string
  action: 'ADD' | 'REMOVE'
  sid?: string
}

export interface PreferenceType {
  id: PreferenceTypeId
  halves: string[]
  kinds: PreferenceKind[]
}

export interface PreferenceItem {
  kind: string
  uid: string
  name: string
  /** Usually the name; an environment variable adds its value, a local
   *  printer shows its location instead. Derived by the server. */
  status: string
  image: number
  changed: string
  action: PreferenceAction | ''
  properties: Record<string, string>
  /** The lines of a REG_MULTI_SZ; empty for everything else. */
  values: string[]
  /** The members of a local group; empty for everything else. */
  members: PreferenceMember[]
  bypass_errors: boolean
  user_context: boolean
  /** The common options, as GPMC's dialog shows them. */
  options: PreferenceOptions
  /**
   * Item-level targeting. Editable when it holds only group, OU, computer
   * and user conditions; otherwise shown through filter_names and carried
   * over from the file by the server, never replaced.
   */
  targeting: { editable: boolean; conditions: TargetCondition[] }
  /** An encrypted password already in the file. Never set from here. */
  has_password: boolean
  filter_names: string[]
}

export interface PreferenceOptions {
  /** "Stop processing items on error" — bypassErrors="0" in the file. */
  stop_on_error: boolean
  /** Run in the logged-on user's security context; user half only. */
  user_context: boolean
  /** Remove the item when it no longer applies; makes the action Replace. */
  remove_policy: boolean
  /** Apply once and do not reapply; excludes remove_policy. */
  run_once: boolean
}

export type TargetConditionType = 'group' | 'ou' | 'computer' | 'user'

export interface TargetCondition {
  type: TargetConditionType
  bool: 'AND' | 'OR'
  not: boolean
  name: string
  sid?: string
  /** Group or OU: true for the user, false for the computer. */
  user_context?: boolean
  primary_group?: boolean
  local_group?: boolean
  direct_member?: boolean
  computer_type?: 'NETBIOS' | 'DNS'
  /** Set when picked in the console; the server takes name and SID from it. */
  dn?: string
}

export interface GpoPreferences {
  dn: string
  version_number: number
  types: Record<string, { halves: Record<string, { present: boolean; items: PreferenceItem[] }> }>
}

// ---------------------------------------------------------------------------
// Security settings
// ---------------------------------------------------------------------------

export type SecurityKind =
  | 'number'
  | 'switch'
  | 'audit'
  | 'trustees'
  // An event log's retention method: 0 as needed, 1 by days, 2 never.
  | 'retention'
  // A REG_DWORD in [Registry Values], written "4,0" / "4,1".
  | 'registry_switch'

export interface SecuritySetting {
  /** Unique; the key is not — the three event logs share theirs. */
  id: string
  group: string
  section: string
  key: string
  kind: SecurityKind
  min: number | null
  max: number | null
  unit: string | null
}

export interface SecurityCatalogue {
  groups: { id: string; section: string }[]
  settings: SecuritySetting[]
  restricted_groups: {
    section: string
    members_suffix: string
    memberof_suffix: string
  }
}

/** The advanced audit subcategories, as auditpol lists them. */
export interface AuditCatalogue {
  categories: {
    guid: string
    de: string
    en: string
    subcategories: { guid: string; de: string; en: string }[]
  }[]
  values: number[]
}

/** audit.csv of one GPO: configured subcategories by GUID. */
export interface GpoAudit {
  dn: string
  present: boolean
  version_number: number
  registered: boolean
  settings: Record<string, number>
}

/** A resolved account, the same shape the ACL editor uses. */
export interface SecurityTrustee {
  sid: string
  name: string
  kind: string
  dn?: string
}

export interface GpoSecurity {
  dn: string
  present: boolean
  /** Passed back when saving so a concurrent change is refused. */
  version_number: number
  registered: boolean
  /**
   * Section name -> key -> value. A plain setting is a string; a user right
   * or a restricted group's members come back as resolved accounts.
   */
  sections: Record<string, Record<string, string | SecurityTrustee[]>>
}

// ---------------------------------------------------------------------------
// Folder redirection
// ---------------------------------------------------------------------------

export interface RedirectionTarget {
  sid: string
  path: string
  /** Carried verbatim — `Flags` above all, whose bits are not documented. */
  options: Record<string, string>
}

export interface RedirectedFolder {
  guid: string
  trustees: string[]
  targets: RedirectionTarget[]
}

export interface GpoRedirection {
  dn: string
  /** False when the policy has no fdeploy1.ini yet. */
  present: boolean
  /** Passed back when saving so a concurrent change is refused. */
  version_number: number
  /** Whether the extension that applies redirection is registered. */
  registered: boolean
  folders: RedirectedFolder[]
  version: Record<string, string>
  other: Record<string, Record<string, string>>
}

/** One extension in a reconcile preview, named so a person can read it. */
export interface RegistrationEntry {
  cse: string
  /** Only on entries to be added; removing does not need the tool. */
  tool?: string
  /** A short id like 'registry', or the GUID when we have no name for it. */
  name: string
}

export interface RegistrationHalf {
  /** Content no registered extension would apply. */
  missing: RegistrationEntry[]
  /** Registered with nothing behind it. Excludes the ones Windows keeps. */
  surplus: RegistrationEntry[]
}

export interface RegistrationDifferences {
  halves: { machine: RegistrationHalf; user: RegistrationHalf }
}

/** A file lying in one event's directory on SYSVOL. */
export interface ScriptFile {
  name: string
  path: string
  size: number
  /** Whatever timestamp the SMB build offers, or null when it offers none. */
  changed: string | null
}

export interface GpoScripts {
  dn: string
  half: string
  /** Passed back when saving so a concurrent change is refused. */
  version: number
  events: Record<string, ScriptEntry[]>
  /** Whether PowerShell runs first; null when the file does not say. */
  ps_first: boolean | null
  /** Whether the extension that runs them is registered on this half. */
  registered: boolean
}
