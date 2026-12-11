/**
 * The name a new zone is created with.
 *
 * A forward zone is named as typed. A reverse zone is named after its
 * network, backwards and with a suffix nobody types right the first time —
 * so the dialog asks for the network and shows the name it makes of it.
 *
 * Only whole octets: a /24, /16 or /8. Anything in between is delegated in
 * other ways (RFC 2317) that a zone name alone does not describe.
 */

export type ZoneKind = 'forward' | 'reverse'

/** `192.168.200.0/24` or `192.168.200` → `200.168.192.in-addr.arpa`; null if neither. */
export function reverseZoneName(network: string): string | null {
  const [address = '', prefix, ...rest] = network.trim().split('/')
  if (rest.length > 0) return null

  const parts = address.replace(/\.$/, '').split('.')
  if (parts.length < 1 || parts.length > 4) return null
  if (!parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)) return null

  let octets: number
  if (prefix === undefined) {
    // A full address says nothing about where its network ends.
    if (parts.length === 4) return null
    octets = parts.length
  } else {
    if (!/^\d{1,2}$/.test(prefix) || parts.length !== 4) return null
    const bits = Number(prefix)
    if (bits !== 8 && bits !== 16 && bits !== 24) return null
    octets = bits / 8
  }

  const leading = parts.slice(0, octets).map((part) => String(Number(part)))
  return `${leading.reverse().join('.')}.in-addr.arpa`
}

/** The zone name for what was typed, or null while it is not one yet. */
export function zoneNameFor(kind: ZoneKind, text: string): string | null {
  if (kind === 'reverse') return reverseZoneName(text)
  const name = text.trim().replace(/\.+$/, '').toLowerCase()
  if (!name || /\s/.test(name)) return null
  return name
}
