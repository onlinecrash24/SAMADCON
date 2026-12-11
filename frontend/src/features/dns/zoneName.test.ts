import { describe, expect, it } from 'vitest'

import { reverseZoneName, zoneNameFor } from './zoneName'

describe('reverseZoneName', () => {
  it('turns a network with a prefix into the zone that holds its PTR records', () => {
    expect(reverseZoneName('192.168.200.0/24')).toBe('200.168.192.in-addr.arpa')
    expect(reverseZoneName('172.16.0.0/16')).toBe('16.172.in-addr.arpa')
    expect(reverseZoneName('10.0.0.0/8')).toBe('10.in-addr.arpa')
  })

  it('takes the leading octets alone', () => {
    expect(reverseZoneName('192.168.200')).toBe('200.168.192.in-addr.arpa')
    expect(reverseZoneName(' 10 ')).toBe('10.in-addr.arpa')
    expect(reverseZoneName('192.168.200.')).toBe('200.168.192.in-addr.arpa')
  })

  it('does not guess where a full address without a prefix ends', () => {
    expect(reverseZoneName('192.168.200.0')).toBeNull()
  })

  it('knows no zone for a prefix that does not end on an octet', () => {
    expect(reverseZoneName('192.168.200.0/23')).toBeNull()
    expect(reverseZoneName('192.168.200.0/32')).toBeNull()
    expect(reverseZoneName('192.168.200.0/0')).toBeNull()
  })

  it('refuses what is not an address', () => {
    for (const text of ['', 'abc', '256.1.1.0/24', '1.2.3.4.5', '192.168..1', '-1.2.3', '1.2/24']) {
      expect(reverseZoneName(text)).toBeNull()
    }
  })
})

describe('zoneNameFor', () => {
  it('gives the name a forward zone is created with', () => {
    expect(zoneNameFor('forward', ' Lab.Test. ')).toBe('lab.test')
    expect(zoneNameFor('forward', '  ')).toBeNull()
    expect(zoneNameFor('forward', 'lab test')).toBeNull()
  })

  it('gives the reverse zone of a network', () => {
    expect(zoneNameFor('reverse', '192.168.200.0/24')).toBe('200.168.192.in-addr.arpa')
    expect(zoneNameFor('reverse', 'lab.test')).toBeNull()
  })
})
