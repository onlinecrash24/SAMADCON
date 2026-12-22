import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it } from 'vitest'

import { invalidateAll, staleAfterDirectoryChange, staleAfterObjectChange } from './directoryQueries'

const OU = 'OU=Staff,DC=example,DC=lan'
const USER = 'CN=Jane Doe,OU=Staff,DC=example,DC=lan'
const SORT = { column: 'name', descending: false }

// The keys the views read, as App.tsx, TreePane and the detail pane spell
// them, with every parameter in place: a prefix that stopped matching the
// real key would refresh nothing and still look right.
function seeded(): QueryClient {
  const client = new QueryClient()
  client.setQueryData(['children', OU, false, 2000, SORT, []], { entries: [] })
  client.setQueryData(['search', 'jane', false, 2000, SORT, []], { entries: [] })
  client.setQueryData(['tree', OU, false], { entries: [] })
  client.setQueryData(['object-detail', USER], { dn: USER })
  client.setQueryData(['object', USER], { dn: USER })
  client.setQueryData(['gpos'], { gpos: [] })
  return client
}

const stale = (client: QueryClient, key: unknown[]) =>
  client.getQueryState(key)?.isInvalidated ?? false

describe('what a change in the directory refreshes', () => {
  it('reaches the search hits after an object was created, renamed, moved or deleted', () => {
    // Nothing refreshed the search, so a deleted account stayed in the hits
    // and clicking it ended in "object does not exist".
    const client = seeded()
    invalidateAll(client, staleAfterDirectoryChange())

    expect(stale(client, ['search', 'jane', false, 2000, SORT, []])).toBe(true)
    expect(stale(client, ['children', OU, false, 2000, SORT, []])).toBe(true)
    expect(stale(client, ['tree', OU, false])).toBe(true)
  })

  it('reaches the search hits and the detail pane after an object changed in place', () => {
    // A disabled account went on showing as enabled in the hits.
    const client = seeded()
    invalidateAll(client, staleAfterObjectChange())

    expect(stale(client, ['search', 'jane', false, 2000, SORT, []])).toBe(true)
    expect(stale(client, ['children', OU, false, 2000, SORT, []])).toBe(true)
    expect(stale(client, ['object-detail', USER])).toBe(true)
    expect(stale(client, ['object', USER])).toBe(true)
  })

  it('leaves what is not about directory objects', () => {
    const client = seeded()
    invalidateAll(client, staleAfterObjectChange())

    expect(stale(client, ['gpos'])).toBe(false)
  })
})
