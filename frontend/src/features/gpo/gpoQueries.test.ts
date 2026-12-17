import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it } from 'vitest'

import { invalidateAll, staleAfterLinkChange, staleAfterPolicyChange } from './gpoQueries'

const GUID = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
const OTHER = '{6AC1786C-016F-11D2-945F-00C04FB984F9}'

// The keys the views read, as they spell them: the list and every policy
// window, the link tree, and the Links tab of two policies.
function seeded(): QueryClient {
  const client = new QueryClient()
  client.setQueryData(['gpos'], { gpos: [] })
  client.setQueryData(['gpo-link-map'], { containers: [] })
  client.setQueryData(['gpo-locations', GUID], { guid: GUID, links: [] })
  client.setQueryData(['gpo-locations', OTHER], { guid: OTHER, links: [] })
  return client
}

const stale = (client: QueryClient, key: unknown[]) =>
  client.getQueryState(key)?.isInvalidated ?? false

describe('what a change to a policy refreshes', () => {
  it('reaches the list a policy window reads its policy from', () => {
    // A rename or a switched half that only refreshed a key nobody reads left
    // the window showing the old name, and the checkbox snapped back.
    const client = seeded()
    invalidateAll(client, staleAfterPolicyChange())

    expect(stale(client, ['gpos'])).toBe(true)
    expect(stale(client, ['gpo-link-map'])).toBe(true)
  })

  it('reaches both the link tree and the Links tab after a link changed', () => {
    // Each side used to refresh only itself, so the other went on showing
    // the link as it was.
    const client = seeded()
    invalidateAll(client, staleAfterLinkChange(GUID))

    expect(stale(client, ['gpo-link-map'])).toBe(true)
    expect(stale(client, ['gpo-locations', GUID])).toBe(true)
  })

  it('leaves what a link change does not touch', () => {
    const client = seeded()
    invalidateAll(client, staleAfterLinkChange(GUID))

    expect(stale(client, ['gpos'])).toBe(false)
    expect(stale(client, ['gpo-locations', OTHER])).toBe(false)
  })
})
