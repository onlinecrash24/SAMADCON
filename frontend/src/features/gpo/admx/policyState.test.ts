import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it } from 'vitest'

import { forgetPolicyStates, policyStateKey } from './policyState'

const GPO = 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=lan'
const OTHER_GPO = 'CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=lan'

function seeded(): QueryClient {
  const client = new QueryClient()
  for (const key of [
    policyStateKey(GPO, 'NoAutoUpdate', 'Machine'),
    policyStateKey(GPO, 'ScreenSaveTimeOut', 'User'),
    policyStateKey(OTHER_GPO, 'NoAutoUpdate', 'Machine'),
  ]) {
    client.setQueryData(key, { state: 'not_configured', values: {}, version: 7 })
  }
  return client
}

const stale = (client: QueryClient, key: readonly unknown[]) =>
  client.getQueryState(key)?.isInvalidated ?? false

describe('after a setting was saved', () => {
  it('forgets the state the dialog read, so reopening it reads the saved one', async () => {
    // Kept, it brought back the setting as it was before the save, and the
    // version it carried made the next save a conflict.
    const client = seeded()
    await forgetPolicyStates(client, GPO)

    expect(stale(client, policyStateKey(GPO, 'NoAutoUpdate', 'Machine'))).toBe(true)
  })

  it('forgets the other settings of the same GPO, whose version rose too', async () => {
    const client = seeded()
    await forgetPolicyStates(client, GPO)

    expect(stale(client, policyStateKey(GPO, 'ScreenSaveTimeOut', 'User'))).toBe(true)
  })

  it('keeps what another GPO says', async () => {
    const client = seeded()
    await forgetPolicyStates(client, GPO)

    expect(stale(client, policyStateKey(OTHER_GPO, 'NoAutoUpdate', 'Machine'))).toBe(false)
  })
})
