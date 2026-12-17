/**
 * The cached state of one administrative template setting in one GPO.
 *
 * The state the dialog reads carries the GPO's version, and a save sends that
 * version back as the one it expects. Every save raises it — for every setting
 * in the GPO, not only the one saved — so a state cached from before a save is
 * not just out of date: reopened within the cache's lifetime, it shows the old
 * setting and makes the next save fail as a conflict with the previous one.
 */

import type { QueryClient, QueryKey } from '@tanstack/react-query'

export function policyStateKey(dn: string, policy: string, half: string): QueryKey {
  return ['admx-state', dn, policy, half]
}

/** Drop every cached setting state of one GPO, after a save raised its version. */
export function forgetPolicyStates(queryClient: QueryClient, dn: string): Promise<void> {
  return queryClient.invalidateQueries({ queryKey: ['admx-state', dn] })
}
