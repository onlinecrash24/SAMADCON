/**
 * The cached queries a change to a policy leaves stale.
 *
 * Three views show the same policy under three different keys. The list and
 * every policy window read `['gpos']` — a window looks its policy up in the
 * list rather than fetching it on its own. The link tree reads
 * `['gpo-link-map']`, and a policy's Links tab reads `['gpo-locations', guid]`.
 * A write that refreshes only the view it was made in leaves the others
 * showing the old state, and a checkbox that snaps back after a save that
 * worked reads as a save that failed. So the keys live here, in one place,
 * rather than being spelled out at every write.
 */

import type { QueryClient, QueryKey } from '@tanstack/react-query'

/** After the policy itself changed: renamed, a half switched, copied or deleted. */
export function staleAfterPolicyChange(): QueryKey[] {
  // The link tree carries each policy's display name with its links, so a
  // rename has to reach it too.
  return [['gpos'], ['gpo-link-map']]
}

/** After one of the policy's links was changed, added or removed. */
export function staleAfterLinkChange(guid: string): QueryKey[] {
  return [['gpo-link-map'], ['gpo-locations', guid]]
}

export function invalidateAll(queryClient: QueryClient, keys: QueryKey[]): void {
  for (const queryKey of keys) void queryClient.invalidateQueries({ queryKey })
}
