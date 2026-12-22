/**
 * The cached queries a change to a directory object leaves stale.
 *
 * The same object shows up under several keys: the list of the open container
 * reads `['children', …]`, the list of search hits reads `['search', …]`, the
 * tree reads `['tree', …]` and the detail pane `['object-detail', …]` and
 * `['object', …]`. Every write used to spell out its own list of keys, and
 * none of them named the search. Whoever worked from a search — find an
 * account, then disable, rename or delete it — went on seeing the old name,
 * the old state or an object that no longer exists, and clicking it again
 * ended in "object does not exist". So the keys live here, in one place,
 * rather than being spelled out at every write.
 */

import type { QueryClient, QueryKey } from '@tanstack/react-query'

/** After objects were created, renamed, moved or deleted: every place that lists them. */
export function staleAfterDirectoryChange(): QueryKey[] {
  return [['children'], ['search'], ['tree']]
}

/** After an object that still exists changed: what shows it, and every list it is in. */
export function staleAfterObjectChange(): QueryKey[] {
  return [['object-detail'], ['object'], ...staleAfterDirectoryChange()]
}

export function invalidateAll(queryClient: QueryClient, keys: QueryKey[]): void {
  for (const queryKey of keys) void queryClient.invalidateQueries({ queryKey })
}
