/**
 * Group policy management.
 *
 * The list on the left of GPMC answers "what policies exist"; the questions
 * people actually have are "where does this one apply" and "what reaches this
 * OU". Both are one click from the list here rather than two trees apart.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../../api/endpoints'
import type { Gpo } from '../../api/types'
import { Badge, ErrorMessage, Modal, Spinner, useDateFormat } from '../../components/primitives'
import { useI18n } from '../../i18n'
import { anchorOf, useContextMenu, type MenuNode } from '../../components/ContextMenu'
import { SortHeader } from '../../components/ObjectList'
import {
  type GpoRow,
  type GpoSort,
  type GpoSortColumn,
  type GpoView as GpoListView,
  readGpoSort,
  sortGpos,
  toggleGpoSort,
  writeGpoSort,
} from '../../state/gpoSort'
import { CopyGpoDialog, DeleteGpoDialog, gpoName, RenameGpoDialog } from './GpoDialogs'
import { startPolicyDrag } from './policyDrag'

interface GpoViewProps {
  /** The container the tree points at; null is every policy, as before. */
  containerDn: string | null
  onChanged: (message: string) => void
  /**
   * Ask the shell for a window on this policy.
   *
   * This used to be one nullable held here, which is why switching console
   * destroyed an open editor without saying so: the pane holding it was
   * unmounted. A window outlives the pane that opened it.
   */
  onOpenPolicy: (dn: string, title: string) => void
}

export function GpoView({ containerDn, onChanged, onOpenPolicy }: GpoViewProps) {
  const { t } = useI18n()
  const queryClient = useQueryClient()
  const formatDate = useDateFormat()

  const [creating, setCreating] = useState(false)
  const [acting, setActing] = useState<{ kind: 'rename' | 'copy' | 'delete'; gpo: Gpo } | null>(
    null,
  )
  const menu = useContextMenu()

  /**
   * What a row offers.
   *
   * The list had nothing on a row at all — every one of these meant opening
   * the policy first and closing it afterwards.
   */
  const openMenu = (gpo: Gpo, at: { x: number; y: number }) => {
    const items: MenuNode[] = [
      { id: 'open', labelKey: 'action.open' },
      'separator',
      { id: 'rename', labelKey: 'action.rename' },
      { id: 'copy', labelKey: 'gpo.copy' },
      { id: 'backup', labelKey: 'gpo.backup' },
      'separator',
      { id: 'delete', labelKey: 'action.delete', danger: true },
    ]

    menu.open(at, items, (id) => {
      if (id === 'open') onOpenPolicy(gpo.dn, gpoName(gpo))
      else if (id === 'backup') api.downloadGpoBackup(gpo.dn, gpoName(gpo)).catch(setError)
      else if (id === 'rename' || id === 'copy' || id === 'delete') setActing({ kind: id, gpo })
    })
  }
  const [restoring, setRestoring] = useState(false)
  const [sorts, setSorts] = useState<Record<GpoListView, GpoSort>>(() => ({
    all: readGpoSort('all'),
    linked: readGpoSort('linked'),
  }))
  const [error, setError] = useState<unknown>(null)

  const listing = useQuery({ queryKey: ['gpos'], queryFn: () => api.gpos() })

  // The same key the tree uses, so picking a container costs no second call.
  const linkMap = useQuery({
    queryKey: ['gpo-link-map'],
    queryFn: () => api.gpoLinkMap(),
    staleTime: 30_000,
    enabled: containerDn !== null,
  })

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['gpos'] })
  }

  if (listing.isLoading) return <Spinner label={t('status.loading')} />
  if (listing.error) return <ErrorMessage error={listing.error} />
  // With a container picked the rows come from the link map. Without it the
  // list would read "0 linked", a statement about the container.
  if (containerDn && linkMap.isLoading) return <Spinner label={t('status.loading')} />
  if (containerDn && linkMap.error) return <ErrorMessage error={linkMap.error} />

  const all = listing.data?.gpos ?? []

  // With a container picked, the list answers "what applies here" and in the
  // order it applies — precedence, not the alphabet. Without one it is every
  // policy, which is what this console showed before there was a tree.
  const linkedHere = containerDn
    ? (linkMap.data?.containers ?? []).find(
        (node) => node.dn.toLowerCase() === containerDn.toLowerCase(),
      )
    : undefined

  const rows: GpoRow<Gpo>[] = containerDn
    ? (linkedHere?.links ?? []).flatMap((link) => {
        // A link that only borrows a policy's GUID is not a link to it.
        if (link.foreign) return []
        const gpo = all.find((item) => item.guid.toUpperCase() === link.guid.toUpperCase())
        // A link can outlive its policy. The tree says so in its own row; here
        // there is no policy to draw, so the row simply is not there.
        return gpo ? [{ gpo, order: link.order }] : []
      })
    : all.map((gpo) => ({ gpo, order: null }))

  const view: GpoListView = containerDn ? 'linked' : 'all'
  const sort = sorts[view]
  const sorted = sortGpos(rows, sort)
  const gpos = sorted.map(({ gpo }) => gpo)
  const onSort = (column: string) => {
    const next = toggleGpoSort(sort, column as GpoSortColumn)
    setSorts({ ...sorts, [view]: next })
    writeGpoSort(view, next)
  }

  return (
    <>
      <div className="pane__header">
        <span className="muted small">
          {containerDn
            ? t('gpo.countLinked', { count: gpos.length, container: linkedHere?.name ?? '' })
            : t('gpo.count', { count: gpos.length })}
        </span>
        <div className="pane__actions">
          <button type="button" className="button" onClick={() => setCreating(true)}>
            + {t('gpo.newGpo')}
          </button>
          <button type="button" className="button" onClick={() => setRestoring(true)}>
            {t('gpo.restore')}
          </button>
        </div>
      </div>

      <ErrorMessage error={error} onDismiss={() => setError(null)} />

      {gpos.length > 0 && <p className="muted small">{t('gpo.dragHint')}</p>}

      <div className="table-wrap">
        <table className="table table--compact">
          <thead>
            <tr>
              {view === 'linked' && (
                <SortHeader column="order" label={t('gpo.linkOrder')} sort={sort} onSort={onSort} />
              )}
              <SortHeader column="name" label={t('gpo.name')} sort={sort} onSort={onSort} />
              <th>{t('gpo.version')}</th>
              <th>{t('gpo.contents')}</th>
              <SortHeader column="changed" label={t('gpo.changed')} sort={sort} onSort={onSort} />
            </tr>
          </thead>
          <tbody>
            {sorted.map(({ gpo, order }) => (
              <tr
                key={gpo.dn}
                className="table__row--draggable"
                onClick={() => onOpenPolicy(gpo.dn, gpoName(gpo))}
                onContextMenu={(event) => {
                  event.preventDefault()
                  openMenu(gpo, { x: event.clientX, y: event.clientY })
                }}
                tabIndex={0}
                onKeyDown={(event) => {
                  if (!((event.shiftKey && event.key === 'F10') || event.key === 'ContextMenu')) return
                  event.preventDefault()
                  openMenu(gpo, anchorOf(event.currentTarget))
                }}
                // The whole row is the handle, not just the name: a drag that
                // only starts from a four-word link is a drag most people
                // never find.
                draggable
                onDragStart={(event) =>
                  startPolicyDrag(event, {
                    dn: gpo.dn,
                    guid: gpo.guid,
                    name: gpo.display_name ?? gpo.guid,
                  })
                }
              >
                {view === 'linked' && <td className="small">{order}</td>}
                <td>
                  <button
                    type="button"
                    className="link"
                    onClick={() => onOpenPolicy(gpo.dn, gpo.display_name ?? gpo.guid)}
                  >
                    {gpo.display_name ?? gpo.guid}
                  </button>
                  <div className="muted small mono table__sub">{gpo.guid}</div>
                </td>
                <td className="small">
                  {t('gpo.versionPair', {
                    machine: gpo.machine_version,
                    user: gpo.user_version,
                  })}
                </td>
                <td>
                  <GpoHalves gpo={gpo} />
                </td>
                <td className="muted small">{formatDate(gpo.changed)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {menu.menu}

      {acting?.kind === 'rename' && (
        <RenameGpoDialog
          gpo={acting.gpo}
          onClose={() => setActing(null)}
          onDone={() => {
            setActing(null)
            refresh()
            onChanged(t('status.saved'))
          }}
        />
      )}
      {acting?.kind === 'copy' && (
        <CopyGpoDialog
          gpo={acting.gpo}
          onClose={() => setActing(null)}
          onDone={() => {
            setActing(null)
            refresh()
            onChanged(t('gpo.copied'))
          }}
        />
      )}
      {acting?.kind === 'delete' && (
        <DeleteGpoDialog
          gpo={acting.gpo}
          onClose={() => setActing(null)}
          onDone={() => {
            setActing(null)
            refresh()
            onChanged(t('gpo.deleted'))
          }}
        />
      )}

      {creating && (
        <NewGpoDialog
          onClose={() => setCreating(false)}
          onDone={() => {
            setCreating(false)
            refresh()
            onChanged(t('gpo.createdNotice'))
          }}
        />
      )}

      {restoring && (
        <RestoreDialog
          onClose={() => setRestoring(false)}
          onDone={() => {
            setRestoring(false)
            refresh()
            onChanged(t('gpo.restored'))
          }}
        />
      )}
    </>
  )
}

/**
 * Restore from a backup archive.
 *
 * Always creates a new policy. Restoring onto the original would discard
 * whatever has happened to it since, and its identifier is what every link in
 * the domain points at — that is not an operation to offer behind one button.
 */
function RestoreDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useI18n()
  const [file, setFile] = useState<File | null>(null)
  const [name, setName] = useState('')
  const [error, setError] = useState<unknown>(null)

  const restore = useMutation({
    mutationFn: () => api.restoreGpo(file!, name.trim() || undefined),
    onSuccess: onDone,
    onError: setError,
  })

  return (
    <Modal
      title={t('gpo.restore')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button" onClick={onClose}>
            {t('action.cancel')}
          </button>
          <button
            type="button"
            className="button button--primary"
            disabled={!file || restore.isPending}
            onClick={() => restore.mutate()}
          >
            {t('gpo.restore')}
          </button>
        </>
      }
    >
      <ErrorMessage error={error} />
      <label className="field">
        <span className="field__label">{t('gpo.backupFile')}</span>
        <input
          type="file"
          accept=".zip,application/zip"
          onChange={(event) => setFile(event.target.files?.[0] ?? null)}
        />
        <span className="field__hint">{t('gpo.restoreHint')}</span>
      </label>
      <label className="field">
        <span className="field__label">{t('gpo.name')}</span>
        <input
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder={t('gpo.nameFromBackup')}
        />
      </label>
    </Modal>
  )
}

/**
 * Which halves of a policy carry anything, and which are switched off.
 *
 * A half whose last setting is removed is unregistered again, so grey here
 * really does mean empty. That took a GPMC reference to settle: the reasoning
 * said the registration had to stay, because a client clears a value it
 * applied earlier by running the extension and finding the value gone. GPMC
 * disagrees, and GPMC is the specification.
 */
function GpoHalves({ gpo }: { gpo: Gpo }) {
  const { t } = useI18n()

  const tone = (registered: boolean, enabled: boolean) =>
    !enabled ? 'warn' : registered ? 'ok' : 'muted'

  const title = (registered: boolean, enabled: boolean) =>
    !enabled
      ? t('gpo.halfOff')
      : registered
        ? t('gpo.halfRegistered')
        : t('gpo.halfNothing')

  return (
    <div className="badge-row">
      <span title={title(Boolean(gpo.machine_extensions), gpo.machine_enabled)}>
        <Badge tone={tone(Boolean(gpo.machine_extensions), gpo.machine_enabled)}>
          {t('gpo.machine')}
          {!gpo.machine_enabled && ` (${t('gpo.off')})`}
        </Badge>
      </span>
      <span title={title(Boolean(gpo.user_extensions), gpo.user_enabled)}>
        <Badge tone={tone(Boolean(gpo.user_extensions), gpo.user_enabled)}>
          {t('gpo.user')}
          {!gpo.user_enabled && ` (${t('gpo.off')})`}
        </Badge>
      </span>
    </div>
  )
}

function NewGpoDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useI18n()
  const [name, setName] = useState('')
  const [error, setError] = useState<unknown>(null)

  const create = useMutation({
    mutationFn: () => api.createGpo(name.trim()),
    onSuccess: onDone,
    onError: setError,
  })

  return (
    <Modal
      title={t('gpo.newGpo')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button" onClick={onClose}>
            {t('action.cancel')}
          </button>
          <button
            type="button"
            className="button button--primary"
            disabled={!name.trim() || create.isPending}
            onClick={() => create.mutate()}
          >
            {t('action.create')}
          </button>
        </>
      }
    >
      <ErrorMessage error={error} />
      <label className="field">
        <span className="field__label">{t('gpo.name')}</span>
        <input value={name} onChange={(event) => setName(event.target.value)} autoFocus />
        <span className="field__hint">{t('gpo.newHint')}</span>
      </label>
    </Modal>
  )
}

