/**
 * Creating a DNS zone.
 *
 * The server writes the zone together with its SOA and NS records, so it
 * answers as soon as the DNS server has loaded it. What is asked here is only
 * what the server cannot know: the name, and how far the zone replicates.
 */

import { useMutation } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../../api/endpoints'
import type { DnsZone } from '../../api/types'
import { ErrorMessage, Field, Modal } from '../../components/primitives'
import { useI18n } from '../../i18n'
import { zoneNameFor, type ZoneKind } from './zoneName'

interface ZoneDialogProps {
  onClose: () => void
  onDone: (zone: DnsZone) => void
}

export function ZoneDialog({ onClose, onDone }: ZoneDialogProps) {
  const { t } = useI18n()

  const [kind, setKind] = useState<ZoneKind>('forward')
  const [text, setText] = useState('')
  const [partition, setPartition] = useState<'domain' | 'forest'>('domain')

  const name = zoneNameFor(kind, text)

  const create = useMutation({
    mutationFn: () => api.createDnsZone(name!, partition),
    onSuccess: (created) =>
      onDone({
        dn: created.dn,
        name: created.name,
        partition: created.partition,
        reverse: kind === 'reverse',
        guid: null,
        when_changed: null,
      }),
  })

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (name) create.mutate()
  }

  return (
    <Modal
      title={t('dns.newZoneTitle')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button" onClick={onClose}>
            {t('action.cancel')}
          </button>
          <button
            type="submit"
            form="dns-zone"
            className="button button--primary"
            disabled={!name || create.isPending}
          >
            {t('action.create')}
          </button>
        </>
      }
    >
      <form id="dns-zone" className="form" onSubmit={submit}>
        <ErrorMessage error={create.error} />

        <Field label={t('dns.zoneKind')}>
          <select
            value={kind}
            onChange={(event) => {
              setKind(event.target.value as ZoneKind)
              setText('')
            }}
          >
            <option value="forward">{t('dns.zoneForward')}</option>
            <option value="reverse">{t('dns.zoneReverse')}</option>
          </select>
        </Field>

        {kind === 'forward' ? (
          <Field label={t('dns.zoneName')} hint={t('dns.zoneNameHint')}>
            <input
              autoFocus
              value={text}
              placeholder="example.lan"
              onChange={(event) => setText(event.target.value)}
            />
          </Field>
        ) : (
          <Field
            label={t('dns.zoneNetwork')}
            hint={name ? t('dns.zoneResult', { name }) : t('dns.zoneNetworkHint')}
          >
            <input
              autoFocus
              value={text}
              placeholder="192.168.200.0/24"
              onChange={(event) => setText(event.target.value)}
            />
          </Field>
        )}

        <Field label={t('dns.zonePartition')}>
          <select
            value={partition}
            onChange={(event) => setPartition(event.target.value as 'domain' | 'forest')}
          >
            <option value="domain">{t('dns.zonePartitionDomain')}</option>
            <option value="forest">{t('dns.zonePartitionForest')}</option>
          </select>
        </Field>
      </form>
    </Modal>
  )
}
