import type { SslSettings, UpdateSslSettingsRequest } from '@/api/types'

export const tlsFields = ['min_tls_version', 'max_tls_version', 'pq_mode', 'hsts_enabled', 'hsts_max_age', 'always_use_https'] as const
export const protocolFields = ['http1_enabled', 'http2_enabled'] as const
type TlsKey = typeof tlsFields[number] | typeof protocolFields[number]
export type TlsDraft = Pick<SslSettings, TlsKey>
export type TlsEdits = { [K in TlsKey]?: { before: TlsDraft[K]; value: TlsDraft[K] } }

export function editTls<K extends TlsKey>(edits: TlsEdits, server: TlsDraft, key: K, value: TlsDraft[K]): TlsEdits {
  const next = { ...edits }
  if (value === server[key]) delete next[key]
  else {
    const existing = edits[key]
    Object.assign(next, { [key]: { before: existing ? existing.before : server[key], value } })
  }
  return next
}

export function mergeTlsDraft(server: TlsDraft, edits: TlsEdits): TlsDraft {
  const draft = { ...server }
  for (const key of [...tlsFields, ...protocolFields]) {
    if (edits[key]) Object.assign(draft, { [key]: edits[key].value })
  }
  return draft
}

export function tlsChanges(server: TlsDraft, edits: TlsEdits, fields: readonly TlsKey[]) {
  const payload: UpdateSslSettingsRequest = {}
  const expected: Partial<TlsDraft> = {}
  const conflicts: TlsKey[] = []
  for (const key of fields) {
    const edit = edits[key]
    if (!edit || edit.value === server[key]) continue
    Object.assign(payload, { [key]: edit.value })
    Object.assign(expected, { [key]: edit.before })
    if (edit.before !== server[key]) conflicts.push(key)
  }
  const dirty = Object.keys(expected).length > 0
  if (dirty) payload.expected_fields = expected
  return { payload, dirty, conflicts }
}
