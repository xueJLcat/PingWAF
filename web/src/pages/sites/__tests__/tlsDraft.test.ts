import { describe, expect, it } from 'vitest'
import { editTls, mergeTlsDraft, protocolFields, tlsChanges, tlsFields, type TlsDraft } from '../tlsDraft'

const server: TlsDraft = { min_tls_version: '1.2', max_tls_version: null, pq_mode: 'prefer', hsts_enabled: true,
  hsts_max_age: 100, always_use_https: false, http1_enabled: true, http2_enabled: true }

describe('SSL card edits', () => {
  it('adopts refreshed HSTS and submits only the changed protocol', () => {
    const edits = editTls({}, server, 'http2_enabled', false)
    const latest = { ...server, hsts_max_age: 200 }
    expect(mergeTlsDraft(latest, edits)).toMatchObject({ hsts_max_age: 200, http2_enabled: false })
    expect(tlsChanges(latest, edits, protocolFields).payload).toEqual({
      http2_enabled: false, expected_fields: { http2_enabled: true },
    })
    expect(tlsChanges(latest, edits, tlsFields).dirty).toBe(false)
  })

  it('keeps the original baseline on repeated edits and detects a concurrent change', () => {
    let edits = editTls({}, server, 'hsts_max_age', 300)
    const latest = { ...server, hsts_max_age: 200 }
    edits = editTls(edits, latest, 'hsts_max_age', 400)
    expect(tlsChanges(latest, edits, tlsFields)).toMatchObject({ dirty: true, conflicts: ['hsts_max_age'],
      payload: { hsts_max_age: 400, expected_fields: { hsts_max_age: 100 } } })
    expect(tlsChanges(latest, editTls(edits, latest, 'hsts_max_age', 200), tlsFields).dirty).toBe(false)
  })

  it('checks the key exchange policy independently from HTTP protocol changes', () => {
    const edits = editTls({}, server, 'pq_mode', 'off')
    expect(tlsChanges(server, edits, tlsFields).payload).toEqual({ pq_mode: 'off', expected_fields: { pq_mode: 'prefer' } })
    expect(tlsChanges(server, edits, protocolFields).dirty).toBe(false)
    expect(tlsChanges({ ...server, pq_mode: 'require' }, edits, tlsFields).conflicts).toEqual(['pq_mode'])
  })
})
