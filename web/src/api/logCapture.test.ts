import { afterEach, describe, expect, it, vi } from 'vitest'
import { logsApi, readAccessLogPage, readEventCapture } from './logs'
import type { AccessLogSummary, Page, SecurityEvent } from './types'

const event: SecurityEvent = {
  request_id: 'request', site_id: 'site-a', agent_id: 'agent-a', method: 'POST',
  host: 'a.example', path: '/submit', client_ip: '127.0.0.1',
  id: 10, timestamp: '2026-01-01T00:00:00Z', created_at: '2026-01-01T00:00:00Z',
  rule_id: null, rule_name: null, action: 'log', score: null, country_code: null,
  event_type: null, waf_details: null, user_agent: null, user_identity: null,
}
const summary: AccessLogSummary = {
  ...event, id: 15, query_string: null, status_code: 200, response_size: null,
  upstream_addr: null, upstream_latency_ms: null, total_latency_ms: null,
  cache_status: null, referer: null, tls_version: null, request_body_size: null,
  request_body_truncated: null, scheme: null, protocol: null, response_body_size: null,
  response_body_truncated: null,
}
const page = (items: AccessLogSummary[]): Page<AccessLogSummary> => ({
  items, total: items.length, page: 1, page_size: 2,
})
afterEach(() => vi.restoreAllMocks())

describe('security event capture', () => {
  it('resolves a unique site and node match to the full row ID', async () => {
    const list = vi.spyOn(logsApi, 'accessLogs').mockResolvedValue(page([summary]))
    const log = { ...summary, request_body: 'captured', response_body: null }
    vi.spyOn(logsApi, 'accessLogDetail').mockResolvedValue(log)
    expect(await readEventCapture(event, 'begin', 'end')).toEqual({ status: 'found', log })
    expect(list).toHaveBeenCalledWith({
      site_id: 'site-a', agent_id: 'agent-a', request_id: 'request', page_size: 2, from: 'begin', to: 'end',
    })
  })
  it('never opens another capture for a duplicate, missing or inconsistent match', async () => {
    const list = vi.spyOn(logsApi, 'accessLogs')
    const detail = vi.spyOn(logsApi, 'accessLogDetail')
    list.mockResolvedValueOnce(page([summary, { ...summary, id: 16 }]))
    expect(await readEventCapture(event)).toEqual({ status: 'ambiguous' })
    list.mockResolvedValueOnce(page([{ ...summary, agent_id: 'different' }]))
    expect(await readEventCapture(event)).toEqual({ status: 'missing' })
    list.mockResolvedValueOnce(page([]))
    expect(await readEventCapture({ ...event, site_id: null })).toEqual({ status: 'missing' })
    expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ unassigned: true }))
    expect(await readEventCapture({ ...event, request_id: null })).toEqual({ status: 'missing' })
    expect(detail).not.toHaveBeenCalled()
  })
})

describe('access log export', () => {
  it('retrieves only captured IDs, in the displayed order, with bounded concurrency', async () => {
    let pending = 0
    let maximum = 0
    vi.spyOn(logsApi, 'accessLogDetail').mockImplementation(async id => {
      maximum = Math.max(maximum, ++pending)
      await new Promise(resolve => setTimeout(resolve, id % 3))
      pending--
      return { ...summary, id, request_body: id % 2 ? null : 'captured', request_body_truncated: true }
    })
    const ids = [8, 2, 9, 1, 5, 4]
    const rows = await readAccessLogPage(ids)
    expect(rows.map(row => row.id)).toEqual(ids)
    expect(rows[0].request_body).toBe('captured')
    expect(rows[2].request_body).toBeNull()
    expect(maximum).toBe(4)
  })
  it('rejects the whole export if any captured ID has expired', async () => {
    vi.spyOn(logsApi, 'accessLogDetail').mockImplementation(async id => {
      if (id === 2) throw new Error('expired')
      return { ...summary, id }
    })
    await expect(readAccessLogPage([1, 2, 3])).rejects.toThrow('expired')
  })
})
