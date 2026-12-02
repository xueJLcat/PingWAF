import { describe, expect, it, vi } from 'vitest'
import { decodeText, encodeText } from './fileText'
import { initialForm, formRequest } from './siteForm'
import { apiClient } from '@/api/client'
import { staticApi, type Workspace } from '@/api/staticSites'

describe('static site file editor', () => {
  it('preserves UTF-8 BOM and CRLF on a text edit', async () => {
    const source = await decodeText(new Blob(['\uFEFFfirst\r\nsecond\r\n']))
    expect(source?.value).toBe('first\nsecond\n')
    const saved = await encodeText('first\nchanged\n', source!).arrayBuffer()
    expect(new Uint8Array(saved)).toEqual(new TextEncoder().encode('\uFEFFfirst\r\nchanged\r\n'))
  })
  it('keeps empty files writable and binary or mixed-ending files byte-only', async () => {
    expect((await decodeText(new Blob([])))?.value).toBe('')
    for (const raw of [new Uint8Array([0xff]), new Uint8Array([0]), 'one\r\ntwo\n']) {
      expect(await decodeText(new Blob([raw]))).toBe(null)
    }
  })
  it('keeps certificate, aliases, additional entrances, frozen status and explicit node assignments when resuming', () => {
    const seed = {
      name: 'docs',
      domain: 'docs.test',
      alternate_domains: ['a.test', 'b.test'],
      ingress_protocol: 'http' as const,
      ingress_port: 8111,
      additional_ingresses: ['https:443'],
      ingress_agent_ids: ['selected'],
      certificate_id: 'cert',
      status: 'paused',
    }
    expect(formRequest(initialForm(seed))).toEqual(seed)
  })
  it('uploads a large binary in bounded chunks and uses the same base revision throughout', async () => {
    const w = { id: '123', revision: 9 } as Workspace
    const post = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({ id: 'transfer', offset: 0 })
      .mockResolvedValueOnce(w)
    const put = vi
      .spyOn(apiClient, 'put')
      .mockResolvedValueOnce({ offset: 96 * 1024 })
      .mockResolvedValueOnce({ offset: 96 * 1024 + 1 })
    try {
      expect(
        await staticApi.write(w, 'asset.bin', 'replace', new Blob([new Uint8Array(96 * 1024 + 1)])),
      ).toBe(w)
      expect(
        put.mock.calls.map((call) => [(call[1] as Blob).size, (call[2]!.query as { offset: number }).offset]),
      ).toEqual([
        [96 * 1024, 0],
        [1, 96 * 1024],
      ])
      expect(post.mock.calls[0][1]).toMatchObject({ path: 'asset.bin', mode: 'replace' })
      expect(
        put.mock.calls.every((call) => (call[2]!.headers as Record<string, string>)['If-Match'] === '"9"'),
      ).toBe(true)
    } finally {
      vi.restoreAllMocks()
    }
  })
})
