// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { analyticsApi } from '@/api/analytics'
import { sitesApi, siteKeys } from '@/api/sites'
import { staticApi } from '@/api/staticSites'
import type { Site, User } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { SitesListPage } from '../SitesListPage'

vi.mock('@/components/ui/Toast', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))
vi.mock('react-i18next', async (original) => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string, values?: Record<string, unknown>) =>
    key === 'staticSites.deletionCounts' ? JSON.stringify(values) : key }),
}))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const rows = [null, { kind: 'zip', digest: 'v1' }, { kind: 'static', directory_id: 'docs', digest: 'v2' }]
  .map((site_handler, index) => ({
    site_handler, id: 'site-' + index, name: 'Site ' + index, domain: 'shared.test',
    ingress_protocol: 'http', ingress_port: 81 + index, status: 'paused',
  })) as Site[]
const impact = (token: string) => ({
  token, versions: 2, drafts: 3,
  targets: [{ node_id: 'node-A', name: 'Edge', state: 'pending', entries: [{ protocol: 'http', port: 82 }] }],
})
let client: QueryClient
let root: ReturnType<typeof createRoot>

async function flush(action: () => unknown = () => {}) {
  await act(async () => {
    await action()
    await new Promise(resolve => setTimeout(resolve, 0))
  })
}
const dialog = () => document.querySelector<HTMLElement>('[role="dialog"]')!
const button = (key: string, parent: ParentNode = document) =>
  [...parent.querySelectorAll('button')].find(b => b.textContent === key)!
const confirm = () => button('common.delete', dialog())
const single = (index: number) => document.querySelectorAll<HTMLButtonElement>('li button[aria-label="common.delete"]')[index]

beforeEach(async () => {
  useAuthStore.setState({ user: { id: 'admin', role: 'admin' } as User })
  root = createRoot(document.body.appendChild(document.createElement('div')))
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  vi.spyOn(sitesApi, 'inventory').mockResolvedValue({ items: rows, total: rows.length })
  vi.spyOn(analyticsApi, 'sitesOverview').mockResolvedValue({ sites: [] })
  vi.spyOn(sitesApi, 'delete').mockResolvedValue(undefined)
  vi.spyOn(staticApi, 'deletion').mockImplementation(async id => impact(id))
  vi.spyOn(staticApi, 'deleteSite').mockResolvedValue({ operation_id: 'op' })
  await flush(() => root.render(
    <QueryClientProvider client={client}><MemoryRouter><SitesListPage /></MemoryRouter></QueryClientProvider>,
  ))
  await flush()
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  useAuthStore.setState({ user: null })
  document.body.replaceChildren()
  vi.restoreAllMocks()
})

it('keeps ordinary deletion independent of the static preview API', async () => {
  await flush(() => single(0).click())
  await flush(() => confirm().click())
  expect(sitesApi.delete).toHaveBeenCalledExactlyOnceWith('site-0')
  expect(staticApi.deletion).not.toHaveBeenCalled()
  expect(staticApi.deleteSite).not.toHaveBeenCalled()
})

it('does not accept an earlier dialog response and requires another review after a conflict', async () => {
  let finish!: (value: ReturnType<typeof impact>) => void
  vi.mocked(staticApi.deletion).mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    .mockResolvedValueOnce(impact('reviewed')).mockResolvedValueOnce(impact('updated'))
  vi.mocked(staticApi.deleteSite).mockRejectedValueOnce(new Error('impact changed'))
  await flush(() => single(1).click())
  expect(confirm().disabled).toBe(true)
  await flush(() => button('common.cancel', dialog()).click())
  await flush(() => single(2).click())
  await flush(() => finish(impact('obsolete')))
  expect(dialog().textContent).toContain('node-A')
  expect(dialog().textContent).toContain('"drafts":3')
  await flush(() => confirm().click())
  await flush()
  expect(staticApi.deleteSite).toHaveBeenCalledExactlyOnceWith('site-2', 'reviewed')
  expect(confirm().disabled).toBe(true)
  await flush(() => button('common.retry', dialog()).click())
  await flush()
  expect(staticApi.deleteSite).toHaveBeenCalledTimes(1)
  await flush(() => confirm().click())
  expect(staticApi.deleteSite).toHaveBeenLastCalledWith('site-2', 'updated')
  expect(sitesApi.delete).not.toHaveBeenCalled()
})

async function openBatch() {
  await flush(() => document.querySelector<HTMLInputElement>('input[aria-label="common.batch.selectAll"]')!.click())
  await flush(() => button('common.delete').click())
  await flush()
}

it('blocks the entire batch if any static site lacks a valid preview', async () => {
  vi.mocked(staticApi.deletion).mockResolvedValueOnce(impact('first')).mockResolvedValueOnce(impact(''))
  await openBatch()
  expect(dialog().querySelector('[role="alert"]')).not.toBeNull()
  expect(confirm().disabled).toBe(true)
  await flush(() => confirm().click())
  expect(staticApi.deleteSite).not.toHaveBeenCalled()
  expect(sitesApi.delete).not.toHaveBeenCalled()
})

it('holds a mixed batch fixed across an inventory refresh and invalidates other site views', async () => {
  const keys = [
    ['static-sites', 'list'], ['static-versions', 'site-1'], ['static-operations', 'list', 1],
    ['static-drafts-list'], ['maintenance-targets', 'admin', 'sites', {}],
  ]
  for (const key of keys) client.setQueryData(key, [])
  await openBatch()
  await flush(() => client.setQueryData(siteKeys.list({}), { items: [rows[0]], total: 1 }))
  expect(dialog().textContent).toContain('shared.test:83')
  await flush(() => confirm().click())
  await flush()
  expect(sitesApi.delete).toHaveBeenCalledExactlyOnceWith('site-0')
  expect(vi.mocked(staticApi.deleteSite).mock.calls).toEqual([['site-1', 'site-1'], ['site-2', 'site-2']])
  for (const key of keys) expect(client.getQueryState(key)?.isInvalidated).toBe(true)
})
