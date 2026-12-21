// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { ApiError, apiClient } from '@/api/client'
import { useAuthStore } from '@/stores/authStore'
import { ProtectionReportsPage } from '../ProtectionReportsPage'

vi.mock('react-i18next', async original => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({
    i18n: { resolvedLanguage: 'en' },
    t: (key: string, args?: { address?: string; format?: string }) =>
      key + (args?.address || args?.format || ''),
  }),
}))
vi.mock('recharts', async original => ({
  ...await original<typeof import('recharts')>(),
  ResponsiveContainer: () => null,
}))

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

let client: QueryClient
let root: ReturnType<typeof createRoot>
const site = (id: string) => ({ id, domain: id + '.example.test', ingress_protocol: 'https', ingress_port: 443 })
const options = ['report-site-options', 'user', 1]
const jobs = ['report-jobs', 'user']
const job = {
  status: 'ready', timezone: 'UTC', created_at: '2026-01-01T01:00:00Z',
  from: '2026-01-01T00:00:00Z', to: '2026-01-01T01:00:00Z', error: null,
}
const live = {
  generated_at: new Date().toISOString(),
  nodes: [{ id: 'n1', name: 'edge', online: true, heartbeat: null }],
  metrics: [{ site: 'a', domain: 'a.example.test', bucket: '1', local_time: '2026-01-01T01:00:00',
    requests: 9, blocked: 0, challenged: null, covered: false }],
}

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  root = createRoot(document.body.appendChild(document.createElement('div')))
  client.setQueryData(options, { items: [site('a')], total: 1 })
  client.setQueryData(jobs, [])
  vi.spyOn(apiClient, 'get').mockResolvedValue([])
  vi.spyOn(apiClient, 'post').mockResolvedValue('job')
  vi.spyOn(apiClient, 'delete').mockResolvedValue(undefined)
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  document.body.replaceChildren()
  useAuthStore.setState({ user: null })
  vi.restoreAllMocks()
})

async function render(live = false, role = 'admin') {
  useAuthStore.setState({ user: {
    id: 'user', email: 'user@example.test', name: null, role, auth_source: 'local',
    break_glass: false, must_change_password: false, disabled: false, created_at: '', updated_at: '',
  } })
  await act(async () => root.render(<QueryClientProvider client={client}>
    <MemoryRouter><ProtectionReportsPage live={live} /></MemoryRouter>
  </QueryClientProvider>))
  await settle()
}

async function settle() {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)) })
}
function button(name: string) {
  const result = [...document.querySelectorAll('button')].find(el => (el.getAttribute('aria-label') || el.textContent) === name)
  if (!result) throw new Error('Missing button: ' + name)
  return result
}

it('can remove a stale selection from another page without adding the new first site', async () => {
  client.setQueryData(options, { items: [site('a')], total: 41 })
  client.setQueryData(['report-site-options', 'user', 2], { items: [site('b')], total: 41 })
  await render()
  act(() => button('pagination.next').click())
  expect(document.querySelector<HTMLInputElement>('input[type=checkbox]')!.checked).toBe(false)
  act(() => button('pages.reports.removeSitehttps://a.example.test:443').click())
  expect(button('pages.reports.create').disabled).toBe(true)
  act(() => document.querySelector<HTMLInputElement>('input[type=checkbox]')!.click())
  await act(async () => button('pages.reports.create').click())
  expect(apiClient.post).toHaveBeenCalledWith('/reports', expect.objectContaining({ sites: ['b'] }))
})

it('keeps historical downloads when the viewer has no sites and hides deletion', async () => {
  client.setQueryData(options, { items: [], total: 0 })
  client.setQueryData(jobs, [{ ...job, id: 'previous' }])
  await render(false, 'viewer')
  expect(button('pages.reports.downloadPDF · previous')).toBeTruthy()
  expect(document.querySelector('summary')).toBeNull()
  expect(document.querySelector('[aria-label^="pages.reports.delete"]')).toBeNull()
})

it('identifies the exact job before deleting reports with identical time ranges', async () => {
  client.setQueryData(jobs, [{ ...job, id: 'first' }, { ...job, id: 'second' }])
  await render()
  act(() => button('pages.reports.delete · second').click())
  expect(document.querySelector('[role="dialog"]')?.textContent).toContain('second')
  await act(async () => button('pages.reports.delete').click())
  expect(apiClient.delete).toHaveBeenCalledWith('/reports/second')
})

it('retains zero and missing counts in an offline snapshot but discards it on denial', async () => {
  vi.mocked(apiClient.post).mockResolvedValueOnce(live)
  await render(true)
  const counts = () => [...document.querySelectorAll('dl dd')].map(node => node.textContent)
  expect(counts()).toEqual(['9', '0', 'pages.reports.missing'])
  vi.mocked(apiClient.post).mockResolvedValueOnce({
    ...live, metrics: [], nodes: live.nodes.map(node => ({ ...node, online: false })),
  })
  const refetch = async () => {
    await act(async () => { await client.refetchQueries({ queryKey: ['report-screen'] }) })
    await settle()
  }
  await refetch()
  expect(document.body.textContent).toContain('pages.reports.snapshot')
  expect(counts()).toEqual(['9', '0', 'pages.reports.missing'])
  vi.mocked(apiClient.post).mockRejectedValueOnce(new ApiError('Denied', 403))
  await refetch()
  expect(counts()).toEqual([])
  vi.mocked(apiClient.post).mockResolvedValueOnce({ ...live, metrics: [], nodes: [] })
  await act(async () => button('common.retry').click())
  await settle()
  expect(document.body.textContent).toContain('pages.reports.noMetrics')
  expect(document.body.textContent).toContain('pages.reports.noNodes')
})
