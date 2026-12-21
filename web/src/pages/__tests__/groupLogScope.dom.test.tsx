// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { ipGroupKeys, ipGroupsApi } from '@/api/ipGroups'
import { logsApi } from '@/api/logs'
import { sitesApi } from '@/api/sites'
import type { IpGroupResponse, Site, User } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { GroupDialog } from '../IpGroupsPage'
import { LogsPage } from '../LogsPage'

const success = vi.hoisted(() => vi.fn())
vi.mock('@/components/ui/Toast', () => ({ useToast: () => ({ success, error: vi.fn() }) }))
vi.mock('react-i18next', async (original) => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string, values?: Record<string, unknown>) =>
    key === 'pages.logs.purgeScope' ? values?.scope :
      key === 'pages.logs.purgeAllResult' ? JSON.stringify(values) : key }),
}))

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
const root = createRoot(document.body.appendChild(document.createElement('div')))
const sites = [81, 82].map((port) => ({
  id: '00000000-0000-4000-8000-0000000000' + port,
  domain: 'shared.test', ingress_protocol: 'http', ingress_port: port,
})) as Site[]
const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })

afterEach(() => {
  act(() => root.render(null))
  client.clear()
  useAuthStore.setState({ user: null })
  success.mockClear()
  vi.restoreAllMocks()
})

function button(label: string, parent: ParentNode = document) {
  return Array.from(parent.querySelectorAll('button')).find(item => item.textContent === label)!
}

it('submits only the selected port when restricting a global IP group', async () => {
  const group = {
    id: 'group', name: 'Group', is_global: true, enabled: true, action: 'block',
    ip_ranges: ['192.0.2.1'],
  } as IpGroupResponse
  const update = vi.spyOn(ipGroupsApi, 'update').mockResolvedValue(group)
  vi.spyOn(ipGroupsApi, 'listSites').mockResolvedValue([])
  client.setQueryData(ipGroupKeys.sites(group.id), [])
  await act(async () => root.render(
    <QueryClientProvider client={client}>
      <GroupDialog initial={group} sites={sites} onClose={vi.fn()} onSaved={vi.fn()} />
    </QueryClientProvider>,
  ))
  const checkbox = (name: string) => Array.from(document.querySelectorAll('label'))
    .find(label => label.textContent === name)!.querySelector('input')!
  await act(async () => checkbox('pages.ipGroups.fieldGlobal').click())
  await act(async () => checkbox('http://shared.test:82').click())
  expect(checkbox('http://shared.test:81').checked).toBe(false)
  await act(async () => button('common.save').click())
  expect(update).toHaveBeenCalledExactlyOnceWith('group', { is_global: false, site_ids: [sites[1].id] })
})

async function logs(url: string, role = 'admin') {
  useAuthStore.setState({ user: { id: 'user', role } as User })
  const result = {
    deleted_security_events: 1, deleted_access_logs: 2, deleted_control_plane_logs: 3, cutoff: '',
  }
  const purge = vi.spyOn(logsApi, 'purge').mockResolvedValue(result)
  vi.spyOn(logsApi, 'securityEvents').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 50 })
  vi.spyOn(sitesApi, 'inventory').mockResolvedValue({ items: sites, total: sites.length })
  await act(async () => root.render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}><LogsPage /></MemoryRouter>
    </QueryClientProvider>,
  ))
  await act(async () => {
    await vi.waitFor(() => expect(document.body.textContent).toContain('http://shared.test:82'))
  })
  return purge
}

it.each(['/?site_id=none', '/?q=site:none'])('never broadens unassigned scope at %s', async url => {
  const purge = await logs(url)
  expect(button('pages.logs.purge').disabled).toBe(true)
  expect(document.body.textContent).toContain('pages.logs.purgeUnassignedHint')
  await act(async () => button('pages.logs.purge').click())
  expect(document.querySelector('[role="dialog"]')).toBeNull()
  expect(purge).not.toHaveBeenCalled()
})

it('keeps a search-only site filter and shows its full address in confirmation', async () => {
  const purge = await logs('/?q=site:' + sites[1].id)
  await act(async () => button('pages.logs.purge').click())
  const dialog = document.querySelector('[role="dialog"]')!
  expect(dialog.textContent).toContain('http://shared.test:82')
  expect(dialog.textContent).toContain('pages.logs.purgeSiteDescription')
  expect(purge).not.toHaveBeenCalled()
  await act(async () => button('pages.logs.purge', dialog).click())
  expect(purge).toHaveBeenCalledExactlyOnceWith({ site_id: sites[1].id, older_than_days: 30 })
})

it('announces the global scope and includes control plane logs in the result', async () => {
  const purge = await logs('/')
  await act(async () => button('pages.logs.purge').click())
  const dialog = document.querySelector('[role="dialog"]')!
  expect(dialog.textContent).toContain('pages.logs.purgeAllDescription')
  await act(async () => button('pages.logs.purge', dialog).click())
  expect(purge).toHaveBeenCalledExactlyOnceWith({ older_than_days: 30 })
  expect(success).toHaveBeenCalledWith('pages.logs.purgeDone', JSON.stringify({ events: '1', logs: '2', control: '3' }))
})

it('does not offer purge to read-only users', async () => {
  const purge = await logs('/', 'viewer')
  expect(button('pages.logs.purge')).toBeUndefined()
  expect(purge).not.toHaveBeenCalled()
})
