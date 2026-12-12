// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { agentsApi } from '@/api/agents'
import { ApiError } from '@/api/client'
import type { Agent } from '@/api/types'
import { AgentSitesDialog } from './AgentSitesDialog'

vi.mock('react-i18next', async (original) => ({
  ...(await original<typeof import('react-i18next')>()),
  useTranslation: () => ({ t: (key: string) => key }),
}))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const agent = {
  id: 'node', hostname: 'node', site_scope: 'selected', site_id: null,
  site_ids: ['old', 'hidden', 'latent'], tags: ['blue'],
} as Agent
type Option = Awaited<ReturnType<typeof agentsApi.scopeOptions>>[number]
function site(id: string, port: number, overrides: Partial<Option> = {}): Option {
  return {
    id, name: id, domain: 'shared.test', status: 'active', target_tags: [],
    ingress_protocol: 'http', ingress_port: port, has_issuer: false,
    assigned: agent.site_ids.includes(id), ...overrides,
  }
}
const sites = [
  site('old', 81),
  site('new', 82, { additional_ingresses: ['https:8443'] }),
  site('hidden', 83, { domain: 'other.test' }),
  site('latent', 84, { target_tags: ['red'], assigned: false }),
  site('automatic', 85, { target_tags: ['blue'], assigned: true }),
]
let client: QueryClient
let root: ReturnType<typeof createRoot>
beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  root = createRoot(document.body.appendChild(document.createElement('div')))
  vi.spyOn(agentsApi, 'scopeOptions').mockResolvedValue(sites)
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  document.body.replaceChildren()
  vi.restoreAllMocks()
})

// Let React Query deliver its batched notifications after each request.
async function settle() {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)) })
}
async function openDialog() {
  const saved = vi.fn()
  await act(async () => {
    root.render(<QueryClientProvider client={client}>
      <AgentSitesDialog agent={agent} close={vi.fn()} saved={saved} />
    </QueryClientProvider>)
  })
  await settle()
  return saved
}
function button(key: string) {
  const match = [...document.querySelectorAll('button')].find(b => b.textContent === key)
  if (!match) throw new Error('Missing button ' + key)
  return match
}
function search(text: string) {
  const input = document.querySelector<HTMLInputElement>('input[type="search"]')!
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, text)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}
function choices() {
  return [...document.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')]
}
async function clickAndWait(key: string) {
  await act(async () => { button(key).click() })
  await settle()
}

it('edits only matching manual assignments and saves against the original scope snapshot', async () => {
  const updated = { ...agent, site_ids: ['hidden', 'latent', 'new'] }
  const update = vi.spyOn(agentsApi, 'updateSites').mockResolvedValue(updated)
  const saved = await openDialog()
  expect(button('common.save').disabled).toBe(true)
  search('shared.test')
  expect(choices().map(c => [c.checked, c.disabled])).toEqual([
    [true, false], [false, false], [false, true], [true, true],
  ])
  act(() => button('pages.agents.clearMatches').click())
  search('  HTTPS:8443 ')
  expect(choices()).toHaveLength(1)
  expect(choices()[0]!.closest('label')!.textContent).toContain('http:82, https:8443')
  act(() => button('pages.agents.selectMatches').click())
  search('http:81')
  expect(choices()).toHaveLength(1)
  expect(choices()[0]!.checked).toBe(false)
  const preview = [...document.querySelectorAll('section li')].map(row => row.textContent)
  expect(preview).toEqual(expect.arrayContaining([
    expect.stringMatching(/deployment\.remove.*http:81/),
    expect.stringMatching(/deployment\.add.*https:8443/),
    expect.stringMatching(/deployment\.retain.*other\.test/),
  ]))
  await clickAndWait('common.save')
  expect(update).toHaveBeenCalledWith('node', {
    scope: 'selected', site_ids: updated.site_ids,
    expected: { site_scope: 'selected', site_id: null, site_ids: ['old', 'hidden', 'latent'], tags: ['blue'] },
  })
  expect(saved).toHaveBeenCalledOnce()
  expect(saved.mock.calls[0]![0]).toEqual(updated)
})

it('keeps the draft after a failed save and stops retries on a stale snapshot', async () => {
  const update = vi.spyOn(agentsApi, 'updateSites')
    .mockRejectedValueOnce(new Error('offline'))
    .mockRejectedValueOnce(new ApiError('changed', 409, 'agent.scope_changed'))
  const saved = await openDialog()
  search('https:8443')
  act(() => choices()[0]!.click())
  await clickAndWait('common.save')
  expect(document.querySelector('[role="alert"]')).toBeTruthy()
  expect(choices()[0]!.checked).toBe(true)
  expect(button('common.save').disabled).toBe(false)
  await clickAndWait('common.save')
  expect(update.mock.calls[1]).toEqual(update.mock.calls[0])
  expect(document.querySelector('[role="alert"]')?.textContent).toContain('pages.agents.scopeChanged')
  expect(button('common.save').disabled).toBe(true)
  expect(saved).not.toHaveBeenCalled()
})

it('requires a successful preview before saving a switch to all sites', async () => {
  vi.mocked(agentsApi.scopeOptions).mockRejectedValueOnce(new Error('offline'))
  const update = vi.spyOn(agentsApi, 'updateSites').mockResolvedValue(agent)
  await openDialog()
  act(() => document.querySelector<HTMLInputElement>('input[type="radio"]:not(:checked)')!.click())
  expect(button('common.save').disabled).toBe(true)
  await clickAndWait('common.refresh')
  expect(document.querySelector('[role="alert"]')).toBeNull()
  await clickAndWait('common.save')
  expect(update).toHaveBeenCalledWith('node', expect.objectContaining({ scope: 'all', site_ids: [] }))
})
