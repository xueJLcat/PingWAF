// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { apiClient, ApiError } from '@/api/client'
import { agentsApi, isAgentEndpoint } from '@/api/agents'
import { keyKeys } from '@/api/keys'
import type { AgentEnrollResponse } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { AgentsPage } from '../AgentsPage'

vi.mock('react-i18next', async original => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))
vi.mock('@/components/ui/Toast', () => ({
  useToast: () => ({ success: vi.fn(), error: vi.fn() }),
}))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const pack = {
  version: '0.33.39-pwlocal.147.nodepkg', platform: 'linux-amd64',
  sha256: 'a'.repeat(64), origin: 'https://console.example.test:9443',
}
const response: AgentEnrollResponse = {
  key_id: 'fixture-id', token: crypto.randomUUID(),
  server_url: 'https://[2001:db8::1]:19091', install_command: 'installation fixture',
  agent_package: pack, certificate_source: 'uploaded', certificate_sans: [],
  certificate_warning: 'Check loopback binding',
}
const clipboard = vi.fn<(value: string) => Promise<void>>()
let client: QueryClient
let root: ReturnType<typeof createRoot>

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  root = createRoot(document.body.appendChild(document.createElement('div')))
  vi.spyOn(apiClient, 'get').mockResolvedValue({ page: 1, page_size: 50, items: [], total: 0, grpc_tls: true })
  vi.spyOn(apiClient, 'post').mockResolvedValue(response)
  clipboard.mockReset().mockResolvedValue(undefined)
  Object.defineProperty(navigator, 'clipboard', { value: { writeText: clipboard }, configurable: true })
})

afterEach(() => {
  act(() => root.unmount())
  client.clear()
  document.body.replaceChildren()
  useAuthStore.setState({ user: null })
  Reflect.deleteProperty(navigator, 'clipboard')
  vi.restoreAllMocks()
})

function button(label: string) {
  const item = [...document.querySelectorAll('button')].find(el => el.textContent === label)
  if (!item) throw new Error('Missing button ' + label)
  return item
}
async function click(label: string) {
  await act(async () => button('pages.agents.' + label).click())
}
function field(index: number) {
  return document.querySelectorAll<HTMLInputElement>('[role="dialog"] input')[index]!
}
function fill(index: number, text: string) {
  const input = field(index)
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, text)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}
async function renderPage(role = 'admin') {
  useAuthStore.setState({ user: {
    id: 'user', email: 'admin@example.test', name: null, role, auth_source: 'local',
    break_glass: false, must_change_password: false, disabled: false,
    created_at: '', updated_at: '',
  } })
  await act(async () => root.render(<QueryClientProvider client={client}>
    <MemoryRouter><AgentsPage /></MemoryRouter>
  </QueryClientProvider>))
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)) })
}

it('does not offer enrollment to a read-only account', async () => {
  await renderPage('viewer')
  expect(document.body.textContent).not.toContain('pages.agents.addNode')
  expect(apiClient.post).not.toHaveBeenCalled()
})

it('submits once, shows the package and gRPC endpoint, and copies command and key independently', async () => {
  await renderPage()
  client.setQueryData(keyKeys.list(), [])
  await click('addNode')
  fill(0, '  ' + '名'.repeat(100) + '  ')
  fill(1, '  ')
  let resolve!: (value: AgentEnrollResponse) => void
  vi.mocked(apiClient.post).mockReturnValueOnce(new Promise(done => { resolve = done }))
  const submit = button('pages.agents.generateCommand')
  act(() => { submit.click(); submit.click() })
  expect(apiClient.post).toHaveBeenCalledExactlyOnceWith('/agents/enroll', {
    name: '名'.repeat(100), server_url: undefined,
  })
  expect(button('common.cancel').disabled).toBe(true)
  await act(async () => resolve(response))
  act(() => { document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })) })
  for (const text of [...Object.values(pack), response.server_url, response.certificate_warning!]) {
    expect(document.body.textContent?.includes(text)).toBe(true)
  }
  expect(document.body.innerHTML.includes(response.token)).toBe(false)
  expect(document.querySelector('pre')?.textContent === response.install_command).toBe(true)
  expect(client.getQueryState(keyKeys.list())?.isInvalidated).toBe(true)
  await click('copyCommand')
  expect(clipboard.mock.calls[0]?.[0] === response.install_command).toBe(true)
  clipboard.mockRejectedValueOnce(new Error('permission denied'))
  await click('copyKey')
  expect(document.body.textContent?.includes('pages.agents.keyCopyFailed')).toBe(true)
  await click('copyKey')
  expect(clipboard.mock.calls[2]?.[0] === response.token).toBe(true)
  expect(document.body.innerHTML.includes(response.token)).toBe(false)
  expect(document.querySelector('[role="dialog"] a')?.getAttribute('href')).toBe('/api-keys')
  await click('done')
  await click('addNode')
  expect(field(0).value).toBe('')
  expect(document.querySelector('pre')).toBeNull()
  expect(client.getMutationCache().getAll()).toHaveLength(0)
})

it('blocks malformed input before issuance and supports correction after a rejected request', async () => {
  await renderPage()
  await click('addNode')
  fill(0, '名'.repeat(101))
  expect(field(0).getAttribute('aria-invalid')).toBe('true')
  fill(0, 'test')
  for (const value of ['https://[:::]', 'https://node:0', 'https://node:65536',
    'https://user@node', 'https://node/path', 'https://node?x', 'https://node;']) {
    fill(1, value)
    expect(button('pages.agents.generateCommand').disabled).toBe(true)
  }
  expect(apiClient.post).not.toHaveBeenCalled()
  vi.mocked(apiClient.post).mockRejectedValueOnce(new ApiError('invalid endpoint', 400))
  fill(1, 'https://node')
  await click('generateCommand')
  expect(document.querySelector('[role="alert"]')?.textContent).toBe('invalid endpoint')
  fill(1, '  ' + response.server_url + ' ')
  await click('generateCommand')
  expect(apiClient.post).toHaveBeenLastCalledWith('/agents/enroll', { name: 'test', server_url: response.server_url })
  expect(isAgentEndpoint('http://127.0.0.1:9090')).toBe(true)
})

it('distinguishes a missing server package from an ambiguous proxy failure', async () => {
  await renderPage()
  await click('addNode')
  vi.mocked(apiClient.post).mockRejectedValueOnce(new ApiError('missing', 503, 'agent.package_unavailable'))
  await click('generateCommand')
  expect(document.querySelector('[role="alert"]')?.textContent).toBe('pages.agents.packageMissing')
  expect(button('pages.agents.generateCommand').disabled).toBe(false)
  vi.mocked(apiClient.post).mockRejectedValueOnce(new ApiError('unavailable', 503))
  await click('generateCommand')
  expect(button('pages.agents.generateCommand').disabled).toBe(true)
})

it('prevents blind retries when the response is missing or invalid', async () => {
  await renderPage()
  await click('addNode')
  vi.mocked(apiClient.post).mockResolvedValueOnce('<html>proxy error</html>')
  await click('generateCommand')
  expect(document.querySelector('[role="alert"]')?.textContent).toContain('pages.agents.enrollUncertain')
  expect(button('pages.agents.generateCommand').disabled).toBe(true)
  expect(document.querySelector('pre')).toBeNull()
  expect(apiClient.post).toHaveBeenCalledOnce()
  for (const bad of [undefined, null, { ...response, certificate_sans: null },
    { ...response, agent_package: { ...pack, sha256: '' } },
    { ...response, agent_package: { ...pack, origin: 'https://example.test/path' } },
    { ...response, install_command: response.token }]) {
    vi.mocked(apiClient.post).mockResolvedValueOnce(bad)
    await expect(agentsApi.enroll()).rejects.toThrow('Invalid node enrollment response')
  }
})

it('keeps the single command flow for earlier control planes', async () => {
  vi.mocked(apiClient.post).mockResolvedValueOnce({ ...response, agent_package: undefined })
  await renderPage()
  await click('addNode')
  await click('generateCommand')
  expect(document.querySelector('pre')?.textContent === response.install_command).toBe(true)
  expect(document.body.textContent?.includes('pages.agents.copyKey')).toBe(false)
  await click('copy')
  expect(clipboard.mock.calls[0]?.[0] === response.install_command).toBe(true)
})
