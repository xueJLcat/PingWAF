// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import { SyslogSettings } from '../SyslogSettings'

vi.mock('react-i18next', async original => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const view = {
  revision: 1, configured: true, has_key: true,
  ca_info: { sha256: 'stored', expires: '' }, cert_info: null,
  config: {
    enabled: true, name: 'Test', host: 'syslog.example.test', port: 6514, transport: 'tls',
    access: true, security: true, sites: null, facility: 16, severity: null, threshold: 7,
    format: '5424', body: 'json', framing: 'octet', hostname: '', app: 'test', ip_mode: 'mask',
    max_bytes: 8192, server_name: '', trust: 'custom', mtls: true, connect_seconds: 5, write_seconds: 5,
    retry_min: 1, retry_max: 5, retention_hours: 24, queue_mib: 32,
  },
}

let client: QueryClient
let root: ReturnType<typeof createRoot>
beforeEach(async () => {
  client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
  client.setQueryData(['settings', 'syslog'], view)
  client.setQueryData(['settings', 'syslog-status'], { stats: {} })
  vi.spyOn(api, 'get').mockResolvedValue({ stats: {} })
  vi.spyOn(api, 'put').mockResolvedValue(view)
  vi.spyOn(api, 'post').mockResolvedValue({ time: '', peer: '', id: 'test' })
  root = createRoot(document.body.appendChild(document.createElement('div')))
  await act(async () => root.render(<QueryClientProvider client={client}><SyslogSettings /></QueryClientProvider>))
  await click('syslog.edit')
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  document.body.replaceChildren()
  vi.restoreAllMocks()
})

function button(name: string) {
  const found = [...document.querySelectorAll('button')].find(el => (el.getAttribute('aria-label') || el.textContent) === name)
  if (!found) throw new Error('Missing button ' + name)
  return found
}
async function click(name: string) {
  await act(async () => button(name).click())
}
function field(name: string) {
  const label = [...document.querySelectorAll('label')].find(el => el.textContent === 'syslog.' + name)!
  return document.getElementById(label.htmlFor)!
}
function select(name: string, value: string) {
  const input = field(name) as HTMLSelectElement
  act(() => {
    input.value = value
    input.dispatchEvent(new Event('change', { bubbles: true }))
  })
}
async function upload(kind: string, value: string | null, size = 64) {
  const input = field(kind)
  const file = { size, text: async () => {
    if (value === null) throw new Error('file could not be read')
    return value
  } }
  Object.defineProperty(input, 'files', { configurable: true, value: [file] })
  await act(async () => { input.dispatchEvent(new Event('change', { bubbles: true })) })
}

it.each([
  { kind: 'ca', content: 'too large', size: 262145, error: 'large' },
  { kind: 'cert', content: '', size: 0, error: 'emptyPem' },
  { kind: 'key', content: '  \n\t', size: 4, error: 'emptyPem' },
  { kind: 'ca', content: null, size: 10, error: 'readError' },
])('rejects $error for $kind without reusing the previous selection or clearing saved material', async ({ kind, content, size, error }) => {
  await upload(kind, 'previous')
  await upload(kind, content, size)
  const input = field(kind)
  expect(input.getAttribute('aria-invalid')).toBe('true')
  expect(document.getElementById(input.getAttribute('aria-describedby')!)?.textContent).toBe('syslog.' + error)
  expect(document.body.textContent).not.toContain('syslog.replacement')
  expect(button('syslog.save').disabled).toBe(true)
  expect(button('syslog.test').disabled).toBe(true)
  act(() => { document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })) })
  await click('syslog.test')
  expect(api.post).not.toHaveBeenCalled()
  expect(api.put).not.toHaveBeenCalled()
  await click((kind === 'cert' ? 'syslog.resetPem' : 'syslog.restorePem') + ' · syslog.' + kind)
  await click('syslog.test')
  await click('syslog.save')
  for (const request of [api.post, api.put]) {
    expect(request).toHaveBeenCalledOnce()
    expect(vi.mocked(request).mock.calls[0]![1]).not.toHaveProperty(kind)
  }
})

it('does not send inactive replacements or hide active errors after switching TLS modes', async () => {
  await upload('key', 'replacement')
  await upload('ca', '')
  select('transport', 'tcp')
  await click('syslog.test')
  const body = vi.mocked(api.post).mock.calls[0]![1]
  expect(body).not.toHaveProperty('key')
  expect(body).not.toHaveProperty('ca')
  select('transport', 'tls')
  expect(button('syslog.test').disabled).toBe(true)
  select('trust', 'system')
  expect(button('syslog.test').disabled).toBe(false)
  select('trust', 'custom')
  await upload('ca', 'new selection')
  await click('syslog.save')
  expect(api.put).toHaveBeenCalledWith('/settings/syslog', expect.objectContaining({ ca: 'new selection', key: 'replacement' }))
})

it('keeps an explicit clear visible after mTLS is switched off and discards it on cancel', async () => {
  await click('syslog.clear · syslog.key')
  act(() => field('mtls').click())
  expect(document.body.textContent).toContain('syslog.pendingClear')
  await click('syslog.test')
  expect(api.post).toHaveBeenCalledWith('/settings/syslog/test', expect.objectContaining({ key: '' }))
  await click('common.cancel')
  await click('syslog.edit')
  await click('syslog.save')
  expect(vi.mocked(api.put).mock.calls[0]![1]).not.toHaveProperty('key')
})
