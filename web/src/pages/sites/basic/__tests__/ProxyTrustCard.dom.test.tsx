// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ProxyTrustCard } from '../ProxyTrustCard'
import type { Site } from '@/api/types'

vi.mock('react-i18next', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-i18next')>()
  return {
    ...actual,
    useTranslation: () => ({ t: (key: string) => key }),
  }
})

vi.mock('@/components/ui/Toast', () => ({
  useToast: () => ({ success: vi.fn(), error: vi.fn() }),
}))

vi.mock('@/hooks', () => ({ useCanWrite: () => true }))

vi.mock('@/hooks/useUnsavedGuard', () => ({
  useRegisterUnsaved: () => {},
}))

vi.mock('@/api/sites', () => ({
  sitesApi: { update: vi.fn().mockResolvedValue({}) },
  siteKeys: { detail: (id: string) => ['site', id] },
}))

// React 19 requires this flag for `act` outside the test renderer.
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
  true

function site(overrides: Partial<Site> = {}): Site {
  return {
    id: 'site-1',
    name: 'Example',
    domain: 'a.example.com',
    alternate_domains: [],
    forwarded_headers: 'append',
    target_tags: [],
    status: 'active',
    plan: 'free',
    cache_quota_mb: 1024,
    trust_proxy_headers: true,
    trusted_header: 'x-forwarded-for',
    trust_last_hop: false,
    trusted_proxy_ranges: ['10.0.0.0/8'],
    trusted_proxy_group_ids: [],
    origin_verify_cert: null,
    downstream_timeout_secs: 60,
    response_replace: null,
    user_id: 'user-1',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

let container: HTMLDivElement
let root: ReturnType<typeof createRoot>

beforeEach(() => {
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
})

afterEach(() => {
  act(() => root.unmount())
  container.remove()
  document.body.innerHTML = ''
})

async function render(element: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  })
  await act(async () => {
    root.render(
      <QueryClientProvider client={client}>{element}</QueryClientProvider>,
    )
  })
}

function select() {
  const element = container.querySelector('select')
  if (!element) throw new Error('header select not rendered')
  return element
}

function headerInput() {
  return container.querySelector<HTMLInputElement>('input[placeholder="cdn-src-ip"]')
}

async function chooseHeader(value: string) {
  const element = select()
  await act(async () => {
    element.value = value
    element.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

/**
 * Issue #138: the trusted-header dropdown gains a Custom… entry so a CDN
 * header outside the four presets (e.g. `cdn-src-ip`) can be configured from
 * Site → Basic → Proxy trust.
 */
describe('ProxyTrustCard custom trusted header', () => {
  it('renders the presets plus a Custom… entry', async () => {
    await render(<ProxyTrustCard site={site()} ipGroups={[]} />)
    const options = [...select().options].map((o) => o.value)
    expect(options).toEqual([
      'x-forwarded-for',
      'x-real-ip',
      'cf-connecting-ip',
      'true-client-ip',
      '__custom__',
    ])
    expect(select().value).toBe('x-forwarded-for')
    expect(headerInput()).toBeNull()
  })

  it('opens a stored non-preset header in custom mode with its value', async () => {
    await render(
      <ProxyTrustCard site={site({ trusted_header: 'cdn-src-ip' })} ipGroups={[]} />,
    )
    expect(select().value).toBe('__custom__')
    expect(headerInput()?.value).toBe('cdn-src-ip')
  })

  it('reveals the input prefilled when Custom… is picked', async () => {
    await render(<ProxyTrustCard site={site()} ipGroups={[]} />)
    await chooseHeader('__custom__')
    expect(headerInput()?.value).toBe('x-forwarded-for')
  })

  it('clears the custom draft when switching back to a preset', async () => {
    await render(
      <ProxyTrustCard site={site({ trusted_header: 'cdn-src-ip' })} ipGroups={[]} />,
    )
    expect(headerInput()?.value).toBe('cdn-src-ip')

    await chooseHeader('x-real-ip')
    expect(select().value).toBe('x-real-ip')
    expect(headerInput()).toBeNull()

    // Re-opening Custom… starts from the preset, not the dropped draft.
    await chooseHeader('__custom__')
    expect(headerInput()?.value).toBe('x-real-ip')
  })

  it('shows the client-side error for a denied header name', async () => {
    await render(
      <ProxyTrustCard site={site({ trusted_header: 'cdn-src-ip' })} ipGroups={[]} />,
    )
    const input = headerInput()
    if (!input) throw new Error('custom input missing')
    // Bypass React's value tracker so the controlled input really updates.
    const setValue = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      'value',
    )?.set
    await act(async () => {
      setValue?.call(input, 'cookie')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(input.value).toBe('cookie')
    expect(container.textContent).toContain(
      'pages.basic.proxyTrust.headerErrors.denied',
    )
  })

  it('disables last-hop trust for a non-XFF header', async () => {
    await render(
      <ProxyTrustCard site={site({ trusted_header: 'cdn-src-ip' })} ipGroups={[]} />,
    )
    const switches = [...container.querySelectorAll<HTMLButtonElement>('[role="switch"]')]
    // [0] is the CDN switch, [1] the last-hop switch.
    expect(switches).toHaveLength(2)
    expect(switches[1].disabled).toBe(true)
    expect(container.textContent).toContain(
      'pages.basic.proxyTrust.lastHopXffOnly',
    )
  })

  it('keeps last-hop trust enabled for X-Forwarded-For', async () => {
    await render(<ProxyTrustCard site={site()} ipGroups={[]} />)
    const switches = [...container.querySelectorAll<HTMLButtonElement>('[role="switch"]')]
    expect(switches[1].disabled).toBe(false)
    expect(container.textContent).toContain('pages.basic.proxyTrust.lastHopHint')
  })
})