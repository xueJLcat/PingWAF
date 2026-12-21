// @vitest-environment jsdom
import { act, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { ListenerPolicyDialog } from './ListenerPolicyDialog'
import { StaticRootsDialog } from './StaticRootsDialog'

vi.mock('react-i18next', async (original) => ({
  ...(await original<typeof import('react-i18next')>()),
  useTranslation: () => ({ t: (key: string) => key }),
}))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

let client: QueryClient
let root: ReturnType<typeof createRoot>
beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  root = createRoot(document.body.appendChild(document.createElement('div')))
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  document.body.replaceChildren()
})
async function show(dialog: ReactNode) {
  await act(async () => {
    root.render(<QueryClientProvider client={client}><MemoryRouter>{dialog}</MemoryRouter></QueryClientProvider>)
  })
}

it('distinguishes inherited names from actual directory references and digests', async () => {
  const ids = ['constructor', 'toString', '__proto__', 'used']
  client.setQueryData(['agent-static-roots', 'n'], {
    revision: '1', public_root: '/public', paths: Object.fromEntries(ids.map(id => [id, '/public/' + id])),
    digests: { used: 'hash' }, sites: { used: ['docs.test'] },
  })
  await show(<StaticRootsDialog node="n" close={vi.fn()} />)
  const rows = [...document.querySelectorAll('li')]
  expect(rows).toHaveLength(ids.length)
  for (const row of rows) {
    const used = row.querySelector('strong')?.textContent === 'used'
    expect(row.querySelectorAll('button:disabled').length).toBe(used ? 2 : 0)
    expect(row.querySelectorAll('a').length).toBe(used ? 1 : 0)
  }
  expect(document.body.textContent).toContain('docs.test')
})

it.each([
  [7, false, 'pending'],
  [8, false, 'partial'],
  [8, true, 'applied'],
] as const)('compares the reported policy revision %i before interpreting bound=%s', async (revision, bound, state) => {
  client.setQueryData(['node-listener-policy', 'n'], {
    online: true, sites: [], policy: { revision: 8, addresses: [], overrides: [] },
    observed: {
      desired_generation: 10, applied_generation: 10, policy_revision: revision,
      sockets: [{ protocol: 'http', address: '127.0.0.1', port: 81, bound, error: 'busy' }],
    },
  })
  await show(<ListenerPolicyDialog node="n" close={vi.fn()} />)
  expect(document.body.textContent).toContain(state)
  if (revision !== 8) expect(document.body.textContent).not.toContain('partial')
})
