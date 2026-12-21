// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { LogBufferPage, SettingsPage } from '../SettingsPage'
import { useAuthStore } from '@/stores/authStore'
import type { User } from '@/api/types'

vi.mock('react-i18next', async (original) => ({
  ...await original<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))
vi.mock('../SyslogSettings', () => ({ SyslogSettings: () => <div>Syslog</div> }))

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
const root = createRoot(document.body.appendChild(document.createElement('div')))
const client = new QueryClient({ defaultOptions: { queries: { enabled: false } } })

afterEach(() => {
  act(() => root.render(null))
  client.clear()
  useAuthStore.setState({ user: null })
})

async function open(path: string) {
  useAuthStore.setState({ user: { id: 'user', role: 'admin' } as User })
  const router = createMemoryRouter([
    { path: '/settings', element: <SettingsPage /> },
    { path: '/asn-data', element: <p>ASN</p> },
    { path: '/log-buffer', element: <LogBufferPage /> },
  ], { initialEntries: [path] })
  await act(async () => root.render(
    <QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>,
  ))
  return router
}

it('replaces the old administrator ASN settings anchor with the dedicated page', async () => {
  const router = await open('/settings?source=bookmark#asn-data')
  expect(router.state.location.pathname).toBe('/asn-data')
  expect(router.state.location.search).toBe('?source=bookmark')
  expect(router.state.location.hash).toBe('')
  expect(router.state.historyAction).toBe('REPLACE')
  expect(document.getElementById('asn-data')).toBeNull()
})

it('keeps the saved buffer directory distinct from the active one in Log services', async () => {
  client.setQueryData(['settings', 'es-buffer'], {
    root: '/buffers', active: '/buffers/old', desired: '/buffers/new',
  })
  await open('/log-buffer')
  const inputs = document.querySelectorAll<HTMLInputElement>('input[placeholder="/buffers"]')
  expect(inputs).toHaveLength(1)
  expect(inputs[0].value).toBe('/buffers/new')
  expect(document.body.textContent).toContain('pages.settings.bufferRestart')
  expect(document.body.textContent).toContain('Syslog')
})
