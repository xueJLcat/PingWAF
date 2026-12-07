// @vitest-environment jsdom
import { act } from 'react'
import type { ReactElement } from 'react'
import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RouteErrorPage } from '../RouteErrorPage'
import { router } from '@/router'

vi.mock('react-i18next', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-i18next')>()
  return {
    ...actual,
    useTranslation: () => ({ t: (key: string) => key }),
  }
})

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function Boom(): ReactElement {
  throw new Error('dialog exploded')
}

afterEach(() => {
  document.body.innerHTML = ''
})

describe('console route error boundary', () => {
  it('renders the custom page and keeps the error text', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    const memory = createMemoryRouter(
      [{ path: '/', element: <Boom />, errorElement: <RouteErrorPage /> }],
      { initialEntries: ['/'] },
    )
    await act(async () => {
      root.render(<RouterProvider router={memory} />)
    })

    expect(container.textContent).toContain('pages.routeError.title')
    expect(container.textContent).toContain('dialog exploded')
    // The stack still reaches the console.
    expect(errorSpy).toHaveBeenCalled()

    act(() => root.unmount())
    container.remove()
    errorSpy.mockRestore()
  })

  it('is installed on both top-level console routes', () => {
    for (const path of ['/', '/login']) {
      const route = router.routes.find((item) => item.path === path)
      expect(route?.errorElement).toBeTruthy()
    }
  })
})
