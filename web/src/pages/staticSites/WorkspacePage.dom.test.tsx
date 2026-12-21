// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { staticApi, type Contents, type Workspace } from '@/api/staticSites'
import { siteKeys, sitesApi } from '@/api/sites'
import type { SiteDetail } from '@/api/types'
import { StaticSitePage } from './StaticSitePage'
import { StaticSitesPage } from './StaticSitesPage'
import { formRequest, initialForm } from './siteForm'
import { WorkspacePage } from './WorkspacePage'

const access = vi.hoisted(() => ({ canWrite: true }))
vi.mock('@/hooks', () => ({ useCanWrite: () => access.canWrite }))
vi.mock('react-i18next', async (original) => ({
  ...(await original<typeof import('react-i18next')>()),
  useTranslation: () => ({ t: (key: string) => key }),
}))

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const workspace = {
  id: 'draft',
  revision: 1,
  site: { name: 'draft', domain: 'example.test', ingress_port: 81, ingress_protocol: 'http' },
} as Workspace
const base = staticApi.base(workspace.id)
const contents: Contents = {
  revision: 1,
  changes: [],
  entries: [{ path: 'index.html', kind: 'file', size: 3 }],
}
const key = ['workspace', workspace.id]
let client: QueryClient
let root: ReturnType<typeof createRoot>
let router: ReturnType<typeof createMemoryRouter>

function button(text: string) {
  const result = [...document.querySelectorAll('button')].find((b) => b.textContent === text)
  if (!result) throw new Error('Missing button ' + text)
  return result
}

function type(field: HTMLTextAreaElement | HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')!.set!
  act(() => {
    setter.call(field, value)
    field.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

// Await React Query's batched notification after a cache update.
async function flush(update: () => unknown = () => {}) {
  await act(async () => {
    await update()
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

beforeEach(async () => {
  access.canWrite = true
  root = createRoot(document.body.appendChild(document.createElement('div')))
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  client.setQueryData(key, workspace)
  client.setQueryData(['entries', base, 1], contents)
  client.setQueryData(['static-sites', 'ingress', null], { writes_enabled: true, agents: [] })
  client.setQueryData(['static-file', base, 1, 'index.html'], { value: 'old', bom: false, eol: '\n' })
  router = createMemoryRouter([
    { path: '/static-sites', element: <StaticSitesPage /> },
    { path: '/:id', element: <WorkspacePage /> },
    { path: '/published/:siteId', element: <StaticSitePage /> },
  ], { initialEntries: ['/draft'] })
  await act(async () => {
    root.render(<QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>)
  })
})

afterEach(() => {
  act(() => root.unmount())
  router.dispose()
  client.clear()
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

describe('static site controls', () => {
  it('drops an obsolete certificate when the last HTTPS listener is removed', () => {
    const form = initialForm({ ingress_protocol: 'https', ingress_port: 443, certificate_id: 'cert' })
    expect(formRequest(form).certificate_id).toBe('cert')
    form.ingress.listener = 'http:80'
    form.ingress.additional = ['https:8443']
    expect(formRequest(form).certificate_id).toBe('cert')
    form.ingress.additional = []
    expect(formRequest(form)).not.toHaveProperty('certificate_id')
  })

  it('moves between sections by keyboard without losing the list filters', async () => {
    client.setQueryData(['static-drafts-list'], [])
    client.setQueryData(['static-operations', 'list', 1], [])
    await flush(() => router.navigate('/static-sites?tab=drafts&search=docs'))
    const drafts = button('staticSites.myDrafts')
    expect(drafts.getAttribute('aria-selected')).toBe('true')
    expect(document.body.textContent).toContain('staticSites.noDrafts')
    await flush(() => drafts.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })))
    const operations = button('staticSites.operations')
    expect(document.activeElement).toBe(operations)
    expect(operations.getAttribute('aria-selected')).toBe('true')
    expect(document.body.textContent).toContain('staticSites.noOperations')
    expect(router.state.location.search).toBe('?tab=operations&search=docs')
  })

  it('ignores write-only sections for a viewer with a saved draft link', async () => {
    access.canWrite = false
    client.setQueryData(['static-sites', 'list', { page: 1, page_size: 20 }], { total: 0, items: [] })
    client.setQueryData(['static-sites', 'agent-options'], { items: [] })
    await flush(() => router.navigate('/static-sites?tab=drafts'))
    expect(document.body.textContent).toContain('staticSites.emptySites')
    expect(document.body.textContent).not.toContain('staticSites.myDrafts')
    expect(document.querySelector('a[href="/static-sites/new"]')).toBeNull()
    expect(client.getQueryState(['static-drafts-list'])).toBeUndefined()
  })
})

describe('revisioned static workspace', () => {
  it('reads the displayed revision and replaces the exact whitespace-sensitive path', async () => {
    const path = ' index.html '
    const read = vi.spyOn(staticApi, 'read').mockRejectedValue(new Error('stale'))
    const write = vi.spyOn(staticApi, 'write').mockResolvedValue(workspace)
    await flush(() => client.setQueryData(['entries', base, 1], {
      ...contents, entries: [...contents.entries, { path, kind: 'file', size: 5 }],
    }))
    await flush(() => button(path + ' · 5 B').click())
    expect(read).toHaveBeenCalledWith(base, path, 1)
    await flush(() => button('staticSites.downloadFile').click())
    expect(read).toHaveBeenCalledTimes(2)
    expect(read).toHaveBeenLastCalledWith(base, path, 1)
    act(() => button('staticSites.replaceFile').click())
    const input = document.querySelector<HTMLInputElement>('form input[type=file]')!
    const file = new File(['new'], 'index.html')
    Object.defineProperty(input, 'files', { value: [file] })
    act(() => { input.dispatchEvent(new Event('change', { bubbles: true })) })
    await flush(() => document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })))
    expect(write).toHaveBeenCalledExactlyOnceWith(workspace, path, 'replace', file)
  })
  it('retains local text through a workspace refresh error, failed listing and remote deletion', async () => {
    act(() => button('index.html · 3 B').click())
    type(document.querySelector('textarea')!, 'my changes')
    vi.spyOn(staticApi, 'workspace').mockRejectedValue(new Error('offline'))
    await flush(() => client.invalidateQueries({ queryKey: key }))
    expect(document.querySelector('textarea')?.value).toBe('my changes')
    expect(button('staticSites.saveFile').disabled).toBe(true)

    vi.spyOn(staticApi, 'entries').mockRejectedValue(new Error('listing failed'))
    await flush(() => client.setQueryData(key, { ...workspace, revision: 2 }))
    await flush()
    expect(client.getQueryState(['entries', base, 2])?.status).toBe('error')
    expect(document.querySelector('textarea')?.value).toBe('my changes')
    await flush(() => client.setQueryData(['entries', base, 2], { ...contents, revision: 2, entries: [] }))
    expect(document.querySelector('textarea')?.value).toBe('my changes')
    expect(button('staticSites.downloadChanges').disabled).toBe(false)
    expect(button('staticSites.saveFile').disabled).toBe(true)
    expect(button('staticSites.preview').disabled).toBe(true)
  })

  it('does not apply an old delete confirmation to a newer revision', async () => {
    const remove = vi.spyOn(staticApi, 'remove').mockResolvedValue(workspace)
    act(() => button('index.html · 3 B').click())
    act(() => button('common.delete').click())
    await flush(() => client.setQueryData(['entries', base, 1], { ...contents, revision: 2 }))
    expect(button('common.confirm').disabled).toBe(true)
    expect(button('common.refresh')).toBeDefined()
    client.setQueryData(['entries', base, 2], { ...contents, revision: 2 })
    await flush(() => client.setQueryData(key, { ...workspace, revision: 2 }))
    expect(button('common.confirm').disabled).toBe(true)
    await flush(() => document.querySelector('form')!.requestSubmit())
    expect(remove).not.toHaveBeenCalled()
    act(() => button('common.cancel').click())
    act(() => button('common.delete').click())
    expect(button('common.confirm').disabled).toBe(false)
  })

  it('collapses implicit ZIP folders without hiding similarly named siblings', async () => {
    await flush(() => client.setQueryData(['entries', base, 1], {
      ...contents,
      entries: ['a/sub/b.txt', 'abc/c.txt'].map((path) => ({ path, size: 1, kind: 'file' })),
    }))
    act(() => document.querySelector<HTMLButtonElement>('button[aria-label="a"]')!.click())
    expect(document.body.textContent).not.toContain('a/sub/b.txt')
    expect(document.body.textContent).toContain('abc/c.txt')
    act(() => button('a/').click())
    act(() => button('staticSites.newFile').click())
    expect(document.querySelector<HTMLInputElement>('form input')?.value).toBe('a/')
  })

  it('does not rebase open settings implicitly on background refresh', async () => {
    act(() => button('staticSites.siteSettings').click())
    expect(button('common.save').disabled).toBe(false)
    client.setQueryData(['entries', base, 2], { ...contents, revision: 2 })
    await flush(() => client.setQueryData(key, { ...workspace, revision: 2 }))
    expect(button('common.save').disabled).toBe(true)
    expect(document.body.textContent).toContain('staticSites.revisionChanged')
  })

  it('protects an edited published site from version changes, refresh errors and navigation', async () => {
    const site = { ...workspace.site, id: 's', site_handler: { kind: 'zip', digest: 'abc' } }
    client.setQueryData(siteKeys.detail('s'), { site })
    client.setQueryData([...siteKeys.all, 's', 'deployment'], { nodes: [] })
    client.setQueryData(['static-sites', 'ingress', 's'], { writes_enabled: true, agents: [] })
    client.setQueryData(['static-versions', 's'], [{ digest: 'abc', directory_id: null }])
    client.setQueryData(['entries', '/sites/s/static-versions/abc'], contents)
    vi.spyOn(staticApi, 'token').mockResolvedValue({ token: 'version' })
    vi.spyOn(sitesApi, 'get').mockResolvedValueOnce({ site } as SiteDetail).mockRejectedValue(new Error('offline'))
    await act(async () => { await router.navigate('/published/s') })
    await flush(() => button('staticSites.editSite').click())
    await flush()
    const name = document.querySelector<HTMLInputElement>('input[value="draft"]')!
    type(name, 'edited site')
    expect(document.querySelector<HTMLOptionElement>('option[value="/abc"]')?.closest('select')?.disabled).toBe(true)
    expect(button('staticSites.editFiles').disabled).toBe(true)
    await flush(() => client.invalidateQueries({ queryKey: siteKeys.detail('s') }))
    expect(document.querySelector<HTMLInputElement>('input[value="edited site"]')?.value).toBe('edited site')
    await act(async () => { await router.navigate('/draft') })
    expect(router.state.location.pathname).toBe('/published/s')
    expect(button('common.unsavedGuard.stay')).toBeDefined()
  })

  it('updates the suggested filename without overriding a custom path and locks pending uploads', async () => {
    act(() => button('staticSites.uploadFile').click())
    const path = document.querySelector<HTMLInputElement>('form input:not([type])')!
    const file = document.querySelector<HTMLInputElement>('form input[type=file]')!
    function pick(name: string) {
      Object.defineProperty(file, 'files', { configurable: true, value: [new File(['x'], name)] })
      act(() => { file.dispatchEvent(new Event('change', { bubbles: true })) })
    }
    pick('a.txt')
    pick('b.txt')
    expect(path.value).toBe('b.txt')
    type(path, 'sub/custom.txt')
    pick('c.txt')
    expect(path.value).toBe('sub/custom.txt')
    let reject!: (error: Error) => void
    const write = vi.spyOn(staticApi, 'write').mockImplementation(() => new Promise((_, fail) => { reject = fail }))
    // jsdom's native file validity check does not see the synthetic FileList.
    await flush(() => document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })))
    expect(write).toHaveBeenCalledWith(workspace, 'sub/custom.txt', 'create', file.files![0])
    expect(path.disabled).toBe(true)
    expect(file.disabled).toBe(true)
    await flush(() => reject(new Error('upload failed')))
    await flush()
    expect(path.disabled).toBe(false)
    expect(path.value).toBe('sub/custom.txt')
    expect(file.files?.[0]?.name).toBe('c.txt')
  })
})
