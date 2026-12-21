import { ApiError, apiClient } from './client'
import { sitesApi, type IngressOptions } from './sites'
import type { CreateSiteRequest, Page, Site, UpdateSiteRequest } from './types'

export interface Workspace {
  id: string
  site_id: string | null
  source: string
  source_digest: string | null
  revision: number
  site: CreateSiteRequest | null
  created_at: string
  updated_at: string
  expires_at: string
}
export interface Change {
  path: string
  change: 'added' | 'modified' | 'moved' | 'deleted'
  from?: string
}
export interface Entry {
  path: string
  kind: 'file' | 'directory'
  size: number
  sha256?: string
}
export interface Contents {
  revision: number
  entries: Entry[]
  changes: Change[]
}
export interface Preview {
  url: string
  revision: number
  site_token: string
  expires_at: string
  site: CreateSiteRequest
  targets: OperationTarget[]
}
export interface OperationTarget {
  node_id: string
  name: string
  state: string
  observed_at?: string | null
  entries: { port: number; protocol: string }[]
}
export interface Operation {
  id: string
  kind: string
  site_id: string
  domain: string
  created_at: string
  targets: OperationTarget[]
}
export interface DirectoryImport {
  id: string
  agent_id: string
  directory_id: string
  tree_digest: string
  site_id: string | null
  state: 'queued' | 'reading' | 'validating' | 'ready' | 'failed' | 'cancelled'
  source_kind: 'published_snapshot' | 'current_source' | null
  error: string | null
  expires_at: string
  archive_digest: string | null
  archive_size: number | null
}
export interface NewWorkspace {
  site_id?: string
  source_digest?: string
  upload_id?: string
  import_id?: string
  site?: CreateSiteRequest
  confirm_current_source?: boolean
}
export type FileMode = 'create' | 'replace'
const ws = (id: string) => '/static-workspaces/' + encodeURIComponent(id)
export const releasePath = (site: string, digest: string) =>
  '/sites/' + encodeURIComponent(site) + '/static-versions/' + encodeURIComponent(digest)
const match = (rev: string | number) => ({
  headers: { 'If-Match': typeof rev === 'number' ? '"' + rev + '"' : rev },
})
const partSize = 96 * 1024

export const staticApi = {
  sites: (query: {
    search?: string
    status?: string
    content_source?: string
    agent_id?: string
    page: number
    page_size: number
  }) => apiClient.get<Page<Site>>('/sites', { query: { ...query, site_type: 'static' } }),
  counts: (ids: string[]) =>
    apiClient.post<Record<string, { nodes_total: number; nodes_applied: number; nodes_withdrawn: number }>>(
      '/sites/deployment-summaries',
      ids,
    ),
  workspaces: () => apiClient.get<Workspace[]>('/static-workspaces'),
  create: (input: NewWorkspace) => apiClient.post<Workspace>('/static-workspaces', input),
  workspace: (id: string) => apiClient.get<Workspace>(ws(id)),
  metadata: (w: Workspace, site: CreateSiteRequest) =>
    apiClient.put<Workspace>(ws(w.id), { site }, match(w.revision)),
  discard: (w: Workspace) => apiClient.delete<void>(ws(w.id), match(w.revision)),
  entries: (id: string) => apiClient.get<Contents>(ws(id) + '/entries'),
  rebasePlan: (w: Workspace) =>
    apiClient.get<{ site_token: string; conflicts: string[] }>(ws(w.id) + '/rebase', match(w.revision)),
  rebase: (w: Workspace, site_token: string, resolutions: Record<string, 'ours' | 'theirs'>) =>
    apiClient.post<Workspace>(ws(w.id) + '/rebase', { site_token, resolutions }, match(w.revision)),
  released: (site: string, digest: string) => apiClient.get<Contents>(releasePath(site, digest) + '/entries'),
  read: (base: string, path: string, revision?: number) =>
    apiClient.get<Blob>(base + '/file', {
      query: { path }, rawBlob: true,
      ...(revision === undefined ? {} : match(revision)),
    }),
  base: ws,
  async write(w: Workspace, path: string, mode: FileMode, file: Blob) {
    const base = ws(w.id)
    const condition = match(w.revision)
    if (file.size <= partSize) {
      return apiClient.put<Workspace>(base + '/file', file, { ...condition, query: { path, mode } })
    }
    const upload = await apiClient.post<{ id: string; offset: number }>(
      base + '/uploads',
      { path, mode, size: file.size },
      condition,
    )
    const url = base + '/uploads/' + encodeURIComponent(upload.id)
    try {
      for (let offset = upload.offset; offset < file.size;) {
        const next = Math.min(offset + partSize, file.size)
        const send = () =>
          apiClient.put<{ offset: number }>(url, file.slice(offset, next), {
            ...condition,
            query: { offset },
          })
        // The server accepts a repeated offset only if the same bytes were acknowledged.
        const part = await send().catch((error) => {
          if (error instanceof ApiError && (error.status === 0 || error.status >= 500)) return send()
          throw error
        })
        if (part.offset !== next) throw new Error('Invalid upload offset')
        offset = next
      }
      return await apiClient.post<Workspace>(url + '/complete', {}, condition)
    } catch (error) {
      await apiClient.delete<void>(url, condition).catch(() => undefined)
      throw error
    }
  },
  mkdir: (w: Workspace, path: string) =>
    apiClient.post<Workspace>(ws(w.id) + '/directories', { path }, match(w.revision)),
  move: (w: Workspace, from: string, to: string) =>
    apiClient.post<Workspace>(ws(w.id) + '/moves', { from, to }, match(w.revision)),
  remove: (w: Workspace, path: string, recursive: boolean) =>
    apiClient.delete<Workspace>(ws(w.id) + '/file', { ...match(w.revision), query: { path, recursive } }),
  preview: (w: Workspace) => apiClient.post<Preview>(ws(w.id) + '/preview-session', {}, match(w.revision)),
  publish: (w: Workspace, site_token: string, request_id: string) =>
    apiClient.post<{ site_id: string; operation_id: string; digest: string }>(
      ws(w.id) + '/publish',
      { site_token, request_id },
      match(w.revision),
    ),
  operations: (page: number) =>
    apiClient.get<Operation[]>('/static-site-operations', { query: { page, page_size: 20 } }),
  operation: (id: string) => apiClient.get<Operation>('/static-site-operations/' + encodeURIComponent(id)),
  token: (id: string) => apiClient.get<{ token: string }>('/sites/' + id + '/static-write-token'),
  update: (id: string, data: UpdateSiteRequest, token: string) =>
    apiClient.put<Site>('/sites/' + id, data, match(token)),
  deletion: (id: string) =>
    apiClient.get<{ token: string; versions: number; drafts: number; targets: OperationTarget[] }>(
      '/sites/' + id + '/static-delete-preview',
    ),
  deleteSite: (id: string, token: string) =>
    apiClient.delete<{ operation_id: string }>('/sites/' + id, match(token)),
  startImport: (input: { agent_id: string; directory_id: string; tree_digest: string; site_id?: string }) =>
    apiClient.post<DirectoryImport>('/static-directory-imports', input),
  job: (id: string) => apiClient.get<DirectoryImport>('/static-directory-imports/' + id),
  cancelImport: (id: string) => apiClient.delete<void>('/static-directory-imports/' + id),
  ingress: (site?: string): Promise<IngressOptions> => sitesApi.ingressOptions(site),
}
