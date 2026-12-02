import { apiClient } from './client'

/** One recorded configuration version (snapshot excluded). */
export interface ConfigVersionSummary {
  id: number
  scope: 'site' | 'global' | 'deployment'
  site_id: string | null
  site_domain: string | null
  config_hash: string
  source: 'api' | 'cli' | 'rollback' | 'restore' | 'pre-rollback' | string
  actor: string | null
  /** Per-table row counts captured with the version. */
  summary: Record<string, number> | null
  created_at: string
}

/** A full version, including the restorable snapshot document. */
export interface ConfigVersionDetail extends Omit<ConfigVersionSummary, 'site_domain'> {
  snapshot: {
    schema: number
    scope?: 'site' | 'global' | 'deployment'
    site_id?: string | null
    site?: Record<string, unknown> | null
    tables: Record<
      string,
      Record<string, unknown>[] | Record<string, unknown> | null
    >
  }
}

type Snapshot = ConfigVersionDetail['snapshot']
type SnapshotRow = Record<string, unknown>

export function versionTables(snapshot: Snapshot): Record<string, SnapshotRow[]> {
  const tables = Object.fromEntries(Object.entries(snapshot.tables ?? {}).map(([name, value]) =>
    [name, Array.isArray(value) ? value : value ? [value] : []],
  ))
  // Schema 1 stored the site row outside the table catalogue.
  if ((snapshot.schema ?? 1) === 1 && snapshot.site && !('sites' in tables)) {
    tables.sites = [snapshot.site]
  }
  return tables
}

/** The catalogue's primary keys other than the ordinary single "id". */
const versionKeys: Record<string, string[]> = {
  instance_settings: ['key'],
  ip_group_sites: ['site_id', 'ip_group_id'],
  site_certificate_links: ['site_id', 'certificate_id'],
  page_integrity_versions: ['rule_id', 'version'],
}

function canonical(row: SnapshotRow) {
  return JSON.stringify(row, (_key, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
      : value,
  )
}

function indexedRows(table: string, rows: SnapshotRow[]) {
  const keys = versionKeys[table] ?? ['id']
  return new Map(rows.map(row => {
    const content = canonical(row)
    const identity = keys.every(key => row[key] != null)
      ? JSON.stringify(keys.map(key => row[key]))
      : content
    return [identity, content]
  }))
}

export function diffVersions(previous: Snapshot, current: Snapshot) {
  const before = versionTables(previous)
  const after = versionTables(current)
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort().flatMap(table => {
    const oldRows = indexedRows(table, before[table] ?? [])
    const newRows = indexedRows(table, after[table] ?? [])
    let added = 0
    let changed = 0
    for (const [key, value] of newRows) {
      if (!oldRows.has(key)) added++
      else if (oldRows.get(key) !== value) changed++
      oldRows.delete(key)
    }
    const removed = oldRows.size
    return added || removed || changed ? [{ table, added, changed, removed }] : []
  })
}

export interface PruneResult {
  deleted: number
  cutoff: string
}

/** What a rollback produced. */
export interface RollbackResult {
  restored_version: number
  new_version: number | null
  scope: string
}

export const configVersionKeys = {
  all: ['config-versions'] as const,
  list: (siteId?: string) =>
    [...configVersionKeys.all, 'list', siteId ?? 'all'] as const,
  detail: (id: number) => [...configVersionKeys.all, 'detail', id] as const,
  previous: (id: number) => [...configVersionKeys.all, 'previous', id] as const,
}

export const configVersionsApi = {
  list: (siteId?: string, limit = 100, offset = 0, beforeId?: number) => {
    const params = new URLSearchParams()
    params.set('limit', String(limit))
    params.set('offset', String(offset))
    if (beforeId !== undefined) params.set('before_id', String(beforeId))
    if (siteId) params.set('site_id', siteId)
    return apiClient.get<ConfigVersionSummary[]>(
      `/config-versions?${params.toString()}`,
    )
  },

  get: (id: number) =>
    apiClient.get<ConfigVersionDetail>(`/config-versions/${id}`),

  remove: (id: number) => apiClient.delete<void>(`/config-versions/${id}`),

  rollback: (id: number) =>
    apiClient.post<RollbackResult>(`/config-versions/${id}/rollback`, {}),

  prune: () => apiClient.post<PruneResult>('/config-versions/prune', {}),
}

export default configVersionsApi
