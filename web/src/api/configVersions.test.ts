import { describe, expect, it } from 'vitest'
import { diffVersions, versionTables } from './configVersions'

describe('version snapshot comparison', () => {
  it('compares the legacy top-level site to the current table row', () => {
    const site = { id: 'A', domain: 'a.example' }
    const legacy = { schema: 1, site, tables: { waf_settings: null } }
    const current = { schema: 6, tables: { sites: [site], waf_settings: [] } }
    expect(versionTables(legacy).sites).toEqual([site])
    expect(diffVersions(legacy, current)).toEqual([])
    expect(diffVersions(legacy, { ...legacy, site: { ...site, domain: 'b.example' } }))
      .toEqual([{ table: 'sites', added: 0, changed: 1, removed: 0 }])
  })

  it.each([
    ['ip_group_sites', { site_id: 'a', ip_group_id: 'x' }, 'ip_group_id'],
    ['site_certificate_links', { site_id: 'a', certificate_id: 'x' }, 'site_id'],
    ['page_integrity_versions', { rule_id: 'a', version: 1 }, 'version'],
  ] as const)('compares %s by the whole primary key', (table, row, key) => {
    const snapshot = (rows: Record<string, unknown>[]) => ({ schema: 6, tables: { [table]: rows } })
    const before = snapshot([row])
    expect(diffVersions(before, snapshot([{ ...row }]))).toEqual([])
    expect(diffVersions(before, snapshot([{ ...row, field: 'changed' }]))).toEqual([
      { table, added: 0, changed: 1, removed: 0 },
    ])
    expect(diffVersions(before, snapshot([{ ...row, [key]: 'different' }]))).toEqual([
      { table, added: 1, changed: 0, removed: 1 },
    ])
  })
})
