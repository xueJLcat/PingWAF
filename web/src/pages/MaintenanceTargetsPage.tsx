import { useState, type KeyboardEvent } from 'react'
import { Tabs, type TabsProps } from '@/components/ui/Tabs'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { agentsApi } from '@/api/agents'
import { sitesApi } from '@/api/sites'
import { ErrorState } from '@/components/ErrorState'
import { Card, CardBody } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Button } from '@/components/ui/Button'
import { EmptyState } from '@/components/ui/EmptyState'
import { StaticRootsDialog } from '@/components/agents/StaticRootsDialog'
import { CaretRight, Desktop, Globe, MagnifyingGlass } from '@phosphor-icons/react'
import { Badge } from '@/components/ui/Badge'
import { Pagination } from '@/components/ui/Pagination'
import { useDebouncedValue } from '@/hooks'
import { formatSiteAddress } from '@/lib/format'
import { useAuthStore } from '@/stores/authStore'

const rowClass = 'group flex min-h-11 w-full items-center gap-3 rounded-md px-2 py-3 text-left transition-colors hover:bg-recessed focus-visible:outline-2 focus-visible:outline-focus'

function navigateSections(event: KeyboardEvent<HTMLElement>) {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
  const buttons = [...event.currentTarget.querySelectorAll('button')]
  const current = buttons.findIndex((button) => button === event.target)
  if (current === -1) return
  let index: number
  switch (event.key) {
    case 'ArrowLeft': index = (current + buttons.length - 1) % buttons.length; break
    case 'ArrowRight': index = (current + 1) % buttons.length; break
    case 'Home': index = 0; break
    case 'End': index = buttons.length - 1; break
    default: return
  }
  event.preventDefault()
  buttons[index].focus()
  buttons[index].click()
}

export function InventoryTabs({ label, ...props }: TabsProps & { label: string }) {
  return <nav aria-label={label} onKeyDown={navigateSections}><Tabs {...props} /></nav>
}

export function MaintenanceRedirect({ target }: { target: 'sites' | 'agents' }) {
  const { search, hash } = useLocation()
  const params = new URLSearchParams(search)
  params.set('view', target === 'sites' ? 'protection' : 'directories')
  return <Navigate replace to={{ pathname: '/' + target, search: params.toString(), hash }} />
}

export function MaintenanceTargets({ target }: { target: 'sites' | 'agents' }) {
  const { t } = useTranslation()
  const user = useAuthStore(s => s.user?.id)
  const canWrite = useAuthStore(s => s.user?.role === 'admin')
  const [directoryNode, setDirectoryNode] = useState<{ id: string; name: string } | null>(null)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const debounced = useDebouncedValue(search.trim())
  const query = { search: debounced, page, page_size: 20 }
  const editing = debounced !== search.trim()
  const list = useQuery({
    enabled: !editing,
    queryKey: ['maintenance-targets', user, target, query],
    queryFn: async () => {
      if (target === 'agents') {
        const result = await agentsApi.list(query)
        return { total: result.total, rows: result.items.map(node => ({
          id: node.id, name: node.display_name || node.hostname,
          detail: [node.display_name && node.display_name !== node.hostname ? node.hostname : '', node.id].filter(Boolean).join(' · '),
          to: '', status: node.status,
        })) }
      }
      const result = await sitesApi.list(query)
      return { total: result.total, rows: result.items.map(site => ({
        id: site.id, name: formatSiteAddress(site), detail: site.name, status: '',
        to: site.ingress_port && site.site_handler?.kind !== 'redirect'
          ? `/sites/${site.id}/security/protection?tab=integrity` : '',
      })) }
    },
  })
  return <div role="tabpanel" aria-label={t(target === 'sites' ? 'pages.sites.pageProtection' : 'nav.staticDirectories')}>
    <Card><CardBody className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Input type="search" aria-label={t('common.search')} prefixIcon={<MagnifyingGlass aria-hidden />}
          containerClassName="w-full sm:max-w-sm" className="min-h-11 sm:min-h-9"
          placeholder={t(target === 'sites' ? 'pages.sites.searchPlaceholder' : 'pages.agents.searchPlaceholder')}
          value={search} onChange={e => { setSearch(e.target.value); setPage(1) }} />
        <span role="status" className="text-xs tabular-nums text-fg-subtle">
          {editing || list.isFetching ? t('common.loading') : list.data && t('consoleExt.recordCount', { count: list.data.total })}
        </span>
      </div>
      {!editing && list.isError && <ErrorState variant="inline" error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />}
      {!editing && !list.isError && list.data && <>
        {!list.data.rows.length && (query.search ? <EmptyState
          icon={<MagnifyingGlass />} title={t(target === 'sites' ? 'pages.sites.noResults' : 'pages.agents.noResults')}
          description={t(target === 'sites' ? 'pages.sites.noResultsDescription' : 'pages.agents.noResultsDescription', { query: query.search })}
          action={<Button onClick={() => { setSearch(''); setPage(1) }}>{t('nav.clearTargetSearch')}</Button>}
        /> : <EmptyState icon={target === 'sites' ? <Globe /> : <Desktop />}
          title={t(target === 'sites' ? (canWrite ? 'pages.sites.emptyTitle' : 'nav.emptySiteScope') : 'pages.agents.empty')}
          description={t(target === 'sites' ? (canWrite ? 'pages.sites.emptyDescription' : 'nav.chooseProtectionSite') : 'pages.agents.emptyDescription')}
        />)}
        <ul className="divide-y divide-line">{list.data.rows.map(row => {
          const available = target === 'agents' || !!row.to
          const identity = <>
            {target === 'agents' ? <Desktop aria-hidden className="h-5 w-5 shrink-0 text-fg-subtle" /> : <Globe aria-hidden className="h-5 w-5 shrink-0 text-fg-subtle" />}
            <span className="min-w-0 flex-1 break-words [overflow-wrap:anywhere]">
              <span className="block font-medium text-fg-strong group-hover:text-link">{row.name}</span>
              {row.detail && row.detail !== row.name && <span className="pw-mono block text-xs text-fg-subtle">{row.detail}</span>}
              {!available && <span className="block text-xs text-fg-subtle">{t('nav.protectionUnavailable')}</span>}
            </span>
            {['online', 'offline', 'degraded'].includes(row.status) && <Badge dot tone={row.status === 'online' ? 'success' : row.status === 'degraded' ? 'warning' : 'neutral'}>{t('status.' + row.status)}</Badge>}
            {available && <CaretRight aria-hidden className="h-4 w-4 shrink-0 text-fg-subtle group-hover:text-link" />}
          </>
          return <li key={row.id} className="text-sm">
            {target === 'agents' ? <button type="button" className={rowClass} aria-haspopup="dialog" onClick={() => setDirectoryNode(row)}>{identity}</button>
              : row.to ? <Link className={rowClass} to={row.to}>{identity}</Link>
              : <div className="flex items-center gap-3 px-2 py-3">{identity}</div>}
          </li>
        })}</ul>
        {(page > 1 || list.data.total > query.page_size) && <Pagination page={page} pageSize={query.page_size} total={list.data.total} onChange={setPage} />}
      </>}
    </CardBody></Card>
    {directoryNode && <StaticRootsDialog node={directoryNode.id} name={directoryNode.name} close={() => setDirectoryNode(null)} />}
  </div>
}
