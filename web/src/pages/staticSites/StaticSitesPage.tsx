import { useState } from 'react'
import { InventoryTabs } from '../MaintenanceTargetsPage'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { agentsApi } from '@/api/agents'
import { staticApi, type Workspace, type Operation } from '@/api/staticSites'
import { PageHeader } from '@/components/PageHeader'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Card } from '@/components/ui/Card'
import { EmptyState } from '@/components/ui/EmptyState'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Pagination } from '@/components/ui/Pagination'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { ErrorState } from '@/components/ErrorState'
import { SiteDeploymentPanel } from '@/components/SiteDeploymentPanel'
import { useCanWrite } from '@/hooks'

const link = 'break-all font-medium text-link hover:underline focus-visible:underline'
const sections = [['', 'nav.sites'], ['drafts', 'staticSites.myDrafts'], ['operations', 'staticSites.operations']] as const
export function StaticSitesPage() {
  const { t } = useTranslation()
  const canWrite = useCanWrite()
  const [params, setParams] = useSearchParams()
  const tab = canWrite ? sections.find(([value]) => value === params.get('tab'))?.[0] ?? '' : ''
  return (
    <div className="min-w-0 space-y-4">
      <PageHeader
        title={t('staticSites.title')}
        actions={
          canWrite && (
            <Link className="pw-touch-target inline-flex h-9 items-center rounded-md bg-brand px-4 text-sm font-medium text-[#1d1d1d] shadow-sm hover:bg-brand-hover" to="/static-sites/new">
              {t('staticSites.newSite')}
            </Link>
          )
        }
      />
      {canWrite && (
        <InventoryTabs
          label={t('staticSites.title')}
          items={sections.map(([value, label]) => ({ value, label: t(label) }))}
          value={tab}
          onChange={value => {
            if (value === tab) return
            const next = new URLSearchParams(params)
            if (value) next.set('tab', value)
            else next.delete('tab')
            setParams(next)
          }}
        />
      )}
      <Card className="min-w-0 p-3 sm:p-5">
        {tab === 'drafts' ? <MyDrafts /> : tab === 'operations' ? <Operations /> : <SiteList />}
      </Card>
    </div>
  )
}
function SiteList() {
  const { t } = useTranslation()
  const canWrite = useCanWrite()
  const [params, setParams] = useSearchParams()
  const [expanded, expand] = useState('')
  const requestedPage = Number(params.get('page'))
  const page = Number.isSafeInteger(requestedPage) && requestedPage > 0 ? requestedPage : 1
  const q = {
    page,
    page_size: 20,
    search: params.get('search') || undefined,
    status: params.get('status') || undefined,
    agent_id: params.get('agent_id') || undefined,
    content_source: params.get('content_source') || undefined,
  }
  const sites = useQuery({ queryKey: ['static-sites', 'list', q], queryFn: () => staticApi.sites(q) })
  const nodes = useQuery({
    queryKey: ['static-sites', 'agent-options'],
    queryFn: () => agentsApi.inventory(),
  })
  const ids = sites.data?.items.map((s) => s.id) ?? []
  const counts = useQuery({
    queryKey: ['static-sites', 'counts', ids],
    queryFn: () => staticApi.counts(ids),
    enabled: ids.length > 0,
    refetchInterval: 20000,
  })
  function filter(key: string, value: string) {
    setParams(
      (old) => {
        const next = new URLSearchParams(old)
        if (key !== 'page') next.delete('page')
        if (value) next.set(key, value)
        else next.delete(key)
        return next
      },
      { replace: true },
    )
  }
  return (
    <section aria-label={t('staticSites.title')} className="min-w-0 space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Input
          type="search"
          label={t('common.search')}
          value={q.search ?? ''}
          onChange={(e) => filter('search', e.target.value)}
        />
        <Select
          label={t('staticSites.source')}
          value={q.content_source ?? ''}
          onChange={(e) => filter('content_source', e.target.value)}
        >
          <option value="">{t('staticSites.all')}</option>
          <option value="zip">{t('staticSites.mode.zip')}</option>
          <option value="directory">{t('staticSites.mode.directory')}</option>
        </Select>
        <Select
          label={t('common.status')}
          value={q.status ?? ''}
          onChange={(e) => filter('status', e.target.value)}
        >
          <option value="">{t('staticSites.all')}</option>
          {['active', 'paused'].map((s) => (
            <option key={s} value={s}>
              {t('status.' + s)}
            </option>
          ))}
        </Select>
        <Select
          label={t('nav.agents')}
          value={q.agent_id ?? ''}
          onChange={(e) => filter('agent_id', e.target.value)}
        >
          <option value="">{t('staticSites.all')}</option>
          <option value="unassigned">{t('staticSites.unassigned')}</option>
          {nodes.data?.items.map((n) => (
            <option key={n.id} value={n.id}>
              {n.display_name || n.hostname} · {n.id}
            </option>
          ))}
        </Select>
      </div>
      {sites.isPending && <p role="status">{t('common.loading')}</p>}
      {sites.data && (
        <>
          <p role="status" className="text-sm text-fg-subtle">{t('pages.sites.count', { count: sites.data.total })}</p>
          {!sites.data.items.length && <EmptyState title={t('staticSites.emptySites')}
            action={page > 1 && <Button onClick={() => filter('page', '')}>{t('common.back')}</Button>} />}
          <ul className="divide-y divide-line">
            {sites.data.items.map((s) => {
              const count = counts.data?.[s.id]
              const handler = s.site_handler
              const isDir = handler?.kind === 'static'
              const paused = s.status === 'paused'
              const waiting = paused && count && count.nodes_withdrawn < count.nodes_total
              return (
                <li className="space-y-2 py-3" key={s.id}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <Link className={link} to={'/static-sites/' + s.id}>
                        {s.name} · {s.domain}
                      </Link>
                      <p className="mt-1 break-all text-sm text-fg-subtle">
                        {s.ingress_protocol?.toUpperCase()} {s.ingress_port}{' '}
                        {s.additional_ingresses?.join(', ')} ·{' '}
                        {t('staticSites.mode.' + (isDir ? 'directory' : 'zip'))}{' '}
                        {isDir && handler.directory_id}
                      </p>
                      {(isDir || handler?.kind === 'zip') && (
                        <code className="break-all text-xs text-fg-subtle">{handler.digest}</code>
                      )}
                    </div>
                    <div className="flex min-w-0 flex-wrap items-center gap-3 text-sm">
                      <Badge dot tone={waiting ? 'warning' : paused ? 'neutral' : 'success'}>
                        {waiting ? t('staticSites.state.revoking') : t('status.' + s.status)}
                      </Badge>
                      <span className="text-fg-subtle">
                        {count?.nodes_total === 0
                          ? t('staticSites.unassigned')
                          : count
                            ? t(paused ? 'staticSites.withdrawnCount' : 'staticSites.nodeCount', {
                                applied: paused ? count.nodes_withdrawn : count.nodes_applied,
                                total: count.nodes_total,
                              })
                            : counts.isPending ? t('common.loading') : '—'}
                      </span>
                      <Button
                        size="sm"
                        className="pw-touch-target"
                        aria-expanded={expanded === s.id}
                        onClick={() => expand(expanded === s.id ? '' : s.id)}
                      >
                        {t('staticSites.targets')}
                      </Button>
                      <Link className={link + ' pw-touch-target inline-flex items-center'} to={'/static-sites/' + s.id}>
                        {t(canWrite ? 'staticSites.files' : 'common.details')}
                      </Link>
                    </div>
                  </div>
                  {expanded === s.id && <SiteDeploymentPanel siteId={s.id} />}
                </li>
              )
            })}
          </ul>
          {sites.data.items.length > 0 && <Pagination
            page={page}
            pageSize={q.page_size}
            total={sites.data.total}
            onChange={(p) => filter('page', String(p))}
          />}
        </>
      )}
      {[sites, nodes, counts].map((query, i) => query.error && (
        <ErrorState key={i} error={query.error} variant="inline" retrying={query.isFetching}
          onRetry={() => void query.refetch()} />
      ))}
    </section>
  )
}
function MyDrafts() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [selected, setSelected] = useState<Workspace>()
  const list = useQuery({ queryKey: ['static-drafts-list'], queryFn: staticApi.workspaces })
  const remove = useMutation({
    mutationFn: staticApi.discard,
    onSuccess: () => {
      setSelected(undefined)
      void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
    },
  })
  return (
    <section aria-label={t('staticSites.myDrafts')} className="space-y-2">
      {list.isPending && <p role="status">{t('common.loading')}</p>}
      {list.data?.length === 0 && <EmptyState title={t('staticSites.noDrafts')} />}
      <ul className="divide-y divide-line">
        {list.data?.map((w) => (
          <li className="flex flex-wrap items-center justify-between gap-2 py-2" key={w.id}>
            <Link className={link} to={'/static-sites/workspaces/' + w.id}>
              {w.site?.domain || w.site_id || w.id}
            </Link>
            <span className="break-words text-sm text-fg-subtle">
              {t('staticSites.revision')} {w.revision} · {t('staticSites.expires')}{' '}
              {new Date(w.expires_at).toLocaleString()}
            </span>
            <Button size="sm" className="pw-touch-target" onClick={() => { remove.reset(); setSelected(w) }}>
              {t('staticSites.discard')}
            </Button>
          </li>
        ))}
      </ul>
      <ConfirmDialog
        open={!!selected}
        title={t('staticSites.discard')}
        description={selected?.site?.domain ?? selected?.id}
        loading={remove.isPending}
        onClose={() => { remove.reset(); setSelected(undefined) }}
        onConfirm={() => selected && remove.mutate(selected)}
      >
        {remove.error && <ErrorState error={remove.error} variant="inline" />}
      </ConfirmDialog>
      {list.error && <ErrorState error={list.error} variant="inline" retrying={list.isFetching} onRetry={() => void list.refetch()} />}
    </section>
  )
}
function OperationRow({ row }: { row: Operation }) {
  const { t } = useTranslation()
  const isDelete = ['delete', 'withdraw', 'withdrawal'].includes(row.kind)
  const label = isDelete ? 'deleteSite' : row.kind === 'pause' ? 'pauseSite' : 'publish'
  return (
    <article className="space-y-2 rounded border border-line p-3">
      <h3>
        <Link className={link} to={'/static-sites/operations/' + row.id}>
          {row.domain} · {t('staticSites.' + label)}
        </Link>
      </h3>
      <p className="break-all text-sm text-fg-subtle">
        {new Date(row.created_at).toLocaleString()} · {row.id}
      </p>
      {!isDelete && (
        <Link className={link} to={'/static-sites/' + row.site_id}>
          {t('staticSites.files')}
        </Link>
      )}
      {row.targets.length === 0 && <p>{t('staticSites.unassigned')}</p>}
      <ul>
        {row.targets.map((n) => (
          <li key={n.node_id} className="break-all">
            {n.name} · {n.node_id} · {t('staticSites.state.' + (row.kind === 'pause' && n.state === 'pending' ? 'revoking' : n.state), { defaultValue: n.state })} ·{' '}
            {n.entries.map((e) => e.protocol + ':' + e.port).join(', ')}
            {n.observed_at && (
              <span>
                {' '}
                · {t('staticSites.lastObserved')} {new Date(n.observed_at).toLocaleString()}
              </span>
            )}
          </li>
        ))}
      </ul>
    </article>
  )
}
function Operations() {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const list = useQuery({
    queryKey: ['static-operations', 'list', page],
    queryFn: () => staticApi.operations(page),
    refetchInterval: 10000,
  })
  return (
    <section className="space-y-3" aria-label={t('staticSites.operations')}>
      {list.isPending && <p role="status">{t('common.loading')}</p>}
      {list.data?.length === 0 && <EmptyState title={t('staticSites.noOperations')} />}
      {list.data?.map((row) => (
        <OperationRow row={row} key={row.id} />
      ))}
      {(page > 1 || list.data?.length === 20) && (
        <nav className="flex flex-wrap items-center gap-2" aria-label={t('pagination.label')}>
          <Button disabled={page === 1} onClick={() => setPage(page - 1)}>
            {t('pagination.previous')}
          </Button>
          <span>{page}</span>
          <Button disabled={list.data?.length !== 20} onClick={() => setPage(page + 1)}>
            {t('pagination.next')}
          </Button>
        </nav>
      )}
      {list.error && <ErrorState error={list.error} retrying={list.isFetching} onRetry={() => void list.refetch()} />}
    </section>
  )
}
export function OperationPage() {
  const { id = '' } = useParams()
  const { t } = useTranslation()
  const op = useQuery({
    queryKey: ['static-operations', id],
    queryFn: () => staticApi.operation(id),
    refetchInterval: 5000,
  })
  return (
    <div className="space-y-3">
      <PageHeader title={t('staticSites.operations')} />
      <Link className={link} to="/static-sites?tab=operations">
        {t('staticSites.operations')}
      </Link>
      {op.data && <OperationRow row={op.data} />}
      {op.isPending && <p role="status">{t('common.loading')}</p>}
      {op.error && <ErrorState error={op.error} retrying={op.isFetching} onRetry={() => void op.refetch()} />}
    </div>
  )
}
