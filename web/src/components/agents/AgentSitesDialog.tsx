import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery } from '@tanstack/react-query'
import { MagnifyingGlass, Warning } from '@phosphor-icons/react'
import { agentKeys, agentsApi, assignmentSnapshot } from '@/api/agents'
import { ApiError } from '@/api/client'
import { errorMessage } from '@/api/errors'
import type { Agent } from '@/api/types'
import { TlsBadge } from '@/components/ssl/TlsBadge'
import { Badge, Button, Dialog, Input } from '@/components/ui'
import { cn } from '@/lib/utils'

type Props = {
  agent: Agent
  close: () => void
  saved: (agent: Agent) => void
}

export function AgentSitesDialog({ agent, close, saved }: Props) {
  const { t } = useTranslation()
  // A legacy single-site binding limits delivery even with site_scope=all.
  // Show its actual selection until the operator explicitly changes scope.
  const initialScope = agent.site_id ? 'selected' : agent.site_scope
  const [scope, setScope] = useState<Agent['site_scope']>(initialScope)
  const [selected, setSelected] = useState(() => new Set(agent.site_ids))
  const [filter, setFilter] = useState('')
  const options = useQuery({
    queryKey: agentKeys.scope(agent.id),
    queryFn: () => agentsApi.scopeOptions(agent.id),
    staleTime: 0,
  })
  const save = useMutation({
    mutationFn: () => agentsApi.updateSites(agent.id, {
      scope,
      site_ids: scope === 'selected' ? [...selected] : [],
      expected: assignmentSnapshot(agent),
    }),
    onSuccess: saved,
  })
  const stale = save.error instanceof ApiError && save.error.code === 'agent.scope_changed'
  const busy = save.isPending
  const original = new Set(agent.site_ids)
  const dirty = initialScope !== scope || (scope === 'selected' &&
    (original.size !== selected.size || agent.site_ids.some(id => !selected.has(id))))
  const rows = (options.data ?? []).map(site => {
    const ports = site.ingress_port
      ? [site.ingress_protocol + ':' + site.ingress_port, ...(site.additional_ingresses ?? [])]
      : ['http:80', 'https:443']
    // Tag targeting takes precedence over manual assignment. Preserve latent
    // assignments on tagged rows, even during bulk selection.
    const byTags = site.target_tags.length > 0
    const matched = byTags && site.target_tags.some(tag => agent.tags.includes(tag))
    const before = (!agent.site_id || agent.site_id === site.id) &&
      (byTags ? matched : agent.site_scope === 'all' || original.has(site.id))
    const after = byTags ? matched : scope === 'all' || selected.has(site.id)
    const action = after ? before ? 'retain' : 'add' : before ? 'remove' : null
    return { site, ports: ports.join(', '), byTags, after, action }
  })
  const term = filter.trim().toLowerCase()
  const visible = term ? rows.filter(({ site, ports }) =>
    [site.domain, site.name, ports].some(value => value?.toLowerCase().includes(term))) : rows
  const editable = visible.filter(row => !row.byTags)
  const proposed = rows.filter(row => row.after)
  const changes = rows.filter(row => row.action === 'add' || row.action === 'remove')
  const preview = [...changes, ...rows.filter(row => row.action === 'retain')]
  const choose = (ids: string[], checked: boolean) => {
    setSelected(prev => {
      const next = new Set(prev)
      for (const id of ids) {
        if (checked) next.add(id)
        else next.delete(id)
      }
      return next
    })
  }
  return <Dialog open size={scope === 'selected' ? 'wide' : 'md'} onClose={close} dismissible={!busy}
    title={t('pages.agents.sitesTitle', { name: agent.display_name ?? agent.hostname })}
    description={t('pages.agents.sitesDescription')}
    footer={<>
      {save.error && <p role="alert" className="w-full text-sm text-fg-danger [overflow-wrap:anywhere]">
        {stale ? t('pages.agents.scopeChanged') : errorMessage(save.error)}
      </p>}
      <Button variant="ghost" disabled={busy} onClick={close}>{t('common.cancel')}</Button>
      <Button variant="primary" loading={busy} disabled={!dirty || stale || !options.data || options.isError || options.isFetching}
        onClick={() => save.mutate()}>{t('common.save')}</Button>
    </>}>
    <fieldset disabled={busy} className="min-w-0 space-y-3">
      <div className="grid grid-cols-2 rounded-lg border border-line bg-recessed p-0.5" role="radiogroup"
        aria-label={t('pages.agents.siteScope')}>
        {(['all', 'selected'] as const).map(value =>
          <label key={value} className={cn('relative flex min-h-11 cursor-pointer items-center justify-center rounded-md px-2 text-center text-sm font-medium has-focus-visible:ring-2 has-focus-visible:ring-focus',
            scope === value ? 'bg-elevated text-fg shadow-sm' : 'text-fg-subtle hover:text-fg')}>
            <input className="absolute inset-0 size-full cursor-pointer opacity-0" name="node-scope" type="radio" checked={scope === value}
              onChange={() => setScope(value)} />
            {t(value === 'all' ? 'pages.agents.siteScopeAll' : 'pages.agents.siteScopeSelected')}
          </label>)}
      </div>
      <p className="text-xs leading-relaxed text-fg-subtle">
        {t(scope === 'all' ? 'pages.agents.siteScopeAllHint' : 'pages.agents.siteScopeSelectedHint')}
      </p>
      {options.isError ? <p role="alert">{t('pages.siteDetail.deployment.previewError')}{' '}
        <Button size="sm" onClick={() => void options.refetch()}>{t('common.refresh')}</Button></p>
        : options.isPending ? <p role="status">{t('common.loading')}</p>
        : <div className={cn('grid min-w-0 gap-4', scope === 'selected' && 'md:grid-cols-2')}>
          {scope === 'selected' && <div className="min-w-0">
            <Input type="search" aria-label={t('pages.agents.findSite')} placeholder={t('pages.agents.findSite')}
              value={filter} onChange={e => setFilter(e.target.value)} prefixIcon={<MagnifyingGlass />} />
            <div className="flex flex-wrap items-center justify-between gap-x-1 py-1">
              <span className="text-xs tabular-nums text-fg-subtle">{visible.length} / {rows.length}</span>
              <div className="flex flex-wrap">
                {[true, false].map(checked => <Button key={String(checked)} size="sm" variant="ghost"
                  disabled={!editable.some(({ site }) => selected.has(site.id) !== checked)}
                  onClick={() => choose(editable.map(row => row.site.id), checked)}>
                  {checked ? t(term ? 'pages.agents.selectMatches' : 'pages.agents.selectAllSites')
                    : t(term ? 'pages.agents.clearMatches' : 'pages.agents.clearSites')}
                </Button>)}
              </div>
            </div>
            <div className="max-h-64 divide-y divide-line overflow-y-auto rounded-lg border border-line">
              {!visible.length && <p className="p-3 text-sm text-fg-subtle">{t(term ? 'pages.sites.noResults' : 'pages.agents.noSitesAvailable')}</p>}
              {visible.map(({ site, ports, byTags, after }) =>
                <label key={site.id} className={cn('flex min-h-12 items-center gap-2 px-3 py-2 text-sm',
                  byTags ? 'cursor-default' : 'cursor-pointer hover:bg-recessed', after && 'bg-brand-soft/50')}>
                  <input type="checkbox" className="size-4 shrink-0 accent-[var(--color-brand)]" checked={after}
                    disabled={byTags} onChange={e => choose([site.id], e.target.checked)} />
                  <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                    <span className="block font-medium">{site.domain}</span>
                    <span className="block font-mono text-xs text-fg-subtle">{ports}</span>
                    {site.name && site.name !== site.domain && <span className="block text-xs text-fg-subtle">{site.name}</span>}
                    {byTags && <span className="block text-xs text-fg-subtle">{t('pages.agents.byTags')} · {site.target_tags.join(', ')}</span>}
                  </span>
                  <TlsBadge tls={site.tls} />
                </label>)}
            </div>
          </div>}
          <section aria-label={t('pages.siteDetail.deployment.preview')} className="min-w-0 space-y-2">
            <h3 className="text-sm font-semibold">{t('pages.siteDetail.deployment.preview')}</h3>
            <p aria-live="polite" className="text-xs text-fg-subtle">
              {t('pages.agents.scopeTotals', { count: proposed.length, changes: changes.length })}
            </p>
            {proposed.length === 0 && <p className="flex gap-2 rounded-md bg-warning/10 p-2 text-xs">
              <Warning className="size-4 shrink-0" />{t('pages.agents.siteScopeEmptyHint')}
            </p>}
            {preview.length > 0 && <ul className="max-h-72 divide-y divide-line overflow-y-auto rounded-lg border border-line text-sm">
              {preview.map(({ site, ports, action }) => <li key={site.id} className="flex items-start gap-2 px-3 py-2">
                <Badge size="sm" tone={action === 'add' ? 'success' : action === 'remove' ? 'danger' : 'neutral'}>
                  {t('pages.siteDetail.deployment.' + action)}
                </Badge>
                <span className="min-w-0 [overflow-wrap:anywhere]">{site.domain}
                  {site.status !== 'active' && ' · ' + t('status.' + site.status)}
                  <span className="block font-mono text-xs text-fg-subtle">{ports}</span>
                </span>
              </li>)}
            </ul>}
          </section>
        </div>}
    </fieldset>
  </Dialog>
}
