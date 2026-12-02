import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { staticApi, type Workspace, type Preview } from '@/api/staticSites'
import { siteKeys, sitesApi } from '@/api/sites'
import { PageHeader } from '@/components/PageHeader'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'
import { ErrorState } from '@/components/ErrorState'
import { SiteFields } from './SiteFields'
import { formRequest, initialForm, invalidForm, useIngress } from './siteForm'
import { FilesPanel } from './FilesPanel'
import { useUnsavedGuard } from '@/hooks/useUnsavedGuard'

export function WorkspacePage() {
  const { id = '' } = useParams()
  const { t } = useTranslation()
  const w = useQuery({ queryKey: ['workspace', id], queryFn: () => staticApi.workspace(id), retry: false })
  if (w.error) return <ErrorState error={w.error} onRetry={() => void w.refetch()} />
  return w.data ? <Editor key={id} w={w.data} /> : <p>{t('common.loading')}</p>
}
function Editor({ w }: { w: Workspace }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const [dirty, setDirty] = useState(false)
  const [settings, setSettings] = useState<ReturnType<typeof initialForm>>()
  const [approval, setApproval] = useState<Preview & { requestId: string }>()
  const [conflicts, setConflicts] = useState<Awaited<ReturnType<typeof staticApi.rebasePlan>>>()
  const [resolutions, resolve] = useState<Record<string, 'ours' | 'theirs'>>({})
  const [rebaseRevision, setRebaseRevision] = useState(0)
  const guard = useUnsavedGuard(dirty || !!settings)
  useEffect(() => {
    if (!approval) return
    const lifetime = new Date(approval.expires_at).getTime() - Date.now()
    const timer = window.setTimeout(() => setApproval(undefined), Math.max(0, lifetime))
    return () => window.clearTimeout(timer)
  }, [approval])
  const site = useQuery({
    queryKey: siteKeys.detail(w.site_id ?? ''),
    queryFn: () => sitesApi.get(w.site_id!),
    enabled: !!w.site_id,
  })
  const targets = useIngress(w.site_id ?? undefined)
  const base = staticApi.base(w.id)
  const listing = useQuery({
    queryKey: ['entries', base, w.revision],
    queryFn: () => staticApi.entries(w.id),
    placeholderData: keepPreviousData,
  })
  function updated(next: Workspace) {
    client.setQueryData(['workspace', w.id], next)
    setApproval(undefined)
    setConflicts(undefined)
    void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
  }
  const meta = useMutation({
    mutationFn: () => staticApi.metadata(w, formRequest(settings!)),
    onSuccess: (next) => {
      setSettings(undefined)
      updated(next)
    },
  })
  const preview = useMutation({
    mutationFn: () => staticApi.preview(w),
    onMutate: () => setApproval(undefined),
    onSuccess: (p) => setApproval({ ...p, requestId: crypto.randomUUID() }),
  })
  const plan = useMutation({
    mutationFn: () => staticApi.rebasePlan(w),
    onSuccess: (p) => {
      setConflicts(p)
      setRebaseRevision(w.revision)
      resolve({})
      setApproval(undefined)
    },
  })
  const rebase = useMutation({
    mutationFn: () =>
      staticApi.rebase({ ...w, revision: rebaseRevision }, conflicts!.site_token, resolutions),
    onSuccess: updated,
  })
  const publish = useMutation({
    mutationFn: () => staticApi.publish(w, approval!.site_token, approval!.requestId),
    onError: (error) => {
      if ('status' in error && (error.status === 409 || error.status === 412)) setApproval(undefined)
    },
    onSuccess: (result) => {
      void client.invalidateQueries({ queryKey: ['static-sites'] })
      void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
      void client.invalidateQueries({ queryKey: ['sites'] })
      void client.invalidateQueries({ queryKey: ['static-versions', result.site_id] })
      void client.invalidateQueries({ queryKey: ['static-operations', 'list'] })
      navigate('/static-sites/operations/' + result.operation_id, { replace: true })
    },
  })
  const locked =
    meta.isPending || preview.isPending || publish.isPending || rebase.isPending || plan.isPending
  const token = approval?.revision === w.revision && !dirty && !settings ? approval : undefined
  const shown = site.data?.site ?? w.site
  return (
    <div className="space-y-5">
      {guard}
      <PageHeader title={t('staticSites.editFiles')} description={shown?.domain ?? w.id} />
      <Link className="text-link underline" to="/static-sites?tab=drafts">
        {t('staticSites.myDrafts')}
      </Link>
      <p className="break-all text-sm">
        {t('staticSites.revision')} {w.revision} · {t('staticSites.expires')}{' '}
        {new Date(w.expires_at).toLocaleString()}
      </p>
      {!w.site_id && !settings && (
        <Button
          disabled={locked || dirty}
          onClick={() => {
            setSettings(initialForm(w.site))
            setApproval(undefined)
          }}
        >
          {t('staticSites.siteSettings')}
        </Button>
      )}
      {settings && (
        <div className="space-y-3 rounded border border-line p-3">
          <SiteFields form={settings} change={setSettings} />
          <Button
            loading={meta.isPending}
            disabled={invalidForm(settings, targets.data)}
            onClick={() => meta.mutate()}
          >
            {t('common.save')}
          </Button>
          <Button onClick={() => setSettings(undefined)}>{t('common.cancel')}</Button>
        </div>
      )}
      {w.site_id && (
        <Link
          className="block text-link underline"
          target="_blank"
          rel="noopener noreferrer"
          to={'/static-sites/' + w.site_id}
        >
          {t('staticSites.currentVersion')}
        </Link>
      )}
      {w.site_id && (
        <Button disabled={locked || dirty} onClick={() => plan.mutate()}>
          {t('staticSites.rebase')}
        </Button>
      )}
      {conflicts && (
        <section className="space-y-2 rounded border border-line p-3">
          <p>{t('staticSites.rebaseHelp')}</p>
          {conflicts.conflicts.map((path) => (
            <Select
              key={path}
              label={path}
              value={resolutions[path] ?? ''}
              onChange={(e) => {
                const value = e.target.value
                if (value === 'ours' || value === 'theirs') resolve((old) => ({ ...old, [path]: value }))
              }}
            >
              <option value="">—</option>
              <option value="ours">{t('staticSites.useDraft')}</option>
              <option value="theirs">{t('staticSites.usePublished')}</option>
            </Select>
          ))}
          <Button
            loading={rebase.isPending}
            disabled={dirty || conflicts.conflicts.some((path) => !resolutions[path])}
            onClick={() => rebase.mutate()}
          >
            {t('common.confirm')}
          </Button>
          <Button onClick={() => setConflicts(undefined)}>{t('common.cancel')}</Button>
        </section>
      )}
      {listing.data && (
        <FilesPanel
          base={base}
          contents={listing.data}
          workspace={w}
          busy={locked || !!settings || listing.isPlaceholderData}
          onDirty={setDirty}
          onSaved={updated}
        />
      )}
      {listing.data && (
        <div>
          <h2 className="font-semibold">{t('staticSites.changes')}</h2>
          {listing.data.changes.length === 0 ? (
            <p>{t('staticSites.noChanges')}</p>
          ) : (
            <ul>
              {listing.data.changes.map((c) => (
                <li className="break-all text-sm" key={c.change + c.path}>
                  {t('staticSites.change.' + c.change)} · {c.from && c.from + ' → '}
                  {c.path}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      <Button
        disabled={dirty || !!settings || publish.isPending || (!w.site_id && !w.site)}
        loading={preview.isPending}
        onClick={() => preview.mutate()}
      >
        {t('staticSites.preview')}
      </Button>
      {token && (
        <section className="space-y-3 rounded border border-line p-3">
          <iframe
            src={token.url}
            sandbox=""
            referrerPolicy="no-referrer"
            title={t('staticSites.preview')}
            className="h-60 w-full border"
          />
          <p className="break-all">
            {token.site.domain} · {token.site.alternate_domains?.join(', ')} ·{' '}
            {token.site.ingress_protocol?.toUpperCase()} {token.site.ingress_port} ·{' '}
            {token.site.additional_ingresses?.join(', ')}
          </p>
          <h3>{t('staticSites.targets')}</h3>
          <ul>
            {token.targets.map((n) => (
              <li key={n.node_id}>
                {n.name} · {n.node_id} ·{' '}
                {n.entries.map((e) => e.protocol.toUpperCase() + ' ' + e.port).join(', ')}
              </li>
            ))}
          </ul>
          {token.targets.length === 0 && <p>{t('staticSites.unassigned')}</p>}
          <Button variant="primary" loading={publish.isPending} onClick={() => publish.mutate()}>
            {t('staticSites.publish')}
          </Button>
        </section>
      )}
      {[
        listing.error,
        meta.error,
        preview.error,
        publish.error,
        targets.error,
        site.error,
        plan.error,
        rebase.error,
      ]
        .filter(Boolean)
        .map((e, i) => (
          <ErrorState key={i} error={e} variant="inline" />
        ))}
    </div>
  )
}
