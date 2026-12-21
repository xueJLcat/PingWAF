import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { staticApi, type DirectoryImport } from '@/api/staticSites'
import type { CreateSiteRequest } from '@/api/types'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'
import { ErrorState } from '@/components/ErrorState'
import { useIngress } from './siteForm'

export interface Source {
  node: string
  directory: string
  digest: string
}
export function SourceFields({
  source,
  change,
  siteId,
  fixed,
  importMode = true,
}: {
  source: Source
  change: (s: Source) => void
  siteId?: string
  fixed?: { directory: string; digest: string }
  importMode?: boolean
}) {
  const { t } = useTranslation()
  const options = useIngress(siteId)
  const node = options.data?.agents.find((n) => n.id === source.node)
  const roots = node?.static_directories ?? {}
  function pick(nodeId: string, directory: string) {
    const selected = options.data?.agents.find((n) => n.id === nodeId)
    change({
      node: nodeId,
      directory,
      digest: fixed?.digest ?? selected?.static_directories?.[directory] ?? '',
    })
  }
  return (
    <div className="space-y-2">
      <Select
        label={t('staticSites.sourceNode')}
        value={source.node}
        onChange={(e) => pick(e.target.value, fixed?.directory ?? '')}
      >
        <option value="">—</option>
        {options.data?.agents.map((n) => (
          <option value={n.id} key={n.id} disabled={importMode && !n.supports_directory_import}>
            {n.name} · {n.id}
            {importMode && !n.supports_directory_import ? ' · ' + t('pages.sites.handlerUpgrade') : ''}
          </option>
        ))}
      </Select>
      {fixed ? (
        <p>
          {fixed.directory} · <code className="break-all">{fixed.digest}</code>
        </p>
      ) : (
        <Select
          label={t('staticSites.directory')}
          value={source.directory}
          onChange={(e) => pick(source.node, e.target.value)}
        >
          <option value="">—</option>
          {Object.entries(roots).map(([id, hash]) => (
            <option key={id} value={id} disabled={!hash}>
              {id} · {hash.slice(0, 16)}
            </option>
          ))}
        </Select>
      )}
      {source.digest && !fixed && <code className="block break-all text-xs">{source.digest}</code>}
      <Link to="/agents?view=directories" className="text-link underline">
        {t('nav.staticDirectories')}
      </Link>
      {options.error && <ErrorState variant="inline" error={options.error} />}
    </div>
  )
}
export function ImportJob({
  jobId,
  onComplete,
  site,
}: {
  jobId: string
  onComplete?: () => void
  site?: CreateSiteRequest
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const [confirmed, confirm] = useState(false)
  const job = useQuery({
    queryKey: ['static-import', jobId],
    queryFn: () => staticApi.job(jobId),
    refetchInterval: (q) =>
      ['ready', 'cancelled', 'failed'].includes(q.state.data?.state ?? '') ? false : 1500,
  })
  const open = useMutation({
    mutationFn: (j: DirectoryImport) =>
      staticApi.create({
        import_id: j.id,
        ...(j.site_id ? { site_id: j.site_id } : {}),
        site,
        confirm_current_source: confirmed,
      }),
    onSuccess: (w) => {
      void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
      onComplete?.()
      navigate('/static-sites/workspaces/' + w.id, { replace: true })
    },
  })
  const cancel = useMutation({
    mutationFn: () => staticApi.cancelImport(jobId),
    onSuccess: () => void job.refetch(),
  })
  const data = job.data
  return (
    <section className="space-y-2 rounded border border-line p-3" aria-label={t('staticSites.importJob')}>
      <p role="status">{data ? t('staticSites.job.' + data.state) : t('common.loading')}</p>
      {data && (
        <p className="break-all">
          {data.agent_id} · {data.directory_id} · {data.tree_digest}
        </p>
      )}
      {data?.error && <p role="alert">{data.error}</p>}
      {data?.state === 'ready' && (
        <>
          <p>{t('staticSites.' + (data.source_kind === 'current_source' ? 'currentSource' : 'snapshot'))}</p>
          {data.source_kind === 'current_source' && (
            <label>
              <input type="checkbox" checked={confirmed} onChange={(e) => confirm(e.target.checked)} />{' '}
              {t('staticSites.confirmSource')}
            </label>
          )}
          <Button
            loading={open.isPending}
            disabled={data.source_kind === 'current_source' && !confirmed}
            onClick={() => open.mutate(data)}
          >
            {t('staticSites.openCopy')}
          </Button>
        </>
      )}
      {data && ['queued', 'reading', 'validating', 'ready'].includes(data.state) && (
        <Button disabled={open.isPending} loading={cancel.isPending} onClick={() => cancel.mutate()}>
          {t('common.cancel')}
        </Button>
      )}
      {(data?.state === 'failed' || data?.state === 'cancelled') && (
        <Link
          className="text-link underline"
          to={data.site_id ? '/static-sites/' + data.site_id : '/static-sites/new'}
        >
          {t('common.back')}
        </Link>
      )}
      {(job.error || cancel.error || open.error) && (
        <ErrorState variant="inline" error={job.error || cancel.error || open.error} />
      )}
    </section>
  )
}
