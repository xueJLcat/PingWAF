import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { staticApi, releasePath, type Workspace } from '@/api/staticSites'
import { apiClient } from '@/api/client'
import { siteKeys, sitesApi } from '@/api/sites'
import type { CreateSiteRequest, Site } from '@/api/types'
import { useCanWrite } from '@/hooks'
import { useUnsavedGuard } from '@/hooks/useUnsavedGuard'
import { SiteDeploymentPanel } from '@/components/SiteDeploymentPanel'
import { PageHeader } from '@/components/PageHeader'
import { Select } from '@/components/ui/Select'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { ErrorState } from '@/components/ErrorState'
import { SiteFields } from './SiteFields'
import { formRequest, initialForm, invalidForm, useIngress } from './siteForm'
import { FilesPanel } from './FilesPanel'
import { SourceFields, ImportJob, type Source } from './DirectoryImport'
import { download } from './fileText'

type Intent =
  | { kind: 'edit'; token: string; initial: ReturnType<typeof initialForm> }
  | { kind: 'directory'; token: string }
  | { kind: 'delete'; preview: Awaited<ReturnType<typeof staticApi.deletion>> }
export function StaticSitePage() {
  const { siteId = '' } = useParams()
  const { t } = useTranslation()
  const site = useQuery({ queryKey: siteKeys.detail(siteId), queryFn: () => sitesApi.get(siteId) })
  if (!site.data) {
    return site.error ? <ErrorState error={site.error} onRetry={() => void site.refetch()} /> : <p>{t('common.loading')}</p>
  }
  const kind = site.data.site.site_handler?.kind
  if (kind !== 'zip' && kind !== 'static')
    return <Link to={'/sites/' + siteId + '/basic'}>{t('nav.sites')}</Link>
  return (
    <>
      {site.error && <ErrorState variant="inline" error={site.error} onRetry={() => void site.refetch()} />}
      <Content key={siteId} site={site.data.site} />
    </>
  )
}
function Content({ site }: { site: Site }) {
  const canWrite = useCanWrite()
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const handler = site.site_handler!
  const current = handler.kind === 'zip' || handler.kind === 'static' ? handler.digest : ''
  const currentDir = handler.kind === 'static' ? handler.directory_id : null
  const [choice, choose] = useState('')
  const [intent, prompt] = useState<Intent>()
  const [form, setForm] = useState(() => initialForm(site as Partial<CreateSiteRequest>))
  const guard = useUnsavedGuard(intent?.kind === 'edit' && form !== intent.initial)
  const [source, setSource] = useState<Source>({ node: '', directory: currentDir ?? '', digest: current })
  const [params, setParams] = useSearchParams()
  const jobId = params.get('import')
  const versions = useQuery({
    queryKey: ['static-versions', site.id],
    queryFn: () => sitesApi.archiveVersions(site.id),
    enabled: canWrite,
  })
  const keyOf = (dir: string | null, hash: string) => (dir ?? '') + '/' + hash
  const selection = choice || keyOf(currentDir, current)
  const version = versions.data?.find((v) => keyOf(v.directory_id, v.digest) === selection)
  const digest = version?.digest ?? current
  const directory = version ? version.directory_id : currentDir
  const base = releasePath(site.id, digest)
  const manifest = useQuery({
    queryKey: ['entries', base],
    queryFn: () => staticApi.released(site.id, digest),
    enabled: canWrite && !!digest && !directory,
  })
  const options = useIngress(site.id, canWrite)
  const op = useMutation({ mutationFn: (fn: () => Promise<void>) => fn() })
  const busy = op.isPending || intent?.kind === 'edit'
  function opened(w: Workspace) {
    void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
    navigate('/static-sites/workspaces/' + w.id)
  }
  function invalidate() {
    void client.invalidateQueries({ queryKey: ['static-operations', 'list'] })
    void client.invalidateQueries({ queryKey: ['static-sites'] })
    void client.invalidateQueries({ queryKey: ['sites'] })
    void client.invalidateQueries({ queryKey: ['static-versions', site.id] })
    prompt(undefined)
  }
  function startEdit() {
    op.mutate(async () => {
      const { token } = await staticApi.token(site.id)
      const latest = (await sitesApi.get(site.id)).site
      const initial = initialForm(latest as Partial<CreateSiteRequest>)
      setForm(initial)
      prompt({ kind: 'edit', token, initial })
    })
  }
  async function downloadRelease() {
    const archive = await apiClient.get<Blob>(base + '/archive', { rawBlob: true })
    download(archive, site.domain + '-' + digest.slice(0, 12) + '.zip')
  }
  return (
    <div className="space-y-5">
      {guard}
      <PageHeader title={site.name} description={site.domain} />
      <div className="flex flex-wrap gap-4">
        <Link to="/static-sites" className="text-link underline">
          {t('staticSites.title')}
        </Link>
        <Link to={'/sites/' + site.id + '/basic'} className="text-link underline">
          {t('staticSites.siteSettings')}
        </Link>
      </div>
      <p className="break-all">
        {t('staticSites.source')} · {t('staticSites.mode.' + (currentDir ? 'directory' : 'zip'))} {currentDir}{' '}
        · {t('staticSites.currentVersion')} <code>{current}</code>
      </p>
      <SiteDeploymentPanel siteId={site.id} />
      {canWrite && (
        <>
          <div className="flex flex-wrap gap-2">
            <Button disabled={op.isPending || !!intent || !!jobId} onClick={startEdit}>
              {t('staticSites.editSite')}
            </Button>
            <Button
              variant="danger"
              disabled={op.isPending || !!intent}
              onClick={() =>
                op.mutate(async () => {
                  prompt({ kind: 'delete', preview: await staticApi.deletion(site.id) })
                })
              }
            >
              {t('staticSites.deleteSite')}
            </Button>
          </div>
          {intent?.kind === 'edit' && (
            <fieldset disabled={op.isPending} className="min-w-0 max-w-3xl space-y-3 rounded border border-line p-3">
              <SiteFields siteId={site.id} form={form} change={setForm} archive={!currentDir} />
              <Select
                label={t('common.status')}
                value={form.ingress.paused ? 'paused' : 'active'}
                onChange={(e) =>
                  setForm({ ...form, ingress: { ...form.ingress, paused: e.target.value === 'paused' } })
                }
              >
                {['active', 'paused'].map((s) => (
                  <option value={s} key={s}>
                    {t('status.' + s)}
                  </option>
                ))}
              </Select>
              {op.error && <ErrorState error={op.error} variant="inline" />}
              <Button
                variant="primary"
                loading={op.isPending}
                disabled={invalidForm(form, options.data)}
                onClick={() =>
                  op.mutate(async () => {
                    await staticApi.update(
                      site.id,
                      { ...formRequest(form), status: form.ingress.paused ? 'paused' : 'active' },
                      intent.token,
                    )
                    invalidate()
                  })
                }
              >
                {t('common.save')}
              </Button>{' '}
              <Button onClick={() => { op.reset(); prompt(undefined) }}>{t('common.cancel')}</Button>
            </fieldset>
          )}
          {intent?.kind === 'delete' && (
            <Dialog
              open
              title={t('staticSites.deleteSite')}
              description={site.domain}
              dismissible={!op.isPending}
              onClose={() => { op.reset(); prompt(undefined) }}
            >
              {op.error && <ErrorState error={op.error} variant="inline" />}
              <p>
                {t('staticSites.deletionCounts', {
                  versions: intent.preview.versions,
                  drafts: intent.preview.drafts,
                })}
              </p>
              {intent.preview.targets.map((n) => (
                <p key={n.node_id}>
                  {n.name} · {n.node_id} · {n.entries.map((e) => e.protocol + ':' + e.port).join(', ')}
                </p>
              ))}
              {!currentDir && (
                <Button
                  disabled={op.isPending}
                  onClick={() =>
                    op.mutate(async () => {
                      const blob = await apiClient.get<Blob>(releasePath(site.id, current) + '/archive', {
                        rawBlob: true,
                      })
                      download(blob, site.domain + '.zip')
                    })
                  }
                >
                  {t('staticSites.downloadZip')}
                </Button>
              )}
              <Button
                variant="danger"
                loading={op.isPending}
                onClick={() =>
                  op.mutate(async () => {
                    const result = await staticApi.deleteSite(site.id, intent.preview.token)
                    invalidate()
                    navigate('/static-sites/operations/' + result.operation_id)
                  })
                }
              >
                {t('common.confirm')}
              </Button>{' '}
              <Button disabled={op.isPending} onClick={() => { op.reset(); prompt(undefined) }}>
                {t('common.cancel')}
              </Button>
            </Dialog>
          )}
          {versions.data && (
            <Select
              label={t('pages.sites.publishedVersions')}
              disabled={busy}
              value={selection}
              onChange={(e) => {
                choose(e.target.value)
                prompt(undefined)
                setSource({ node: '', directory: '', digest: '' })
                setParams({})
              }}
            >
              {versions.data.map((v) => (
                <option key={keyOf(v.directory_id, v.digest)} value={keyOf(v.directory_id, v.digest)}>
                  {v.directory_id ?? 'ZIP'} · {new Date(v.published_at).toLocaleString()} ·{' '}
                  {v.digest.slice(0, 16)}
                </option>
              ))}
            </Select>
          )}
          {jobId && <ImportJob key={jobId} jobId={jobId} />}
          {directory ? (
            <section className="max-w-3xl space-y-2">
              <h2>{t('staticSites.mode.copy')}</h2>
              {!jobId && (
                <>
                  <SourceFields
                    siteId={site.id}
                    fixed={{ directory, digest }}
                    source={{ ...source, directory, digest }}
                    change={setSource}
                  />
                  <Button
                    disabled={!source.node || busy}
                    onClick={() =>
                      op.mutate(async () => {
                        const j = await staticApi.startImport({
                          site_id: site.id,
                          agent_id: source.node,
                          directory_id: directory,
                          tree_digest: digest,
                        })
                        setParams({ import: j.id })
                      })
                    }
                  >
                    {t('staticSites.importJob')}
                  </Button>
                </>
              )}
              {selection !== keyOf(currentDir, current) && (
                <Button
                  disabled={busy}
                  onClick={() =>
                    op.mutate(async () => {
                      if (intent?.kind !== 'directory') {
                        prompt({ kind: 'directory', token: (await staticApi.token(site.id)).token })
                        return
                      }
                      await staticApi.update(
                        site.id,
                        { site_handler: { kind: 'static', directory_id: directory, digest, rollback: true } },
                        intent.token,
                      )
                      choose('')
                      invalidate()
                    })
                  }
                >
                  {t(intent?.kind === 'directory' ? 'common.confirm' : 'staticSites.restoreDirectory')}
                </Button>
              )}
            </section>
          ) : (
            <>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() =>
                    op.mutate(async () =>
                      opened(await staticApi.create({ site_id: site.id, source_digest: digest })),
                    )
                  }
                >
                  {t(
                    selection === keyOf(currentDir, current)
                      ? 'staticSites.editFiles'
                      : 'staticSites.restoreDraft',
                  )}
                </Button>
                <Button disabled={busy} onClick={() => op.mutate(downloadRelease)}>{t('staticSites.downloadZip')}</Button>
              </div>
              {manifest.data && <FilesPanel key={base} base={base} contents={manifest.data} />}
            </>
          )}
        </>
      )}
      {[(!intent || intent.kind === 'directory') && op.error, versions.error, manifest.error].filter(Boolean).map((e, i) => (
        <ErrorState key={i} error={e} variant="inline" />
      ))}
    </div>
  )
}
