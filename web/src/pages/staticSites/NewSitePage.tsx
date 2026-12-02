import { useState } from 'react'
import { useLocation, useNavigate, useSearchParams, Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/PageHeader'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'
import { Input } from '@/components/ui/Input'
import { ErrorState } from '@/components/ErrorState'
import { staticApi } from '@/api/staticSites'
import { sitesApi } from '@/api/sites'
import { SiteFields } from './SiteFields'
import { formRequest, initialForm, invalidForm, useIngress } from './siteForm'
import { SourceFields, ImportJob } from './DirectoryImport'
import type { CreateSiteRequest } from '@/api/types'

export function NewSitePage() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const [form, setForm] = useState(() => initialForm())
  const [mode, setMode] = useState(params.has('directory') ? 'directory' : 'files')
  const [file, setFile] = useState<File>()
  const [source, setSource] = useState({
    node: params.get('node') ?? '',
    directory: params.get('directory') ?? '',
    digest: params.get('digest') ?? '',
  })
  const job = params.get('import')
  const resume = useLocation().state as { site?: CreateSiteRequest } | null
  const [review, setReview] = useState(false)
  const options = useIngress()
  const action = useMutation({
    mutationFn: async () => {
      const site = formRequest(form)
      if (mode === 'directory') {
        const result = await sitesApi.create({
          ...site,
          site_handler: { kind: 'static', directory_id: source.directory, digest: source.digest },
        })
        void client.invalidateQueries({ queryKey: ['sites'] })
        void client.invalidateQueries({ queryKey: ['static-sites'] })
        void client.invalidateQueries({ queryKey: ['static-operations', 'list'] })
        navigate('/static-sites/' + result.id)
        return
      }
      if (mode === 'copy') {
        const result = await staticApi.startImport({
          agent_id: source.node,
          directory_id: source.directory,
          tree_digest: source.digest,
        })
        navigate('?import=' + result.id, { state: { site } })
        return
      }
      let uploadId: string | undefined
      try {
        if (file && mode === 'zip') uploadId = (await sitesApi.uploadArchive(file)).id
        const w = await staticApi.create({ site, upload_id: uploadId })
        void client.invalidateQueries({ queryKey: ['static-drafts-list'] })
        navigate('/static-sites/workspaces/' + w.id)
      } finally {
        if (uploadId) void sitesApi.discardArchive(uploadId).catch(() => undefined)
      }
    },
  })
  const assigned = (options.data?.agents ?? []).filter(
    (n) => n.automatic || form.ingress.agents?.includes(n.id),
  )
  const directMismatch =
    mode === 'directory' && assigned.some((n) => n.static_directories?.[source.directory] !== source.digest)
  const disabled =
    invalidForm(form, options.data) ||
    (mode === 'zip' && !file) ||
    (['copy', 'directory'].includes(mode) && !source.digest) ||
    directMismatch
  return (
    <div className="max-w-3xl space-y-4">
      <PageHeader title={t('staticSites.newSite')} />
      <Link to="/static-sites" className="text-link underline">
        {t('staticSites.title')}
      </Link>
      {job ? (
        <ImportJob key={job} jobId={job} site={resume?.site} />
      ) : (
        <>
          <fieldset
            disabled={action.isPending}
            className="space-y-3"
            onChange={() => {
              setReview(false)
              action.reset()
            }}
          >
            <SiteFields form={form} change={setForm} archive={mode !== 'directory'} />
            <Select
              label={t('staticSites.source')}
              value={mode}
              onChange={(e) => {
                setMode(e.target.value)
                setFile(undefined)
              }}
            >
              {['files', 'zip', 'directory', 'copy'].map((k) => (
                <option key={k} value={k}>
                  {t('staticSites.mode.' + k)}
                </option>
              ))}
            </Select>
            {mode === 'zip' && (
              <Input
                type="file"
                accept=".zip,application/zip"
                label={t('pages.sites.uploadZip')}
                onChange={(e) => setFile(e.target.files?.[0])}
              />
            )}
            {['directory', 'copy'].includes(mode) && (
              <SourceFields source={source} change={setSource} importMode={mode === 'copy'} />
            )}
            {directMismatch && <p role="alert">{t('pages.sites.directoryMismatch')}</p>}
          </fieldset>
          {review && (
            <section className="space-y-1 rounded border border-line p-2">
              <p>
                {form.domain} · {form.ingress.listener} · {form.ingress.additional?.join(', ')}
              </p>
              <p>
                {source.directory} · {source.digest}
              </p>
              {assigned.map((n) => (
                <p key={n.id}>
                  {n.name} · {n.id}
                </p>
              ))}
            </section>
          )}
          <Button
            variant="primary"
            disabled={disabled}
            loading={action.isPending}
            onClick={() => {
              if (mode === 'directory' && !review) setReview(true)
              else action.mutate()
            }}
          >
            {t(
              'staticSites.' +
                (mode === 'directory'
                  ? review
                    ? 'create'
                    : 'review'
                  : mode === 'copy'
                    ? 'importJob'
                    : 'startDraft'),
            )}
          </Button>
          {action.error && <ErrorState variant="inline" error={action.error} />}
        </>
      )}
    </div>
  )
}
