import { useRef, useState } from 'react'
import { UploadSimple } from '@phosphor-icons/react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Card, CardBody } from '@/components/ui/Card'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Input } from '@/components/ui/Input'
import { PageHeader } from '@/components/PageHeader'
import { ErrorState } from '@/components/ErrorState'
import { useCanWrite } from '@/hooks'

interface Database { path: string; path_from_env: boolean; active: boolean; configured: boolean; database_type: string | null; error: string | null }
interface Names { path: string; operator_path: string | null; entries: number; error: string | null }

export function AsnDataPage() {
  const { t } = useTranslation()
  const canWrite = useCanWrite()
  return (
    <div className="min-w-0 animate-slide-up">
      <PageHeader title={t('nav.asnData')} description={t('pages.asnData.description')} />
      <AsnDataCard canWrite={canWrite} />
    </div>
  )
}

function AsnDataCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const db = useQuery({ queryKey: ['asn', 'database'], queryFn: () => api.get<Database>('/asn/database') })
  const names = useQuery({ queryKey: ['asn', 'names'], queryFn: () => api.get<Names>('/asn/names') })
  const [mmdb, setMmdb] = useState<File | null>(null)
  const [tsv, setTsv] = useState<File | null>(null)
  const [preview, setPreview] = useState<{ bytes: Blob; count: number } | null>(null)
  const [confirm, setConfirm] = useState<'database' | 'remove-db' | 'restore' | null>(null)
  const dbFile = useRef<HTMLInputElement>(null)
  const namesFile = useRef<HTMLInputElement>(null)
  const action = useMutation({
    mutationFn: async (kind: 'database' | 'remove-db' | 'preview' | 'apply' | 'restore') => {
      if (kind === 'preview') {
        if (!tsv) throw new Error(t('pages.asnData.readError'))
        if (tsv.size > 16 * 1024 * 1024) throw new Error(t('pages.asnData.tooLarge'))
        let bytes: Blob
        try {
          bytes = new Blob([await tsv.arrayBuffer()], { type: tsv.type })
        } catch {
          throw new Error(t('pages.asnData.readError'))
        }
        const count = await api.post<number>('/asn/names/preview', bytes)
        setPreview({ bytes, count })
        return
      }
      if (kind === 'database') {
        if (!mmdb) throw new Error(t('pages.asnData.readError'))
        const body = new FormData()
        body.set('file', mmdb)
        await api.post('/asn/database', body)
      } else if (kind === 'apply') {
        if (!preview) throw new Error(t('pages.asnData.validateAgain'))
        await api.put('/asn/names', preview.bytes)
        setPreview(null)
      } else if (kind === 'restore') {
        await api.delete('/asn/names')
        setPreview(null)
      } else if (kind === 'remove-db') {
        await api.delete('/asn/database')
      }
      if (kind === 'database' || kind === 'remove-db') {
        setMmdb(null)
        if (dbFile.current) dbFile.current.value = ''
      } else {
        setTsv(null)
        if (namesFile.current) namesFile.current.value = ''
      }
      await client.invalidateQueries({ queryKey: ['asn'] })
    },
    onMutate: kind => {
      if (kind === 'preview') setPreview(null)
    },
    onSettled: () => setConfirm(null),
  })
  function selectDatabase(file: File | null) {
    setMmdb(file)
    action.reset()
  }
  function selectNames(file: File | null) {
    setTsv(file)
    setPreview(null)
    action.reset()
  }
  const busy = action.isPending || !canWrite
  const databaseAction = action.variables === 'database' || action.variables === 'remove-db'
  const feedback = action.isError ? (
    <p role="alert" className="break-words text-sm text-fg-danger">{action.error.message}</p>
  ) : (action.isPending || action.isSuccess) && (
    <p role="status" className="text-sm text-fg-subtle">
      {action.isPending ? t('pages.asnData.processing') :
        action.variables === 'preview' ? t('pages.asnData.validated') : t('pages.asnData.updated')}
    </p>
  )
  const actions = 'flex flex-wrap gap-2 [&_button]:min-h-11 sm:[&_button]:min-h-9'
  const confirmDisabled = busy || (confirm === 'restore' ? !names.isSuccess
    : !db.isSuccess || (confirm === 'database' ? !mmdb : !db.data.configured || db.data.path_from_env))
  return <Card className="min-w-0">
    <CardBody className="grid min-w-0 grid-cols-1 gap-5 text-sm">
      {db.isError && <ErrorState variant="inline" error={db.error} retrying={db.isFetching} onRetry={() => void db.refetch()} />}
      <fieldset disabled={busy || !db.isSuccess} className="grid min-w-0 grid-cols-1 gap-3">
        <legend className="mb-2 text-base font-semibold text-fg-strong">{t('pages.asnData.database')}</legend>
        {db.isPending && <p role="status">{t('common.loading')}</p>}
        {db.isSuccess && <p className="break-all">{db.data.active ? db.data.database_type : t('pages.asnData.inactive')} · {db.data.path}</p>}
        {db.data?.active && db.data.database_type?.startsWith('DBIP-') && (
          <a className="w-fit text-xs text-fg-subtle underline" href="https://db-ip.com" target="_blank" rel="noreferrer">
            IP Geolocation by DB-IP
          </a>
        )}
        {db.data?.error && <div className="space-y-1">
          <p role="alert">{!db.data.configured && db.data.error.includes('(os error 2)')
            ? t('pages.asnData.missing') : t('pages.asnData.unavailable')}</p>
          <details className="text-fg-subtle"><summary className="pw-touch-target cursor-pointer content-center">{t('pages.asnData.details')}</summary>
            <p className="break-all">{db.data.error}</p>
          </details>
        </div>}
        {db.data?.path_from_env && <p>{t('pages.asnData.operatorWarning')}</p>}
        <Input ref={dbFile} label={t('pages.asnData.selectDatabase')} type="file" accept=".mmdb"
          containerClassName="min-w-0" onClick={e => { e.currentTarget.value = ''; selectDatabase(null) }}
          onChange={e => selectDatabase(e.target.files?.[0] ?? null)} />
        <div className={actions}>
          <Button variant="primary" icon={<UploadSimple weight="duotone" className="h-4 w-4" />} disabled={!mmdb}
            onClick={() => db.data?.path_from_env ? setConfirm('database') : action.mutate('database')}>
            {t('pages.asnData.install')}
          </Button>
          <Button disabled={!db.data?.configured || db.data.path_from_env} onClick={() => setConfirm('remove-db')}>
            {t('pages.asnData.remove')}
          </Button>
        </div>
        {databaseAction && feedback}
      </fieldset>
      {names.isError && <ErrorState variant="inline" error={names.error} retrying={names.isFetching} onRetry={() => void names.refetch()} />}
      <fieldset disabled={busy || !names.isSuccess} className="grid min-w-0 grid-cols-1 gap-3 border-t border-line pt-3">
        <legend className="pr-3 text-base font-semibold text-fg-strong">{t('pages.asnData.names')}</legend>
        {names.isPending && <p role="status">{t('common.loading')}</p>}
        {names.isSuccess && <p className="break-all">{t('pages.asnData.entries', { entries: names.data.entries })} · {names.data.path}</p>}
        {names.data?.error && <p role="alert" className="break-all text-fg-danger">{names.data.error}</p>}
        <p className="break-words text-fg-subtle">
          {names.data?.operator_path ? t('pages.asnData.operatorBase', { path: names.data.operator_path }) : t('pages.asnData.base')}
          {' '}{t('pages.asnData.format')}
        </p>
        <Input ref={namesFile} label={t('pages.asnData.selectNames')} type="file" accept=".tsv,.txt"
          containerClassName="min-w-0" onClick={e => { e.currentTarget.value = ''; selectNames(null) }}
          onChange={e => selectNames(e.target.files?.[0] ?? null)} />
        {preview && <p>{t('pages.asnData.preview', { entries: preview.count })}</p>}
        <div className={actions}>
          <Button variant="secondary" disabled={!tsv} onClick={() => action.mutate('preview')}>{t('pages.asnData.validate')}</Button>
          <Button variant="primary" disabled={!preview} onClick={() => action.mutate('apply')}>{t('pages.asnData.apply')}</Button>
          <Button disabled={!names.data?.entries && !names.data?.error} onClick={() => setConfirm('restore')}>{t('pages.asnData.restore')}</Button>
        </div>
        {!databaseAction && feedback}
      </fieldset>
      <ConfirmDialog open={!!confirm} loading={action.isPending} disabled={confirmDisabled}
        title={t(confirm === 'database' ? 'pages.asnData.replaceConfirm' : confirm === 'remove-db' ? 'pages.asnData.removeConfirm' : 'pages.asnData.restoreConfirm')}
        description={<span className="break-all">{confirm === 'restore' ? names.data?.path : db.data?.path}</span>}
        onClose={() => setConfirm(null)} onConfirm={() => confirm && action.mutate(confirm)} />
    </CardBody>
  </Card>
}
