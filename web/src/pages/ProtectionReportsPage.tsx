import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { apiClient, ApiError } from '@/api/client'
import { sitesApi } from '@/api/sites'
import { ErrorState } from '@/components/ErrorState'
import { Badge } from '@/components/ui/Badge'
import { Table } from '@/components/ui/Table'
import { Button } from '@/components/ui/Button'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Input } from '@/components/ui/Input'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { EmptyState } from '@/components/ui/EmptyState'
import { PageHeader } from '@/components/PageHeader'
import { Card, CardBody } from '@/components/ui/Card'
import { Download, FileText, Monitor, Trash, X } from '@phosphor-icons/react'
import { formatSiteAddress } from '@/lib/format'
import { useCanWrite, useNow } from '@/hooks'
import { useAuthStore } from '@/stores/authStore'

type Job = { from: string; to: string; timezone: string; id: string; created_at: string; status: string; error: string | null }
type Measures = { requests: number | null; blocked: number | null; challenged: number | null }
type Row = Measures & { site: string; domain: string; bucket: string; local_time: string; covered: boolean }
type Live = { generated_at: string; metrics: Row[]; nodes: { id: string; name: string; heartbeat: string | null; online: boolean }[] }
const measures = ['requests', 'blocked', 'challenged'] as const
const pageSize = 40
const blank = (): Measures => ({ requests: null, blocked: null, challenged: null })
function totals(target: Measures, row: Measures) {
  for (const key of measures) {
    if (row[key] !== null) target[key] = (target[key] ?? 0) + row[key]
  }
}

function reportInterval(job: Job, locale: string) {
  try {
    const local = new Intl.DateTimeFormat(locale, {dateStyle:'short',timeStyle:'short',timeZone:job.timezone})
    return local.formatRange(new Date(job.from),new Date(job.to)) + ' · ' + job.timezone
  } catch {
    return job.from + ' – ' + job.to
  }
}

function localTime(date: Date) {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0,16)
}

export function ProtectionReportsPage({ live = false }: { live?: boolean }) {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage || i18n.language
  const label = (key: string) => t('pages.reports.' + key)
  const navigate = useNavigate()
  const canWrite = useCanWrite()
  const client = useQueryClient()
  const user = useAuthStore(s => s.user?.id)
  const panel = useRef<HTMLElement>(null)
  const [fullscreen, setFullscreen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<Job | null>(null)
  const remove = useMutation({
    mutationFn: (id: string) => apiClient.delete<void>(`/reports/${id}`),
    onSuccess: async () => {
      setDeleteTarget(null)
      await client.invalidateQueries({queryKey: ['report-jobs', user]})
    },
  })
  useEffect(() => {
    const update = () => setFullscreen(document.fullscreenElement === panel.current)
    document.addEventListener('fullscreenchange', update)
    return () => document.removeEventListener('fullscreenchange', update)
  }, [])
  const [page, setPage] = useState(1)
  const [chosen, setChosen] = useState<Record<string, string> | null>(null)
  const [timezone, setTimezone] = useState(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')
  const [from, setFrom] = useState(() => localTime(new Date(Date.now()-3600000)))
  const [to, setTo] = useState(() => localTime(new Date()))
  const sites = useQuery({queryKey:['report-site-options', user,page],queryFn:()=>sitesApi.list({page,page_size:pageSize})})
  const emptyScope = sites.isSuccess && sites.data.total === 0
  const firstSite = sites.data?.items[0]
  // Retain the selection across pages, including removed sites. Never silently
  // replace an explicit selection with a different site after a refresh.
  const addresses = { ...(chosen ?? (firstSite ? { [firstSite.id]: formatSiteAddress(firstSite) } : {})) }
  for (const site of sites.data?.items ?? []) {
    if (Object.hasOwn(addresses, site.id)) addresses[site.id] = formatSiteAddress(site)
  }
  const ids = Object.keys(addresses).sort()
  function chooseSite(id: string, address: string, checked: boolean) {
    const next = { ...addresses }
    if (checked) next[id] = address
    else delete next[id]
    setChosen(next)
  }
  const changePage = (next: number) => {
    setChosen(addresses)
    setPage(next)
  }
  const start = Date.parse(from)
  const end = Date.parse(to)
  const now = useNow(5000)
  const rangeError = !Number.isFinite(start) || !Number.isFinite(end) ? label('invalidTime')
    : start >= end ? label('rangeOrder')
    : end - start > 7 * 86400000 ? label('rangeLimit')
    : end > now + 30000 ? label('future') : ''
  const selection = {sites:ids, timezone}
  let validZone = false
  try { new Intl.DateTimeFormat('en', { timeZone: timezone }); validZone = timezone.length <= 80 } catch { /* Editing an incomplete IANA name. */ }
  const [error,setError]=useState('')
  const jobs=useQuery({queryKey:['report-jobs', user],queryFn:()=>apiClient.get<Job[]>('/reports'),enabled:!live,refetchInterval:5000})
  const screen=useQuery({queryKey:['report-screen',user,ids,timezone],queryFn:()=>apiClient.post<Live>('/reports/live',selection),
    enabled:live && !emptyScope && ids.length>0 && validZone,refetchInterval:15000,refetchIntervalInBackground:false,retry:false})
  const create=useMutation({mutationFn:()=>apiClient.post<string>('/reports',{...selection,from:new Date(from).toISOString(),to:new Date(to).toISOString()}),
    onSuccess:()=>client.invalidateQueries({queryKey:['report-jobs',user]})})
  const denied = emptyScope || [sites.error, screen.error].some(err =>
    err instanceof ApiError && [401, 403, 404].includes(err.status))
  const scopeKey=JSON.stringify([user,ids,timezone])
  const [lastOnline,setLastOnline]=useState<{scope:string;value:Live}>()
  if (denied && lastOnline) {
    setLastOnline(undefined)
  } else if (!denied && screen.data?.nodes.length && screen.data.nodes.every(node => node.online) &&
    (lastOnline?.scope !== scopeKey || lastOnline.value !== screen.data)) {
    setLastOnline({scope: scopeKey, value: screen.data})
  }
  const offline=screen.data?.nodes.some(n=>!n.online)
  const allOffline = offline && screen.data?.nodes.every(n=>!n.online)
  const snapshot = allOffline && lastOnline?.scope === scopeKey ? lastOnline.value : undefined
  const data = denied ? undefined : snapshot ?? screen.data
  const buckets=new Map<string,{label:string;covered:boolean} & Measures>()
  const ranked=new Map<string,{id:string;domain:string;covered:boolean} & Measures>()
  const summary = blank()
  const incomplete = data?.metrics.some(row => !row.covered || measures.some(key => row[key] === null))
  for(const row of data?.metrics ?? []){
    totals(summary,row)
    const bucket=buckets.get(row.bucket)??{...blank(),label:row.local_time.slice(11),covered:true}
    const site=ranked.get(row.site)??{...blank(),id:row.site,domain:row.domain,covered:true}
    totals(bucket,row);totals(site,row);bucket.covered&&=row.covered;site.covered&&=row.covered
    buckets.set(row.bucket,bucket);ranked.set(row.site,site)
  }
  const download = useMutation({
    mutationFn: async ({id, format}: {id:string; format:string}) => {
      const blob=await apiClient.get<Blob>(`/reports/${id}/${format}`,{rawBlob:true})
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `pingwaf-${id}.${format}`
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    },
  })
  const selected = t('pages.reports.selected', { total: ids.length })
  const stale = offline || screen.isError || (data && now - Date.parse(data.generated_at) > 45000)
  const canQuery = !emptyScope && ids.length > 0 && validZone
  const jobsTitle = label('jobs')
  const rankings = [...ranked.values()].sort((a, b) => (b.requests ?? -1) - (a.requests ?? -1))

  return <section ref={panel} className="min-w-0 space-y-5 text-fg [overflow-wrap:anywhere] fullscreen:overflow-auto fullscreen:bg-base fullscreen:p-4">
    <PageHeader title={t(live ? 'nav.liveProtection' : 'nav.protectionReports')} actions={
      live && document.fullscreenEnabled && <Button className="pw-touch-target" onClick={() => {
        setError('')
        void (fullscreen ? document.exitFullscreen() : panel.current?.requestFullscreen())?.catch(e => setError(e.message))
      }}>{label(fullscreen ? 'exit' : 'fullscreen')}</Button>
    } />
    {error && <p role="alert" className="text-sm text-fg-danger">{error}</p>}
    {sites.isError && <ErrorState variant="inline" title={label('scope')} error={sites.error}
      retrying={sites.isFetching} onRetry={() => void sites.refetch()} />}
    {emptyScope ? <Card padded><EmptyState icon={live ? <Monitor /> : <FileText />}
      title={t('nav.emptySiteScope')} description={t(live ? 'nav.emptyLiveHelp' : 'nav.emptyReportsHelp')}
      action={canWrite && <Button className="pw-touch-target" variant="primary" onClick={() => navigate('/sites?new=1')}>{t('pages.sites.addSite')}</Button>}
    /></Card> : <Card><CardBody className="space-y-4">
      <div className={live ? 'grid items-start gap-4 sm:grid-cols-2' : 'grid items-start gap-4 sm:grid-cols-2 xl:grid-cols-4'}>
        <div className="min-w-0 space-y-1.5">
          <span className="block text-[13px] font-medium text-fg-subtle">{label('scope')}</span>
          <details>
            <summary aria-label={label('scope') + ' · ' + selected}
              className="pw-touch-target min-h-9 cursor-pointer rounded-md border border-line bg-elevated px-3 py-1.5 text-sm">
              {selected}
            </summary>
            <fieldset className="mt-2 max-h-64 min-w-0 space-y-1 overflow-y-auto rounded-md border border-line p-2">
              <legend className="sr-only">{label('scope')}</legend>
              {sites.data?.items.map(site => <label className="pw-touch-check flex items-center gap-2 break-all text-sm" key={site.id}>
                <input type="checkbox" checked={ids.includes(site.id)}
                  disabled={!ids.includes(site.id) && ids.length >= 16}
                  onChange={e => chooseSite(site.id, formatSiteAddress(site), e.target.checked)} />
                {formatSiteAddress(site)}
              </label>)}
              <div className="flex flex-wrap gap-2">
                {page > 1 && <Button className="pw-touch-target" onClick={() => changePage(page - 1)}>{t('pagination.previous')}</Button>}
                {sites.data && sites.data.total > page * pageSize && <Button className="pw-touch-target" onClick={() => changePage(page + 1)}>{t('pagination.next')}</Button>}
              </div>
            </fieldset>
          </details>
        </div>
        <Input label={label('zone')} error={!validZone && label('invalidZone')} value={timezone}
          onChange={e => setTimezone(e.target.value)} placeholder="Asia/Shanghai" />
        {!live && <>
          <Input containerClassName="min-w-0" className="min-w-0" label={label('from')} type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} />
          <Input containerClassName="min-w-0" className="min-w-0" label={label('to')} error={rangeError} type="datetime-local" value={to} onChange={e => setTo(e.target.value)} />
        </>}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {ids.length > 0 ? <ul aria-label={selected} className="flex min-w-0 flex-1 basis-60 flex-wrap gap-2">
          {ids.map(id => <li key={id} className="min-w-0 max-w-full">
            <Button variant="ghost" size="sm" className="pw-touch-target h-auto min-h-8 max-w-full border-line bg-recessed px-2 py-1 text-left"
              aria-label={t('pages.reports.removeSite', { address: addresses[id] })}
              onClick={() => chooseSite(id, addresses[id], false)}>
              <span className="min-w-0 break-all">{addresses[id]}</span><X className="size-4 shrink-0" aria-hidden />
            </Button>
          </li>)}
        </ul> : !sites.isPending && !sites.isError && <p role="status" className="text-sm text-fg-subtle">{label('selectSite')}</p>}
        {sites.isPending && <p role="status" className="text-sm">{t('common.loading')}</p>}
        {!live && <Button className="pw-touch-target" variant="primary" loading={create.isPending}
          disabled={!canQuery || !!rangeError || sites.isError} onClick={() => create.mutate()}>{label('create')}</Button>}
      </div>
      {!live && create.error && <ErrorState variant="inline" error={create.error} />}
    </CardBody></Card>}

    {!live && <>
      {jobs.isError && <ErrorState variant="inline" title={jobsTitle} error={jobs.error}
        retrying={jobs.isFetching} onRetry={() => void jobs.refetch()} />}
      {download.error && <ErrorState variant="inline" error={download.error} />}
      {jobs.isPending && <p role="status">{t('common.loading')}</p>}
      {!emptyScope && sites.data && jobs.isSuccess && jobs.data.length === 0 &&
        <Card><EmptyState icon={<FileText />} title={label('noJobs')} description={label('noJobsHint')} /></Card>}
      {!!jobs.data?.length && <Table scrollLabel={jobsTitle} data={jobs.data} rowKey={job => job.id}
        className="max-md:[&_table]:table-fixed max-md:[&_thead]:sr-only max-md:[&_tbody_tr]:grid max-md:[&_tbody_tr]:py-2 max-md:[&_td]:min-w-0 max-md:[&_td]:py-1.5"
        columns={[
          { key: 'created', header: label('created'), cell: job =>
            <div data-report-id={job.id} className="min-w-36 space-y-1">
              <span aria-hidden className="me-2 text-xs text-fg-subtle md:hidden">{label('created')}</span>
              <time dateTime={job.created_at}>{new Date(job.created_at).toLocaleString(locale)}</time>
              <p className="break-all font-mono text-xs text-fg-subtle">{job.id}</p>
            </div> },
          { key: 'period', header: label('period'), cell: job => <span className="block min-w-36">
            <span aria-hidden className="me-2 text-xs text-fg-subtle md:hidden">{label('period')}</span>
            {reportInterval(job, locale)}
          </span> },
          { key: 'status', header: t('common.status'), cell: job => <>
            <Badge tone={job.status === 'ready' ? 'success' : job.status === 'failed' ? 'danger' : 'neutral'}>
              {['queued', 'running', 'ready', 'failed'].includes(job.status) ? label(job.status) : t('status.unknown')}
            </Badge>
            {job.error && <p className="mt-1 max-w-sm text-xs text-fg-danger">{job.error}</p>}
          </> },
          { key: 'actions', header: t('common.actions'), align: 'right', cell: job =>
            <div className="flex flex-wrap justify-start gap-1 md:min-w-max md:justify-end">
              {job.status === 'ready' && ['pdf', 'csv'].map(format => <Button key={format}
                variant="ghost" size="sm" className="pw-touch-target"
                aria-label={t('pages.reports.download', { format: format.toUpperCase() }) + ' · ' + job.id}
                icon={<Download weight="duotone" className="size-4" />} disabled={download.isPending}
                loading={download.isPending && download.variables.id === job.id && download.variables.format === format}
                onClick={() => download.mutate({ id: job.id, format })}>{format.toUpperCase()}</Button>)}
              {canWrite && (job.status === 'ready' || job.status === 'failed') && <Button size="icon" variant="ghost"
                aria-label={label('delete') + ' · ' + job.id} title={label('delete')} className="pw-touch-target hover:text-fg-danger"
                icon={<Trash weight="duotone" className="size-4" />} onClick={() => { remove.reset(); setDeleteTarget(job) }} />}
            </div> },
        ]} />}
      <ConfirmDialog open={!!deleteTarget} onClose={() => setDeleteTarget(null)} title={label('delete')}
        description={deleteTarget ? reportInterval(deleteTarget, locale) : ''} confirmLabel={label('delete')} loading={remove.isPending}
        onConfirm={() => { if (deleteTarget) remove.mutate(deleteTarget.id) }}>
        {deleteTarget && <p className="mb-2 break-all font-mono text-xs">{deleteTarget.id}</p>}
        <p>{label('confirm')}</p>
        {remove.error && <p role="alert" className="text-fg-danger">{remove.error.message}</p>}
      </ConfirmDialog>
    </>}

    {live && canQuery && screen.isError && <ErrorState variant="inline" title={t('nav.liveProtection')} error={screen.error}
      retrying={screen.isFetching} onRetry={() => void screen.refetch()} />}
    {live && canQuery && screen.isLoading && <p role="status">{t('common.loading')}</p>}
    {live && canQuery && data && <>
      <div className="space-y-1 text-sm text-fg-subtle">
        <p>{t('pages.reports.updated', { time: new Date(data.generated_at).toLocaleString(locale) })} · {label('source')}</p>
        {(stale || incomplete) && <p role="status" className="rounded-md border border-warning/30 bg-warning/10 p-2 text-fg">
          {stale && label(snapshot ? 'snapshot' : 'stale')} {incomplete && label('incomplete')}
        </p>}
      </div>
      <dl className="grid gap-3 sm:grid-cols-3">
        {measures.map(key => <Card key={key} className="min-w-0 p-4">
          <dt className="text-sm text-fg-subtle">{label(key)} · {label('recent')}</dt>
          <dd className="mt-1 text-2xl font-semibold tabular-nums">{summary[key]?.toLocaleString(locale) ?? label('missing')}</dd>
          {incomplete && summary[key] !== null && <span className="text-xs text-fg-subtle">{label('observed')}</span>}
        </Card>)}
      </dl>
      <Card padded>
        <h2 className="mb-3 font-medium">{label('trend')}</h2>
        {!buckets.size ? <p role="status">{label('noMetrics')}</p> :
          <div className="h-64 min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={[...buckets.values()]} margin={{ left: -16, right: 12 }} accessibilityLayer>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-line)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 12, fill: 'var(--color-text-subtle)' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: 'var(--color-text-subtle)' }} />
                <Tooltip contentStyle={{ background: 'var(--color-bg-elevated)', borderColor: 'var(--color-border-line)' }} />
                <Legend />
                {measures.map((key, i) => <Line key={key} dataKey={key} name={label(key)}
                  stroke={['#2f6fed', '#e54d2a', '#18794e'][i]} strokeWidth={2} strokeDasharray={[undefined, '6 3', '2 3'][i]}
                  connectNulls={false} isAnimationActive={false} />)}
              </LineChart>
            </ResponsiveContainer>
          </div>}
      </Card>
      <div className="grid gap-5 lg:grid-cols-2">
        <Card padded className="min-w-0">
          <h2 className="mb-3 font-medium">{label('ranking')}</h2>
          <Table<(typeof rankings)[number]> dense scrollLabel={label('ranking')} rowKey={row => row.id} data={rankings} columns={[
            { key: 'site', header: t('pages.agents.site'), cell: row => <div className="min-w-24 break-all">
              {addresses[row.id] || row.domain} {!row.covered && <Badge tone="warning">{label('partial')}</Badge>}
            </div> },
            ...measures.map(key => ({ key, header: label(key), align: 'right' as const,
              cell: (row: Measures) => row[key]?.toLocaleString(locale) ?? label('missing') })),
          ]} />
        </Card>
        <Card padded className="min-w-0">
          <h2 className="mb-3 font-medium">{label('nodes')}</h2>
          {data.nodes.length === 0 && <p>{label('noNodes')}</p>}
          <ul className="divide-y divide-line">{(screen.data?.nodes ?? data.nodes).map(node =>
            <li key={node.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
              <span className="min-w-0 break-all">{node.name}</span>
              <Badge tone={node.online ? 'success' : 'neutral'}>{t(node.online ? 'status.online' : 'status.offline')}</Badge>
              <span className="text-xs text-fg-subtle">{node.heartbeat ? new Date(node.heartbeat).toLocaleString(locale) : label('noHeartbeat')}</span>
            </li>)}</ul>
        </Card>
      </div>
    </>}
  </section>
}
