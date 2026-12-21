import { useMemo, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowCounterClockwise,
  Broom,
  ClockCounterClockwise,
  Eye,
  Trash,
  X,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { BackupsCard } from '@/components/config/BackupsCard'
import { BackupCreateForm } from '@/components/config/BackupCreateForm'
import { BackupTargetsCard } from '@/components/config/BackupTargetsCard'
import { ErrorState } from '@/components/ErrorState'
import { Badge, type BadgeTone } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, CardBody } from '@/components/ui/Card'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState } from '@/components/ui/EmptyState'
import { ConfigSiteSelect } from '@/components/config/ConfigSiteSelect'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { Table, type Column } from '@/components/ui/Table'
import { useToast } from '@/components/ui/Toast'
import { Tooltip } from '@/components/ui/Tooltip'
import { ApiError } from '@/api/client'
import {
  configVersionsApi,
  configVersionKeys,
  diffVersions,
  versionTables,
  type ConfigVersionDetail,
  type ConfigVersionSummary,
} from '@/api/configVersions'
import { configBackupsApi, configBackupKeys } from '@/api/configBackups'
import { errorMessage } from '@/api/errors'
import { useCanWrite } from '@/hooks'
import { formatDateTime } from '@/lib/format'

/**
 * Keep one extra row per request to detect whether older snapshots exist.
 */
const PAGE_SIZE = 50

/** Scope filter values for settings-only and full-deployment versions. */
const GLOBAL_SCOPE = 'global'
const DEPLOYMENT_SCOPE = 'deployment'

function SnapshotAction({ label, icon, onClick, loading, danger }: {
  label: string
  icon: ReactNode
  onClick: () => void
  loading?: boolean
  danger?: boolean
}) {
  return (
    <Tooltip content={label} align="end">
      <Button variant="ghost" size="icon" aria-label={label} onClick={onClick}
        loading={loading} className={danger ? 'hover:text-fg-danger' : undefined} icon={icon} />
    </Tooltip>
  )
}

function scopeLabel(row: ConfigVersionSummary | null, t: TFunction): string {
  if (!row) return '—'
  if (row.scope === 'site') {
    if (row.site_domain && row.site_id) return `${row.site_domain} · ${row.site_id.slice(0, 8)}`
    return row.site_domain ?? row.site_id ?? '—'
  }
  return t(row.scope === DEPLOYMENT_SCOPE ? 'pages.configVersions.deploymentScope' : 'pages.configVersions.globalScope')
}

const SOURCE_TONES: Record<string, BadgeTone> = {
  api: 'info',
  cli: 'neutral',
  rollback: 'warning',
  restore: 'warning',
  'pre-rollback': 'neutral',
}

/* ── Detail dialog ──────────────────────────────────────────────────── */

function VersionDetailDialog({
  version,
  onClose,
  onRollback,
}: {
  version: ConfigVersionSummary
  onClose: () => void
  onRollback: (version: ConfigVersionDetail) => void
}) {
  const { t } = useTranslation()

  const canWrite = useCanWrite()
  const versionId = version.id
  const detail = useQuery({
    queryKey: configVersionKeys.detail(versionId),
    queryFn: () => configVersionsApi.get(versionId),
  })

  const predecessor = useQuery({
    queryKey: configVersionKeys.previous(versionId),
    queryFn: async () => {
      const scope = version.scope === 'site' ? version.site_id : version.scope
      if (!scope) throw new Error(t('pages.configVersions.diffUnavailable'))
      const rows = await configVersionsApi.list(scope, 1, 0, versionId)
      return rows[0]?.id ?? null
    },
  })
  const previousId = predecessor.data
  const previous = useQuery({
    queryKey: configVersionKeys.detail(previousId ?? -1),
    queryFn: () => configVersionsApi.get(previousId as number),
    enabled: previousId != null,
  })

  const data = detail.data
  const diffs = useMemo(() => {
    if (!data) return null
    // Without a predecessor there is nothing to diff against; the whole
    // snapshot is "added", which is noise. The dialog then shows the row
    // counts only.
    if (!previous.data) return null
    return diffVersions(previous.data.snapshot, data.snapshot)
  }, [data, previous.data])

  const counts = useMemo(() => {
    if (!data) return []
    return Object.entries(versionTables(data.snapshot))
      .filter(([, rows]) => rows.length > 0)
      .sort(([a], [b]) => a.localeCompare(b))
  }, [data])

  return (
    <Dialog
      open
      onClose={onClose}
      size="xl"
      title={t('pages.configVersions.detailTitle', { id: versionId })}
      description={t('pages.configVersions.detailDescription')}
      footer={
        <>
          <SnapshotAction label={t('common.close')} icon={<X className="h-4 w-4" />} onClick={onClose} />
          {canWrite && data && (
            <SnapshotAction label={t('pages.configVersions.rollback')}
              icon={<ArrowCounterClockwise className="h-4 w-4" />} onClick={() => onRollback(data)} />
          )}
        </>
      }
    >
      {detail.isError && !data ? (
        <ErrorState
          variant="inline"
          error={detail.error}
          onRetry={() => detail.refetch()}
          retrying={detail.isFetching}
        />
      ) : !data ? (
        <SkeletonRows rows={4} columns={2} />
      ) : (
        <div className="flex flex-col gap-5">
          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
            {[
              {
                label: t('pages.configVersions.recordedAt'),
                value: formatDateTime(data.created_at),
              },
              {
                label: t('pages.configVersions.scope'),
                value: scopeLabel(version, t),
              },
              {
                label: t('pages.configVersions.source'),
                value: t(`pages.configVersions.sources.${data.source}`),
              },
              {
                label: t('pages.configVersions.actor'),
                value: data.actor ?? t('pages.configVersions.actorUnknown'),
              },
              { label: t('pages.configVersions.hash'), value: data.config_hash },
              {
                label: t('pages.configVersions.schema'),
                value: String(data.snapshot.schema),
              },
            ].map((item) => (
              <div key={item.label} className="flex flex-col gap-0.5">
                <dt className="text-xs text-fg-subtle">{item.label}</dt>
                <dd className="pw-mono break-all text-sm text-fg">
                  {item.value}
                </dd>
              </div>
            ))}
          </dl>

          <section className="flex flex-col gap-2">
            <h3 className="text-sm font-medium text-fg">
              {t('pages.configVersions.diffTitle')}
            </h3>
            {predecessor.isPending ? (
              <SkeletonRows rows={2} columns={1} />
            ) : predecessor.isError ? (
              <ErrorState variant="inline" error={predecessor.error} onRetry={() => predecessor.refetch()} />
            ) : previousId === null ? (
              <p className="text-xs text-fg-subtle">
                {t('pages.configVersions.diffNoPredecessor')}
              </p>
            ) : previous.isError ? (
              <p className="text-xs text-fg-subtle">
                {t('pages.configVersions.diffUnavailable')}
              </p>
            ) : !previous.data ? (
              <SkeletonRows rows={2} columns={1} />
            ) : !diffs || diffs.length === 0 ? (
              <p className="text-xs text-fg-subtle">
                {t('pages.configVersions.diffEmpty')}
              </p>
            ) : (
              <div className="flex flex-col divide-y divide-border rounded-md border border-border">
                {diffs.map((diff) => (
                  <div
                    key={diff.table}
                    className="flex flex-col gap-1 px-3 py-2"
                  >
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="pw-mono text-xs text-fg">
                        {diff.table}
                      </span>
                      {diff.added > 0 && (
                        <Badge tone="success" size="sm">
                          {t('pages.configVersions.diffAdded', {
                            count: diff.added,
                          })}
                        </Badge>
                      )}
                      {diff.changed > 0 && (
                        <Badge tone="warning" size="sm">
                          {t('pages.configVersions.diffChanged', {
                            count: diff.changed,
                          })}
                        </Badge>
                      )}
                      {diff.removed > 0 && (
                        <Badge tone="danger" size="sm">
                          {t('pages.configVersions.diffRemoved', {
                            count: diff.removed,
                          })}
                        </Badge>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-sm font-medium text-fg">
              {t('pages.configVersions.tablesTitle')}
            </h3>
            {counts.length === 0 ? (
              <p className="text-xs text-fg-subtle">
                {t('pages.configVersions.tablesEmpty')}
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {counts.map(([table, rows]) => (
                  <Badge key={table} tone="neutral" size="sm">
                    <span className="pw-mono">{table}</span>
                    <span className="ml-1.5 text-fg-subtle">{rows.length}</span>
                  </Badge>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </Dialog>
  )
}

/* ── Page ───────────────────────────────────────────────────────────── */

export function ConfigVersionsPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()

  const [scope, setScope] = useState('')
  const [detail, setDetail] = useState<ConfigVersionSummary | null>(null)
  const [pending, setPending] = useState<ConfigVersionSummary | null>(null)
  const [confirmPrune, setConfirmPrune] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<ConfigVersionSummary | null>(null)

  const versions = useInfiniteQuery({
    queryKey: configVersionKeys.list(scope || undefined),
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => configVersionsApi.list(scope || undefined, PAGE_SIZE + 1, 0, pageParam),
    getNextPageParam: last => last.length > PAGE_SIZE ? last[PAGE_SIZE - 1].id : undefined,
  })

  const rows = useMemo(() => versions.data?.pages.flatMap(page => page.slice(0, PAGE_SIZE)) ?? [], [versions.data])
  const backupTargets = useQuery({
    queryKey: configBackupKeys.targets,
    queryFn: configBackupsApi.listTargets,
  })

  const rollback = useMutation({
    mutationFn: (id: number) => configVersionsApi.rollback(id),
    onSuccess: (result) => {
      setPending(null)
      setDetail(null)
      toast.success(
        t('pages.configVersions.rollbackDone', {
          id: result.restored_version,
        }),
      )
      // A rollback rewrites live configuration, so everything that reads it
      // is stale — not just the version list.
      void queryClient.invalidateQueries()
    },
    onError: (error) => toast.error(errorMessage(error)),
  })

  const prune = useMutation({
    mutationFn: configVersionsApi.prune,
    onSuccess: (result) => {
      setConfirmPrune(false)
      toast.success(
        t('pages.configVersions.pruneDone', { count: result.deleted }),
      )
      void queryClient.invalidateQueries({
        queryKey: configVersionKeys.all,
      })
    },
    onError: (error) => toast.error(errorMessage(error)),
  })

  const forgetSnapshot = (id: number) => {
    setDeleteTarget(null)
    queryClient.removeQueries({ queryKey: configVersionKeys.detail(id), exact: true })
    return queryClient.invalidateQueries({ queryKey: configVersionKeys.all })
  }
  const remove = useMutation({
    mutationFn: configVersionsApi.remove,
    onSuccess: (_, id) => {
      toast.success(t('pages.configVersions.deleteDone', { id }))
      return forgetSnapshot(id)
    },
    onError: (error, id) => {
      if (error instanceof ApiError && error.status === 404) {
        toast.error(t('pages.configVersions.alreadyDeleted', { id }))
        return forgetSnapshot(id)
      }
      toast.error(errorMessage(error))
    },
  })

  const columns = useMemo<Column<ConfigVersionSummary>[]>(
    () => [
      {
        key: 'created_at',
        header: t('pages.configVersions.recordedAt'),
        accessor: (row) => row.created_at,
        sortable: true,
        cell: (row) => (
          <span className="text-sm">{formatDateTime(row.created_at)}</span>
        ),
      },
      {
        key: 'scope',
        header: t('pages.configVersions.scope'),
        accessor: (row) => scopeLabel(row, t),
        sortable: true,
        cell: (row) => row.scope === 'site'
          ? <span className="pw-mono text-sm">{scopeLabel(row, t)}</span>
          : <Badge tone="brand" size="sm">{scopeLabel(row, t)}</Badge>,
      },
      {
        key: 'source',
        header: t('pages.configVersions.source'),
        accessor: (row) => row.source,
        sortable: true,
        cell: (row) => (
          <Badge tone={SOURCE_TONES[row.source] ?? 'neutral'} size="sm">
            {t(`pages.configVersions.sources.${row.source}`)}
          </Badge>
        ),
      },
      {
        key: 'actor',
        header: t('pages.configVersions.actor'),
        accessor: (row) => row.actor ?? '',
        cell: (row) => (
          <span className="text-sm text-fg-subtle">
            {row.actor ?? t('pages.configVersions.actorUnknown')}
          </span>
        ),
      },
      {
        key: 'summary',
        header: t('pages.configVersions.content'),
        cell: (row) => {
          const entries = Object.entries(row.summary ?? {})
          if (entries.length === 0) {
            return <span className="text-sm text-fg-subtle">—</span>
          }
          return (
            <span className="text-xs text-fg-subtle">
              {t('pages.configVersions.tableCount', {
                count: entries.length,
              })}
            </span>
          )
        },
      },
      {
        key: 'actions',
        header: '',
        align: 'right',
        width: '1%',
        cell: (row) => (
          <div className="flex justify-end gap-1">
            <SnapshotAction label={t('pages.configVersions.view')} icon={<Eye className="h-4 w-4" />}
              onClick={() => setDetail(row)} />
            {canWrite && (
              <>
                <SnapshotAction label={t('pages.configVersions.rollback')}
                  icon={<ArrowCounterClockwise className="h-4 w-4" />} onClick={() => setPending(row)} />
                <SnapshotAction label={t('pages.configVersions.deleteSnapshot')} danger
                  icon={<Trash className="h-4 w-4" />} onClick={() => setDeleteTarget(row)} />
              </>
            )}
          </div>
        ),
      },
    ],
    [t, canWrite],
  )

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('pages.configVersions.title')}
        description={t('pages.configVersions.description')}
        actions={
          <div className="flex items-center gap-2">
            {canWrite && (
              <SnapshotAction label={t('pages.configVersions.pruneAction')} icon={<Broom className="h-4 w-4" />}
                onClick={() => setConfirmPrune(true)} />
            )}
            <SnapshotAction label={t('common.refresh')} icon={<ClockCounterClockwise className="h-4 w-4" />}
              loading={versions.isFetching} onClick={() => void versions.refetch()} />
          </div>
        }
      />

      <BackupTargetsCard canWrite={canWrite} />
      <BackupCreateForm targets={backupTargets.data ?? []} canWrite={canWrite} />
      <BackupsCard targets={backupTargets.data ?? []} canWrite={canWrite} />

      <Card>
        <CardBody className="flex flex-col gap-4">
          <div className="max-w-sm">
            <ConfigSiteSelect label={t('pages.configVersions.scopeFilter')} value={scope} onChange={setScope}
              options={[
                { value: '', label: t('pages.configVersions.allScopes') },
                { value: GLOBAL_SCOPE, label: t('pages.configVersions.globalScope') },
                { value: DEPLOYMENT_SCOPE, label: t('pages.configVersions.deploymentScope') },
              ]} />
          </div>

          {versions.isError && !versions.data ? (
            <ErrorState
              variant="inline"
              error={versions.error}
              onRetry={() => versions.refetch()}
              retrying={versions.isFetching}
            />
          ) : !versions.data ? (
            <SkeletonRows rows={5} columns={5} />
          ) : (
            <Table
              columns={columns}
              data={rows}
              rowKey={(row) => String(row.id)}
              pageSize={20}
              empty={
                <EmptyState
                  icon={<ClockCounterClockwise className="h-6 w-6" />}
                  title={t('pages.configVersions.emptyTitle')}
                  description={t('pages.configVersions.emptyDescription')}
                />
              }
            />
          )}

          {versions.hasNextPage && <Button className="self-start" size="sm" loading={versions.isFetchingNextPage}
            disabled={versions.isFetching} onClick={() => void versions.fetchNextPage()}>
            {t('pages.configVersions.loadOlder')}
          </Button>}
          {versions.isError && versions.data && <ErrorState variant="inline" error={versions.error}
            onRetry={() => versions.isFetchNextPageError ? versions.fetchNextPage() : versions.refetch()} />}
        </CardBody>
      </Card>

      {detail && (
        <VersionDetailDialog
          version={detail}
          onClose={() => setDetail(null)}
          onRollback={(version) => {
            setDetail(null)
            setPending({
              ...detail,
              id: version.id,
            })
          }}
        />
      )}

      <ConfirmDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending) rollback.mutate(pending.id)
        }}
        tone="danger"
        loading={rollback.isPending}
        title={t('pages.configVersions.rollbackConfirmTitle', {
          id: pending?.id ?? '',
        })}
        description={t('pages.configVersions.rollbackConfirmDescription', {
          scope: scopeLabel(pending, t),
          time: formatDateTime(pending?.created_at),
        })}
        confirmLabel={t('pages.configVersions.rollback')}
        cancelLabel={t('common.cancel')}
      />
      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => { if (!remove.isPending) setDeleteTarget(null) }}
        onConfirm={() => { if (deleteTarget) remove.mutate(deleteTarget.id) }}
        tone="danger"
        loading={remove.isPending}
        title={t('pages.configVersions.deleteTitle', { id: deleteTarget?.id })}
        description={t('pages.configVersions.deleteDescription', {
          scope: scopeLabel(deleteTarget, t),
          time: formatDateTime(deleteTarget?.created_at),
        })}
        confirmLabel={t('pages.configVersions.deleteSnapshot')}
      />
      <ConfirmDialog
        open={confirmPrune}
        onClose={() => setConfirmPrune(false)}
        onConfirm={() => prune.mutate()}
        tone="danger"
        loading={prune.isPending}
        title={t('pages.configVersions.pruneConfirmTitle')}
        description={t('pages.configVersions.pruneConfirmDescription')}
        confirmLabel={t('pages.configVersions.pruneAction')}
        cancelLabel={t('common.cancel')}
      />
    </div>
  )
}

export default ConfigVersionsPage
