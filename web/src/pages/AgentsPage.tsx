import { useMemo, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Desktop,
  FolderOpen,
  Network,
  MagnifyingGlass,
  Trash,
  ArrowClockwise,
  Lightning,
  Plugs,
  Cpu,
  HardDrives,
  Copy,
  Plus,
  PencilSimple,
  Warning,
  Globe,
  DownloadSimple,
  X,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { InventoryTabs, MaintenanceTargets } from './MaintenanceTargetsPage'
import { Card, CardBody } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Badge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { Table, type Column } from '@/components/ui/Table'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { EmptyState } from '@/components/ui/EmptyState'
import { AgentProbePanel } from '@/components/agents/AgentProbePanel'
import { NodeSiteEntries } from '@/components/agents/NodeSiteEntries'
import { StaticRootsDialog } from '@/components/agents/StaticRootsDialog'
import { ListenerPolicyDialog } from '@/components/agents/ListenerPolicyDialog'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuthStore } from '@/stores/authStore'
import { AgentSitesDialog } from '@/components/agents/AgentSitesDialog'
import { TunnelsTab } from '@/pages/tunnels/TunnelsTab'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { useToast } from '@/components/ui/Toast'
import { ErrorState } from '@/components/ErrorState'
import { errorMessage } from '@/api/errors'
import { AGENT_STATUSES, agentKeys, agentsApi, countByStatus, isAgentEndpoint } from '@/api/agents'
import { ApiError } from '@/api/client'
import { keyKeys } from '@/api/keys'
import { systemApi } from '@/api/system'
import { sslApi, sslKeys } from '@/api/ssl'
import { analyticsApi } from '@/api/analytics'
import { useCanWrite, useDebouncedValue, useNow, useSitesList } from '@/hooks'
import { cn } from '@/lib/utils'
import { peerAddressHint } from '@/lib/agentAddress'
import { formatSiteAddress, formatDateTime, formatLatency, formatNumber, formatRelative, formatSize } from '@/lib/format'
import type { Agent, AgentCommand, AgentEnrollResponse, AgentStatus } from '@/api/types'

const STATUS_TONE: Record<AgentStatus, 'success' | 'warning' | 'neutral'> = {
  online: 'success',
  degraded: 'warning',
  offline: 'neutral',
}

const STATUS_DOT: Record<AgentStatus, string> = {
  online: 'bg-success',
  degraded: 'bg-warning',
  offline: 'bg-fg-subtle/50',
}

/** 30s — matches the heartbeat cadence the agents report on. */
const REFRESH_MS = 30_000

const COMMANDS: AgentCommand[] = ['flush_logs', 'restart', 'purge_cache']

/** List-title label: the operator-assigned name, else the real hostname. */
const displayName = (agent: Agent): string => agent.display_name ?? agent.hostname

export function AgentsPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const isAdmin = useAuthStore(s => s.initialized && s.user?.role === 'admin')
  const [params,setParams] = useSearchParams()
  const rootNode = params.get('directories')
  const listenerNode = params.get('listeners')
  const openListeners = (id: string | null) => setParams(old => {
    const next = new URLSearchParams(old)
    if (id) next.set('listeners', id)
    else next.delete('listeners')
    return next
  })
  const openRoots = (id: string | null) => setParams(old => {
    const next = new URLSearchParams(old)
    if (id) next.set('directories',id)
    else next.delete('directories')
    return next
  })
  const now = useNow(15_000)

  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search.trim(), 350)
  const [statusFilter, setStatusFilter] = useState('')
  const [siteFilter, setSiteFilter] = useState('')
  const [failureNode, setFailureNode] = useState<string | null>(null)
  const [selectedAgent, setDetail] = useState<Agent | null>(null)
  const syncRequests = useRef(new Set<string>())
  const [syncing, setSyncing] = useState(new Set<string>())
  const [tagFilter, setTagFilter] = useState('')
  const [pendingDelete, setPendingDelete] = useState<Agent | null>(null)
  const [renameAgent, setRenameAgent] = useState<Agent | null>(null)
  const [ingressAgent, setIngressAgent] = useState<Agent | null>(null)
  const [ingressValue, setIngressValue] = useState('')
  const [renameValue, setRenameValue] = useState('')
  const [sitesAgent, setSitesAgent] = useState<Agent | null>(null)
  const [pendingCommand, setPendingCommand] = useState<{ agent: Agent; command: AgentCommand } | null>(null)
  // Keep tunnel and directory bookmarks in the same inventory.
  const view = params.get('view')
  const tab = view === 'tunnels' || (isAdmin && view === 'directories') ? view : 'agents'
  const setTab = (value: string) => setParams(old => {
    const next = new URLSearchParams(old)
    if (value === 'agents') next.delete('view')
    else next.set('view', value)
    return next
  })
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [createTunnelOpen, setCreateTunnelOpen] = useState(false)
  const [enrollName, setEnrollName] = useState('')
  const [enrollServerUrl, setEnrollServerUrl] = useState('')
  const [enrollResult, setEnrollResult] = useState<AgentEnrollResponse | null>(null)
  const [enrollFailure, setEnrollFailure] = useState<{ message: string; uncertain: boolean } | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const enrollLock = useRef(false)
  const [pasteRejected, setPasteRejected] = useState(false)
  const [keyCopyFailed, setKeyCopyFailed] = useState(false)

  const { data: sites } = useSitesList()

  const agentsQuery = useQuery({
    enabled: tab === 'agents' || !!rootNode || !!listenerNode,
    queryKey: agentKeys.list({
      include_entries: true,
      search: debouncedSearch || undefined,
      status: statusFilter || undefined,
      site_id: siteFilter || undefined,
    }),
    queryFn: () =>
      agentsApi.inventory({
        include_entries: true,
        search: debouncedSearch || undefined,
        status: statusFilter || undefined,
        site_id: siteFilter || undefined,
      }),
    refetchInterval: (q) => q.state.data?.items.some(a => a.manual_sync?.status === 'pending') ? 5000 : REFRESH_MS,
  })

  const agents = useMemo(() => {
    const items = agentsQuery.data?.items ?? []
    return tagFilter
      ? items.filter((agent) => agent.tags.includes(tagFilter))
      : items
  }, [agentsQuery.data, tagFilter])

  /** Tag options come from the unfiltered page so filtering never hides one. */
  const tagOptions = useMemo(() => {
    const values = new Set<string>()
    if (tagFilter) values.add(tagFilter)
    for (const agent of agentsQuery.data?.items ?? []) {
      for (const tag of agent.tags) values.add(tag)
    }
    return [
      { value: '', label: t('pages.agents.anyTag') },
      ...[...values].sort().map((tag) => ({ value: tag, label: tag })),
    ]
  }, [agentsQuery.data, tagFilter, t])
  const failureAgent = agentsQuery.data?.items.find(a => a.id === failureNode)
  const detail = agentsQuery.data?.items.find(a => a.id === selectedAgent?.id) ?? selectedAgent
  const total = agentsQuery.data?.total ?? 0
  const counts = useMemo(() => countByStatus(agents), [agents])

  const statusQuery = useQuery({
    queryKey: ['system-status'],
    queryFn: () => systemApi.status(),
    staleTime: 60_000,
  })

  // Traffic served by the fleet, for the summary strip.
  const summaryQuery = useQuery({
    enabled: tab === 'agents',
    queryKey: ['agents', 'summary-traffic'],
    queryFn: () => analyticsApi.summary(),
    staleTime: 60_000,
    refetchInterval: REFRESH_MS,
  })

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: agentKeys.all })
  }

  const packageInfo = enrollResult?.agent_package
  const invalidName = [...enrollName.trim()].length > 100 || /\p{Cc}/u.test(enrollName.trim())
  const address = enrollServerUrl.trim()
  const invalidAddress = pasteRejected || (address !== '' && !isAgentEndpoint(address))

  const submitEnroll = async () => {
    if (enrollLock.current || enrollResult || enrollFailure?.uncertain || invalidName || invalidAddress) return
    // This POST creates a permanent key. Keep the response out of the query
    // cache and never queue or replay it after reconnecting.
    enrollLock.current = true
    setEnrolling(true)
    setEnrollFailure(null)
    try {
      const result = await agentsApi.enroll({
        name: enrollName.trim() || undefined,
        server_url: address || undefined,
      })
      setEnrollResult(result)
    } catch (err) {
      const rejected = err instanceof ApiError && err.status >= 400 && err.status < 500
      const missing = err instanceof ApiError && err.status === 503 && err.code === 'agent.package_unavailable'
      setEnrollFailure({
        message: missing ? t('pages.agents.packageMissing') : err instanceof ApiError && err.status > 0 ? err.message : '',
        uncertain: !rejected && !missing,
      })
    } finally {
      enrollLock.current = false
      setEnrolling(false)
      void queryClient.invalidateQueries({ queryKey: keyKeys.all })
    }
  }

  const openEnroll = () => {
    setEnrollName('')
    setEnrollServerUrl('')
    setPasteRejected(false)
    setKeyCopyFailed(false)
    setEnrollFailure(null)
    setEnrollResult(null)
    setEnrollOpen(true)
  }

  const closeEnroll = () => {
    if (enrollLock.current) return
    setEnrollOpen(false)
    setEnrollResult(null)
  }

  const finishEnroll = () => {
    closeEnroll()
    invalidate()
  }

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      toast.success(t('pages.agents.copied'))
    } catch {
      toast.error(t('pages.agents.copyFailed'))
    }
  }

  const copyEnrollmentKey = async () => {
    if (!enrollResult?.agent_package) return
    try {
      await navigator.clipboard.writeText(enrollResult.token)
      setKeyCopyFailed(false)
      toast.success(t('pages.agents.keyCopied'))
    } catch {
      // The key must stay hidden even if clipboard permission is denied.
      setKeyCopyFailed(true)
    }
  }

  /** Saves the control-plane trust anchor the command pins. */
  const downloadPem = (filename: string, pem: string) => {
    const blob = new Blob([pem], { type: 'application/x-pem-file' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.click()
    URL.revokeObjectURL(url)
  }

  const openRename = (agent: Agent) => {
    setRenameAgent(agent)
    setRenameValue(agent.display_name ?? '')
  }

  const rename = useMutation({
    mutationFn: ({ id, value }: { id: string; value: string }) =>
      agentsApi.update(id, { display_name: value || null }),
    onSuccess: (_data, { value }) => {
      // Empty input means "clear" — restore the hostname.
      toast.success(t(value ? 'pages.agents.displayNameSaved' : 'pages.agents.displayNameCleared'))
      setRenameAgent(null)
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.displayNameFailed'), errorMessage(error))
    },
  })

  const saveIngress = useMutation({
    mutationFn: ({ id, value }: { id: string; value: string }) =>
      agentsApi.update(id, { tunnel_ingress_addr: value }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.tunnelIngressSaved'), displayName(agent))
      setIngressAgent(null)
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.tunnelIngressFailed'), errorMessage(error))
    },
  })

  const setAcmeIssuer = useMutation({
    mutationFn: ({ id, value }: { id: string; value: boolean }) =>
      agentsApi.update(id, { acme_issuer: value }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.acmeIssuerSaved'), displayName(agent))
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.acmeIssuerFailed'), errorMessage(error))
    },
  })

  /** Pending switch confirmation for the ACME issuer role. */
  const [pendingIssuer, setPendingIssuer] = useState<boolean | null>(null)
  /**
   * Unsaved tag edit. Keyed by agent id so a detail refresh (a mutation
   * returning the updated row) does not silently reset what is being typed.
   */
  const [tagDraft, setTagDraft] = useState<{ id: string; tags: string[] } | null>(
    null,
  )
  const [tagInput, setTagInput] = useState('')

  const draftTags = useMemo(() => {
    if (!detail) return []
    return tagDraft && tagDraft.id === detail.id ? tagDraft.tags : detail.tags
  }, [detail, tagDraft])

  const saveTags = useMutation({
    mutationFn: ({ id, tags }: { id: string; tags: string[] }) =>
      agentsApi.update(id, { tags }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.tagsSaved'), displayName(agent))
      setTagDraft(null)
      setTagInput('')
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.tagsFailed'), errorMessage(error))
    },
  })

  const addTag = () => {
    if (!detail) return
    const value = tagInput.trim().toLowerCase()
    if (!value) return
    setTagDraft({
      id: detail.id,
      tags: [...draftTags.filter((tag) => tag !== value), value],
    })
    setTagInput('')
  }

  // A filtered node table cannot tell us whether another node can issue.
  // Resolve pending orders against the effective listeners for this node.
  const certsQuery = useQuery({
    queryKey: sslKeys.global(),
    queryFn: () => sslApi.inventory(),
    enabled: detail !== null,
  })
  const needsScope = !!detail && !!certsQuery.data?.items.some(
    cert => cert.status === 'pending' && cert.site_id && !cert.acme_issuer_agent_id,
  )
  const scopeQuery = useQuery({
    queryKey: agentKeys.scope(detail?.id ?? ''),
    queryFn: () => agentsApi.scopeOptions(detail!.id),
    enabled: needsScope,
  })
  const delivery = useMemo(() => new Map(scopeQuery.data?.map(site => [site.id, site])), [scopeQuery.data])
  const certError = certsQuery.error ?? (needsScope ? scopeQuery.error : null)
  const certLoading = certsQuery.isPending || (needsScope && scopeQuery.isPending)
  const agentCerts = useMemo(() => {
    if (!detail) return []
    return (certsQuery.data?.items ?? []).filter(cert =>
      cert.acme_issuer_agent_id ? cert.acme_issuer_agent_id === detail.id
        : cert.status === 'pending' && cert.site_id && delivery.get(cert.site_id)?.assigned,
    )
  }, [certsQuery.data, detail, delivery])
  const unissuablePending = !certError && agentCerts.find(cert =>
    cert.status === 'pending' && !cert.acme_issuer_agent_id && cert.site_id &&
    delivery.get(cert.site_id)?.has_issuer === false,
  )

  const remove = useMutation({
    mutationFn: (id: string) => agentsApi.remove(id),
    onSuccess: (_data, id) => {
      const target = agents.find((a) => a.id === id)
      toast.success(t('pages.agents.removed'), target ? displayName(target) : undefined)
      setPendingDelete(null)
      setDetail(null)
      invalidate()
    },
  })

  const syncNow = async (agent: Agent) => {
    if (syncRequests.current.has(agent.id)) return
    syncRequests.current.add(agent.id)
    setSyncing(new Set(syncRequests.current))
    try {
      await agentsApi.sendCommand(agent.id, { command: 'reload' })
      toast.success(t('pages.agents.command_reload'), t('pages.agents.manual_pending'))
    } catch (error) {
      toast.error(t('pages.agents.command_reload'), errorMessage(error))
    } finally {
      await queryClient.invalidateQueries({ queryKey: agentKeys.all })
      syncRequests.current.delete(agent.id)
      setSyncing(new Set(syncRequests.current))
    }
  }

  const syncButton = (agent: Agent, compact = false) => (
    <Button size={compact ? 'icon' : 'sm'} variant={compact ? 'ghost' : 'secondary'}
      aria-label={t('pages.agents.command_reload')} title={t(agent.connected ? 'pages.agents.command_reload' : 'pages.agents.manual_offline')}
      loading={syncing.has(agent.id)} disabled={!agent.connected || syncing.has(agent.id)}
      onClick={() => void syncNow(agent)} icon={<ArrowClockwise className="h-4 w-4" />}>
      {!compact && t('pages.agents.command_reload')}
    </Button>
  )
  const syncReceipt = (agent: Agent) => {
    const receipt = agent.manual_sync
    if (!receipt) return null
    return <div className="space-y-1 text-xs text-fg-subtle" title={formatDateTime(receipt.requested_at)}>
      <span>{t(`pages.agents.manual_${receipt.status}`)}</span>
      {receipt.failures.map(([id, code]) =>
        <Link key={id} className="block text-link" onClick={event => event.stopPropagation()}
          to={`/sites/${id}/${code === 'tls_config' ? 'ssl' : 'basic'}`}>
          {sites?.find(s => s.id === id)?.domain ?? id} · {t(`pages.siteDetail.deployment.${code}`)}
        </Link>)}
    </div>
  }

  const sendCommand = useMutation({
    mutationFn: ({ agent, command }: { agent: Agent; command: AgentCommand }) =>
      agentsApi.sendCommand(agent.id, { command }),
    onSuccess: (result) => {
      toast.success(
        t(`pages.agents.command_${result.command}`, result.command),
        result.delivered
          ? t('pages.agents.commandDelivered')
          : t('pages.agents.commandQueued'),
      )
      setPendingCommand(null)
      invalidate()
    },
  })

  // flush_logs is fleet-wide (`POST /agents/flush-logs`), not per-agent —
  // the detail-dialog button routes here instead of the command queue.
  const flushLogs = useMutation({
    mutationFn: () => agentsApi.flushLogs(),
    onSuccess: (result) => {
      toast.success(
        t('pages.agents.command_flush_logs'),
        t('pages.agents.flushResult', { delivered: result.delivered, offline: result.offline }),
      )
      setPendingCommand(null)
      invalidate()
    },
    onError: (error) => {
      toast.error(
        t('pages.agents.flushFailed'),
        error instanceof Error ? error.message : undefined,
      )
      setPendingCommand(null)
    },
  })

  const siteOptions = useMemo(
    () => [
      { value: '', label: t('pages.agents.allSites') },
      ...(sites ?? []).map((s) => ({ value: s.id, label: formatSiteAddress(s) })),
    ],
    [sites, t],
  )

  const columns: Column<Agent>[] = [
    {
      key: 'hostname',
      header: t('pages.agents.hostname'),
      accessor: (a) => displayName(a),
      sortable: true,
      cell: (a) => (
        <div className="flex items-center gap-3">
          <span
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-md',
              a.status === 'online'
                ? 'bg-success/12 text-fg-success'
                : a.status === 'degraded'
                  ? 'bg-warning/12 text-fg-warning'
                  : 'bg-recessed text-fg-subtle',
            )}
          >
            <Desktop weight="duotone" className="h-4 w-4" />
          </span>
          <span className="min-w-0 text-[13px] font-medium text-fg-strong [overflow-wrap:anywhere] md:whitespace-nowrap">
            {displayName(a)}{a.display_name && a.display_name !== a.hostname && <span className="ml-2 text-xs text-fg-subtle">{a.hostname}</span>}
          </span>
        </div>
      ),
    },
    {
      key: 'address',
      header: t('pages.agents.ipAddress'),
      accessor: (a) => a.ip_address,
      cell: (a) => <span className="pw-mono text-xs [overflow-wrap:anywhere] md:whitespace-nowrap">{a.ip_address}
        {a.peer_ip && a.peer_ip !== a.ip_address && <span className="ml-2 text-fg-subtle" title={t(peerAddressHint(a) === 'private' ? 'pages.agents.peerPrivateHint' : 'pages.agents.peerIpHint')}>
          {t('pages.agents.peerVia', { ip: a.peer_ip })}
        </span>}
      </span>,
    },
    {
      key: 'site',
      header: t('pages.agents.site'),
      accessor: (a) => a.entry_summary?.sites ?? 0,
      cell: (a) => <span className="inline-flex flex-wrap items-center gap-x-2 tabular-nums md:flex-nowrap md:whitespace-nowrap">
        <span className="text-xs text-fg-subtle agent-cell-label">{t('pages.agents.site')}</span>
        <strong>{a.entry_summary?.sites ?? '—'}</strong>
        <span className="text-xs text-fg-subtle">{t(!a.site_id && a.site_scope === 'all' ? 'pages.agents.allSites' : 'pages.agents.siteScopeSelected')}</span>
      </span>,
    },
    {
      key: 'entries',
      header: t('pages.agents.entriesApplied'),
      accessor: (a) => a.entry_summary?.applied ?? 0,
      cell: (a) => {
        const summary = a.entry_summary
        if (!summary) return '—'
        return <div className="inline-flex flex-wrap items-center gap-x-2 tabular-nums md:flex-nowrap md:whitespace-nowrap">
          <span className="text-xs text-fg-subtle agent-cell-label">{t('pages.agents.entriesApplied')}</span>
          <span>{summary.applied}/{summary.total}</span>
          {summary.failures.length > 0 && <button type="button"
            className="rounded px-1.5 py-0.5 text-xs font-medium text-fg-danger underline underline-offset-2"
            onKeyDown={e => e.stopPropagation()}
            onClick={e => { e.stopPropagation(); setFailureNode(a.id) }}>
            {t('pages.agents.failedEntries', { count: summary.failures.length })}
          </button>}
        </div>
      },
    },
    {
      key: 'version',
      header: t('pages.agents.version'),
      accessor: (a) => a.version ?? '',
      width: '1%',
      cell: (a) => (
        <span className="pw-mono text-xs text-fg-subtle">{a.version ?? '—'}</span>
      ),
    },
    {
      key: 'status',
      header: t('common.status'),
      accessor: (a) => a.status,
      width: '1%',
      cell: (a) => (
        <span
          className="inline-flex items-center gap-2"
          title={a.status_reason ?? undefined}
        >
          <span
            className={cn(
              'h-2 w-2 shrink-0 rounded-full',
              STATUS_DOT[a.status as AgentStatus] ?? 'bg-fg-subtle/50',
              a.status === 'online' && 'animate-pulse',
            )}
          />
          <Badge tone={STATUS_TONE[a.status as AgentStatus] ?? 'neutral'}>
            {t(`status.${a.status}`, a.status)}
          </Badge>
        </span>
      ),
    },
    {
      key: 'role',
      header: t('pages.agents.agentRole'),
      accessor: (a) => (a.acme_issuer ? 1 : 0),
      width: '1%',
      cell: (a) => (
        <Badge
          tone={a.acme_issuer ? 'brand' : 'neutral'}
          size="sm"
          dot
          title={t('pages.agents.acmeIssuerHint')}
        >
          {a.acme_issuer
            ? t('pages.agents.agentRoleIssuer')
            : t('pages.agents.agentRoleConsumer')}
        </Badge>
      ),
    },
    {
      key: 'tags',
      header: t('pages.agents.tags'),
      accessor: (a) => a.tags.join(','),
      width: '1%',
      cell: (a) =>
        a.tags.length === 0 ? (
          <span className="agent-no-tags text-xs text-fg-subtle">—</span>
        ) : (
          <div className="flex flex-wrap items-center gap-1">
            {a.tags.slice(0, 2).map((tag) => (
              <Badge key={tag} tone="neutral" size="sm" className="max-w-full whitespace-normal break-all">
                {tag}
              </Badge>
            ))}
            {a.tags.length > 2 && (
              <span className="text-xs text-fg-subtle">
                +{a.tags.length - 2}
              </span>
            )}
          </div>
        ),
    },
    {
      key: 'heartbeat',
      header: t('pages.agents.lastHeartbeat'),
      accessor: (a) => a.last_heartbeat ?? '',
      sortable: true,
      width: '1%',
      cell: (a) => (
        <span
          className={cn(
            'whitespace-nowrap text-[13px]',
            a.status === 'offline' ? 'text-fg-subtle' : 'text-fg',
          )}
          title={a.last_heartbeat ? formatDateTime(a.last_heartbeat) : undefined}
        >
          <span className="text-xs text-fg-subtle agent-cell-label">{t('pages.agents.lastHeartbeat')} · </span>
          {a.last_heartbeat ? formatRelative(a.last_heartbeat, now) : t('pages.agents.neverSeen')}
        </span>
      ),
    },
    {
      key: 'sync',
      header: t('pages.agents.lastSync'),
      accessor: (a) => a.last_config_sync_at ?? '',
      width: '1%',
      cell: (a) => (
        <div className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 text-xs md:flex-nowrap md:whitespace-nowrap">
          <p
            className="whitespace-nowrap text-[13px] text-fg"
            title={
              a.last_config_sync_at
                ? formatDateTime(a.last_config_sync_at)
                : undefined
            }
          >
            <span className="text-fg-subtle">{t('pages.agents.syncConfig')}:</span>{' '}
            {a.last_config_sync_at
              ? formatRelative(a.last_config_sync_at, now)
              : t('pages.agents.noSyncReport')}
          </p>
          <p
            className="whitespace-nowrap text-[13px] text-fg"
            title={
              a.last_policy_sync_at
                ? formatDateTime(a.last_policy_sync_at)
                : undefined
            }
          >
            <span className="text-fg-subtle">{t('pages.agents.syncPolicy')}:</span>{' '}
            {a.last_policy_sync_at
              ? formatRelative(a.last_policy_sync_at, now)
              : t('pages.agents.noSyncReport')}
          </p>
          {a.manual_sync && <span className="text-xs text-fg-subtle" title={formatDateTime(a.manual_sync.requested_at)}>
            {t(`pages.agents.manual_${a.manual_sync.status}`)}
          </span>}
        </div>
      ),
    },
    {
      key: 'row-actions',
      header: '',
      align: 'right',
      width: '1%',
      cell: (a) => (
        <div className="flex flex-wrap items-center justify-between gap-1 md:flex-nowrap md:justify-end" onClick={(e) => e.stopPropagation()}>
          {canWrite && syncButton(a, true)}
          {isAdmin && <>
            <Button size="icon" variant="ghost" aria-label={t('nav.staticDirectories')} title={t('nav.staticDirectories')}
              onClick={() => openRoots(a.id)} icon={<FolderOpen weight="duotone" className="h-4 w-4" />} />
            <Button size="icon" variant="ghost" aria-label={t('pages.agents.listenerPolicy.title')} title={t('pages.agents.listenerPolicy.title')}
              onClick={() => openListeners(a.id)} icon={<Network weight="duotone" className="h-4 w-4" />} />
          </>}
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('pages.agents.manageSites')}
            disabled={!canWrite}
            onClick={() => setSitesAgent(a)}
            icon={<Globe weight="duotone" className="h-4 w-4" />}
          />
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('pages.agents.rename')}
            disabled={!canWrite}
            onClick={() => openRename(a)}
            icon={<PencilSimple weight="duotone" className="h-4 w-4" />}
          />
          <Button
            size="icon"
            variant="ghost"
            className="hover:text-fg-danger"
            aria-label={t('pages.agents.remove')}
            disabled={!canWrite}
            onClick={() => setPendingDelete(a)}
            icon={<Trash weight="duotone" className="h-4 w-4" />}
          />
        </div>
      ),
    },
  ]

  const stats = [
    {
      key: 'total',
      label: t('pages.agents.totalAgents'),
      value: agentsQuery.data ? formatNumber(total) : undefined,
      icon: Desktop,
      tone: 'text-link bg-focus/10',
    },
    {
      key: 'online',
      label: t('status.online'),
      value: agentsQuery.data ? formatNumber(counts.online ?? 0) : undefined,
      icon: Plugs,
      tone: 'text-fg-success bg-success/12',
    },
    {
      key: 'degraded',
      label: t('status.degraded'),
      value: agentsQuery.data ? formatNumber(counts.degraded ?? 0) : undefined,
      icon: Lightning,
      tone: 'text-fg-warning bg-warning/12',
    },
    {
      key: 'offline',
      label: t('status.offline'),
      value: agentsQuery.data ? formatNumber(counts.offline ?? 0) : undefined,
      icon: Desktop,
      tone: 'text-fg-subtle bg-recessed',
    },
  ]

  const tabItems = [
    { value: 'agents', label: t('pages.agents.tabAgents') },
    { value: 'tunnels', label: t('pages.agents.tabTunnels') },
    ...(isAdmin ? [{ value: 'directories', label: t('nav.staticDirectories') }] : []),
  ]

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.agents.title')}
        description={t(tab === 'directories' ? 'nav.chooseDirectoryNode' : 'pages.agents.description')}
        actions={
          canWrite ? (
            <div className="flex items-center gap-2">
              <Button
                variant={tab === 'tunnels' ? 'primary' : 'secondary'}
                icon={<Plugs weight="duotone" className="h-4 w-4" />}
                onClick={() => {
                  setTab('tunnels')
                  setCreateTunnelOpen(true)
                }}
              >
                {t('pages.tunnels.create')}
              </Button>
              <Button
                variant={tab === 'agents' ? 'primary' : 'secondary'}
                icon={<Plus weight="bold" className="h-4 w-4" />}
                onClick={openEnroll}
              >
                {t('pages.agents.addNode')}
              </Button>
            </div>
          ) : undefined
        }
      />

      <InventoryTabs
        label={t('pages.agents.title')}
        items={tabItems}
        value={tab}
        onChange={setTab}
        className="mb-4"
      />

      {tab === 'directories' ? <MaintenanceTargets target="agents" /> : tab === 'agents' ? (
        <>
        {/* Fleet summary */}
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          {stats.map((stat) => {
            const Icon = stat.icon
            return (
              <Card key={stat.key}>
                <CardBody className="flex items-center gap-3 py-3.5">
                  <span
                    className={cn(
                      'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg',
                      stat.tone,
                    )}
                  >
                    <Icon weight="duotone" className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <p className="truncate text-xs text-fg-subtle">{stat.label}</p>
                    {stat.value === undefined ? (
                      <span className="pw-skeleton mt-1 block h-5 w-12 rounded" />
                    ) : (
                      <p className="tabular-nums text-lg font-semibold leading-tight text-fg-strong">
                        {stat.value}
                      </p>
                    )}
                  </div>
                </CardBody>
              </Card>
            )
          })}
        </div>

        {summaryQuery.data && (
          <div className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-line bg-elevated px-4 py-2.5 text-[13px] text-fg-subtle">
            <span>
              {t('pages.dashboard.requestsWindow')}:{' '}
              <strong className="tabular-nums text-fg-strong">
                {formatNumber(summaryQuery.data.requests)}
              </strong>
            </span>
            <span>
              {t('pages.dashboard.blockedWindow')}:{' '}
              <strong className="tabular-nums text-fg-danger">
                {formatNumber(summaryQuery.data.blocked_requests)}
              </strong>
            </span>
            <span>
              {t('pages.dashboard.avgLatency')}:{' '}
              <strong className="tabular-nums text-fg-strong">
                {formatLatency(summaryQuery.data.avg_latency_ms)}
              </strong>
            </span>
          </div>
        )}

        {statusQuery.data && !statusQuery.data.grpc_tls && (
          <p className="mb-4 flex items-start gap-2 rounded-md border border-warning/40 bg-warning/8 px-3 py-2 text-[13px] leading-relaxed text-fg">
            <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
            {t('pages.agents.grpcPlaintext')}
          </p>
        )}

        {/* Filters */}
        <div className="mb-4 grid grid-cols-2 items-center gap-2 md:flex md:flex-wrap md:gap-3">
          <div className="col-span-2 w-full md:max-w-xs">
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('pages.agents.searchPlaceholder')}
              prefixIcon={<MagnifyingGlass weight="duotone" />}
              aria-label={t('common.search')}
            />
          </div>
          <Select
            aria-label={t('common.status')}
            containerClassName="min-w-0" className="h-9 md:w-40"
            value={statusFilter}
            options={[
              { value: '', label: t('pages.agents.anyStatus') },
              ...AGENT_STATUSES.map((s) => ({ value: s, label: t(`status.${s}`, s) })),
            ]}
            onChange={(e) => setStatusFilter(e.target.value)}
          />
          <Select
            aria-label={t('pages.agents.site')}
            containerClassName="min-w-0" className="h-9 md:w-48"
            value={siteFilter}
            options={siteOptions}
            onChange={(e) => setSiteFilter(e.target.value)}
          />
          <Select
            aria-label={t('pages.agents.tags')}
            containerClassName="min-w-0" className="h-9 md:w-40"
            value={tagFilter}
            options={tagOptions}
            onChange={(e) => setTagFilter(e.target.value)}
          />
          <div className="ml-auto">
            <Button
              variant="ghost"
              loading={agentsQuery.isFetching}
              onClick={() => agentsQuery.refetch()}
              icon={<ArrowClockwise weight="duotone" className="h-4 w-4" />}
            >
              {t('common.refresh')}
            </Button>
          </div>
        </div>

        {agentsQuery.isError && !agentsQuery.data ? (
          <ErrorState
            error={agentsQuery.error}
            onRetry={() => agentsQuery.refetch()}
            retrying={agentsQuery.isFetching}
          />
        ) : (
          <Card>
            <CardBody className="p-0">
              {agentsQuery.isPending ? (
                <SkeletonRows rows={6} columns={7} />
              ) : agents.length === 0 ? (
                <EmptyState
                  className="py-14"
                  icon={<Desktop weight="duotone" className="h-8 w-8" />}
                  title={
                    search || statusFilter || siteFilter || tagFilter
                      ? t('pages.agents.noResults')
                      : t('pages.agents.empty')
                  }
                  description={
                    search || statusFilter || siteFilter || tagFilter
                      ? t('pages.agents.noResultsDescription')
                      : t('pages.agents.emptyDescription')
                  }
                  action={
                    search || statusFilter || siteFilter || tagFilter ? (
                      <Button
                        variant="secondary"
                        onClick={() => {
                          setSearch('')
                          setStatusFilter('')
                          setSiteFilter('')
                          setTagFilter('')
                        }}
                      >
                        {t('common.reset')}
                      </Button>
                    ) : canWrite ? (
                      <Button
                        variant="primary"
                        icon={<Plus weight="bold" className="h-4 w-4" />}
                        onClick={openEnroll}
                      >
                        {t('pages.agents.addNode')}
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <Table
                  className="agent-inventory"
                  columns={columns}
                  data={agents}
                  pageSize={20}
                  rowKey={(a) => a.id}
                  dense
                  onRowClick={(a) => setDetail(a)}
                />
              )}
            </CardBody>
          </Card>
        )}
        </>
      ) : (
        <TunnelsTab
          createOpen={createTunnelOpen}
          onCreateOpenChange={setCreateTunnelOpen}
        />
      )}

      {/* Agent detail */}
      {isAdmin && rootNode && <StaticRootsDialog key={rootNode} node={rootNode}
        name={agents.find(a=>a.id===rootNode)?.hostname} close={()=>openRoots(null)}/>}
      {isAdmin && listenerNode && <ListenerPolicyDialog key={listenerNode} node={listenerNode}
        name={agents.find(a => a.id === listenerNode)?.hostname} close={() => openListeners(null)} />}
      <Dialog open={Boolean(failureAgent)} onClose={() => setFailureNode(null)} size="lg"
        title={t('pages.agents.failureDetails')} description={failureAgent && displayName(failureAgent)}>
        {failureAgent && (failureAgent.entry_summary?.failures.length ? <div className="overflow-auto" tabIndex={0}>
          <table className="w-full whitespace-nowrap text-left text-sm">
            <thead className="text-fg-subtle"><tr>
              {[t('pages.agents.site'), t('pages.siteDetail.deployment.entry'), t('pages.siteDetail.deployment.failureReason')].map(label =>
                <th key={label} scope="col" className="px-3 py-2">{label}</th>)}
            </tr></thead>
            <tbody>{failureAgent.entry_summary.failures.map(f =>
              <tr key={f.site_id + ':' + f.protocol + ':' + f.port} className="border-t border-line">
                <td className="px-3 py-2"><Link className="text-link hover:underline" to={`/sites/${f.site_id}/basic`}>{f.domain}</Link></td>
                <td className="px-3 py-2 font-mono">{f.protocol.toUpperCase()} {f.port}</td>
                <td className="px-3 py-2 text-fg-danger">{t('pages.siteDetail.deployment.' + (f.reason ?? 'failed'))}</td>
              </tr>)}</tbody>
          </table>
        </div> : <p role="status">{t('pages.agents.noFailedEntries')}</p>)}
      </Dialog>
      <Dialog
        open={detail !== null}
        onClose={() => setDetail(null)}
        size="wide"
        title={detail ? displayName(detail) : undefined}
        description={detail ? `${detail.hostname} · ${detail.ip_address}` : undefined}
        footer={
          <>
            {canWrite && detail && (
              <div className="mr-auto flex min-w-0 flex-1 flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setSitesAgent(detail)}
                  icon={<Globe weight="duotone" className="h-3.5 w-3.5" />}
                >
                  {t('pages.agents.manageSites')}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => openRename(detail)}
                  icon={<PencilSimple weight="duotone" className="h-3.5 w-3.5" />}
                >
                  {t('pages.agents.rename')}
                </Button>
                {syncButton(detail)}
                {COMMANDS.map((command) => (
                  <Button
                    key={command}
                    size="sm"
                    variant="secondary"
                    onClick={() => setPendingCommand({ agent: detail, command })}
                  >
                    {t(`pages.agents.command_${command}`, command)}
                  </Button>
                ))}
              </div>
            )}
            <Button variant="ghost" onClick={() => setDetail(null)}>
              {t('common.close')}
            </Button>
          </>
        }
      >
        {detail && (
          <div className="flex flex-col gap-4">
            {syncReceipt(detail)}
            {unissuablePending && (
              <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <span className="flex items-start gap-2">
                  <Warning
                    weight="duotone"
                    className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning"
                  />
                  {t('pages.agents.noIssuerBanner', {
                    domain: unissuablePending.domain,
                  })}
                </span>
                <div className="flex flex-wrap items-center gap-2 pl-6">
                  {canWrite && (
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={setAcmeIssuer.isPending}
                      onClick={() => setPendingIssuer(true)}
                    >
                      {t('pages.agents.setIssuerNow')}
                    </Button>
                  )}
                  <Link
                    to={
                      unissuablePending.site_id
                        ? `/ssl?site=${unissuablePending.site_id}&new=1&mode=manual`
                        : '/ssl'
                    }
                    className="text-xs font-medium text-link underline underline-offset-2"
                  >
                    {t('pages.agents.useUploadInstead')}
                  </Link>
                </div>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-2">
                <span
                  className={cn(
                    'h-2 w-2 rounded-full',
                    STATUS_DOT[detail.status as AgentStatus] ?? 'bg-fg-subtle/50',
                  )}
                />
                <Badge tone={STATUS_TONE[detail.status as AgentStatus] ?? 'neutral'}>
                  {t(`status.${detail.status}`, detail.status)}
                </Badge>
              </span>
              {detail.connected && <Badge tone="success">{t('pages.agents.connected')}</Badge>}
              {detail.pending_commands > 0 && (
                <Badge tone="warning">
                  {t('pages.agents.pendingCommands')}: {detail.pending_commands}
                </Badge>
              )}
            </div>

            {detail.status_reason && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.configNotApplied')}{' '}
                  <span className="pw-mono break-words text-xs">{detail.status_reason}</span>
                </p>
              </div>
            )}

            {detail.config_in_sync === false && detail.status === 'online' && !detail.status_reason && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.configDrift')}{' '}
                  <span className="pw-mono break-words text-xs">
                    {t('pages.agents.configDriftDetail', {
                      expected: detail.expected_config_hash ?? '—',
                      reported: detail.config_hash ?? '—',
                    })}
                  </span>
                </p>
              </div>
            )}
            <NodeSiteEntries key={detail.id} id={detail.id} scope={detail.site_scope} />

            {(detail.logs_dropped ?? 0) > 0 && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.logsDropped', {
                    dropped: formatNumber(detail.logs_dropped ?? 0),
                  })}
                </p>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <MetricTile
                icon={<Cpu weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.cpuCores')}
                value={detail.cpu_cores != null ? String(detail.cpu_cores) : '—'}
              />
              <MetricTile
                icon={<HardDrives weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.hostMemory')}
                value={detail.memory_bytes != null ? formatSize(detail.memory_bytes) : '—'}
              />
              <MetricTile
                icon={<Desktop weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.binaryMemory')}
                value={detail.process_rss_bytes != null ? formatSize(detail.process_rss_bytes) : '—'}
              />
              <MetricTile
                icon={<Lightning weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.version')}
                value={detail.version ?? '—'}
              />
            </div>

            {/* Tags: the cluster labels tag-targeted sites follow. */}
            <div className="rounded-lg border border-line bg-recessed/30 px-3 py-3">
              <p className="text-[13px] font-medium text-fg">
                {t('pages.agents.tagsTitle')}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
                {t('pages.agents.tagsHint')}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {draftTags.map((tag) => (
                  <span
                    key={tag}
                    className="inline-flex items-center gap-1 rounded-full border border-line bg-elevated px-2 py-0.5 text-[11px] text-fg"
                  >
                    {tag}
                    {canWrite && (
                      <button
                        type="button"
                        aria-label={t('common.remove')}
                        onClick={() =>
                          setTagDraft({
                            id: detail.id,
                            tags: draftTags.filter((item) => item !== tag),
                          })
                        }
                      >
                        <X weight="bold" className="h-3 w-3" />
                      </button>
                    )}
                  </span>
                ))}
                {draftTags.length === 0 && (
                  <span className="text-xs text-fg-subtle">
                    {t('pages.agents.tagsEmpty')}
                  </span>
                )}
              </div>
              {canWrite && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    value={tagInput}
                    list="agent-tag-suggestions"
                    placeholder={t('pages.agents.tagPlaceholder')}
                    aria-label={t('pages.agents.tagPlaceholder')}
                    className="h-8 w-48 rounded-md border border-line bg-elevated px-2 text-[13px] text-fg outline-none focus:border-brand"
                    onChange={(e) => setTagInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key !== 'Enter') return
                      e.preventDefault()
                      addTag()
                    }}
                  />
                  <datalist id="agent-tag-suggestions">
                    {tagOptions
                      .filter((option) => option.value)
                      .map((option) => (
                        <option key={option.value} value={option.value} />
                      ))}
                  </datalist>
                  <Button size="sm" variant="ghost" onClick={addTag}>
                    {t('common.add')}
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    loading={saveTags.isPending}
                    onClick={() =>
                      saveTags.mutate({ id: detail.id, tags: draftTags })
                    }
                  >
                    {t('common.save')}
                  </Button>
                </div>
              )}
            </div>

            {/* Sites and certificates: the dependency chain the old dialog
                hid behind a single "ACME issuer" row. */}
            <div className="rounded-lg border border-line bg-recessed/30 px-3 py-3">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[13px] font-medium text-fg">
                  {t('pages.agents.tlsSection')}
                </p>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
                {t(detail.site_scope === 'selected' ? 'pages.agents.siteScopeSelectedHint' : 'pages.agents.siteScopeAllHint')}
              </p>

              <div className="mt-3">
                <Switch
                  checked={detail.acme_issuer}
                  disabled={!canWrite || setAcmeIssuer.isPending}
                  onCheckedChange={(value) => setPendingIssuer(value)}
                  label={t('pages.agents.acmeIssuerSwitch')}
                  description={t('pages.agents.acmeIssuerHint')}
                />
              </div>

              <div className="mt-3">
                <p className="text-xs font-medium text-fg-subtle">
                  {t('pages.agents.tlsDependencies')}
                </p>
                {certError ? (
                  <ErrorState variant="inline" error={certError} onRetry={() => {
                    void certsQuery.refetch()
                    if (needsScope) void scopeQuery.refetch()
                  }} />
                ) : certLoading ? (
                  <p role="status" className="text-xs text-fg-subtle">{t('common.loading')}</p>
                ) : agentCerts.length === 0 ? (
                  <p className="mt-1 text-xs text-fg-subtle">
                    {t('pages.agents.tlsDependenciesEmpty')}
                  </p>
                ) : (
                  <ul className="mt-1 flex flex-col gap-1">
                    {agentCerts.slice(0, 3).map((cert) => (
                      <li
                        key={cert.id}
                        className="flex items-center justify-between gap-2 text-xs"
                      >
                        <span className="pw-mono min-w-0 truncate text-fg">
                          {cert.domain}
                        </span>
                        <Badge
                          tone={
                            cert.status === 'active'
                              ? 'success'
                              : cert.status === 'pending'
                                ? 'info'
                                : 'danger'
                          }
                          size="sm"
                          dot
                        >
                          {t(
                            `pages.sslGlobal.status_${cert.status}`,
                            cert.status,
                          )}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                )}
                {!certError && !certLoading && agentCerts.length > 3 && (
                  <Link
                    to="/ssl"
                    className="mt-1 inline-block text-xs font-medium text-link underline underline-offset-2"
                  >
                    {t('pages.ssl.viewAllCertificates')}
                  </Link>
                )}
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
              <DetailRow label={t('pages.agents.publicIp')} value={detail.public_ip} mono />
              <DetailRow label={t('pages.agents.privateIp')} value={detail.private_ip} mono />
              <DetailRow label={t('pages.agents.ipAddress')} value={detail.ip_address} />
              <DetailRow label={t('pages.agents.os')} value={detail.os_info ?? '—'} />
              <DetailRow
                label={t('pages.agents.peerIp')}
                value={
                  detail.peer_ip
                    ? `${detail.peer_ip}${
                        detail.peer_ip_seen_at
                          ? ` · ${formatRelative(detail.peer_ip_seen_at, now)}`
                          : ''
                      }`
                    : t('pages.agents.neverSeen')
                }
                title={
                  peerAddressHint(detail) === 'private'
                    ? t('pages.agents.peerPrivateHint')
                    : undefined
                }
                mono
              />
              <DetailRow
                label={t('pages.agents.lastHeartbeat')}
                value={
                  detail.last_heartbeat
                    ? `${formatRelative(detail.last_heartbeat, now)} · ${formatDateTime(detail.last_heartbeat)}`
                    : t('pages.agents.neverSeen')
                }
              />
              <DetailRow
                label={t('pages.agents.lastConfigSync')}
                value={
                  detail.last_config_sync_at
                    ? `${formatRelative(detail.last_config_sync_at, now)} · ${formatDateTime(detail.last_config_sync_at)}`
                    : t('pages.agents.noSyncReport')
                }
              />
              <DetailRow
                label={t('pages.agents.lastPolicySync')}
                value={
                  detail.last_policy_sync_at
                    ? `${formatRelative(detail.last_policy_sync_at, now)} · ${formatDateTime(detail.last_policy_sync_at)}`
                    : t('pages.agents.noSyncReport')
                }
              />
              {detail.tunnel_listener_error && (
                <div className="flex items-start gap-2 rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg">
                  <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-danger" />
                  <p className="min-w-0">
                    {t('pages.agents.tunnelListenerFailed')}{' '}
                    <span className="pw-mono break-words text-xs">
                      {detail.tunnel_listener_error}
                    </span>
                  </p>
                </div>
              )}
              <DetailRow
                label={t('pages.agents.tunnelListener')}
                value={
                  detail.tunnel_listener_addr
                    ? `${detail.tunnel_listener_addr}${
                        detail.tunnel_cert_sha256
                          ? ` · ${t('pages.agents.tunnelFingerprint', {
                              fingerprint: detail.tunnel_cert_sha256.slice(0, 16),
                            })}`
                          : ''
                      }`
                    : t('pages.agents.tunnelListenerOff')
                }
                mono
              />
              <DetailRow
                label={t('pages.agents.tunnelIngress')}
                value={
                  detail.tunnel_ingress_addr ? (
                    <span className="inline-flex items-center gap-2">
                      <span className="pw-mono">{detail.tunnel_ingress_addr}</span>
                      {canWrite && (
                        <Button
                          size="sm"
                          variant="ghost"
                          title={t('pages.agents.tunnelIngressEdit')}
                          onClick={() => {
                            setIngressValue(detail.tunnel_ingress_addr ?? '')
                            setIngressAgent(detail)
                          }}
                        >
                          <PencilSimple weight="duotone" className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </span>
                  ) : canWrite ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setIngressValue('')
                        setIngressAgent(detail)
                      }}
                    >
                      {t('pages.agents.tunnelIngressSet')}
                    </Button>
                  ) : (
                    t('pages.agents.tunnelIngressUnset')
                  )
                }
              />
              <DetailRow label={t('pages.agents.registeredAt')} value={formatDateTime(detail.registered_at)} />
              <DetailRow label={t('pages.agents.agentId')} value={detail.id} mono />
              <DetailRow label={t('pages.agents.configHash')} value={detail.config_hash} mono />
              <DetailRow
                label={t('pages.agents.expectedConfigHash')}
                value={detail.expected_config_hash}
                mono
              />
              <DetailRow label={t('pages.agents.apiKeyId')} value={detail.api_key_id} mono />
            </dl>

            <div className="border-t border-line pt-4">
              <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-fg-strong">
                  {t('pages.agents.probe.title')}
                </h3>
                <span className="text-[11px] text-fg-subtle">
                  {t('pages.agents.probe.cadence')}
                </span>
              </div>
              <AgentProbePanel agentId={detail.id} />
            </div>
          </div>
        )}
      </Dialog>

      {sitesAgent && <AgentSitesDialog key={sitesAgent.id} agent={sitesAgent}
        close={() => {
          setSitesAgent(null)
          invalidate()
        }}
        saved={agent => {
          toast.success(t('pages.agents.sitesSaved'), displayName(agent))
          setSitesAgent(null)
          setDetail(prev => prev?.id === agent.id ? agent : prev)
          invalidate()
        }} />}

      {/* ACME issuer role confirmation — enabling hands the node the ability
          to open orders (and DNS credentials with DNS-01). */}
      <ConfirmDialog
        open={pendingIssuer !== null}
        onClose={() => setPendingIssuer(null)}
        onConfirm={() => {
          if (!detail || pendingIssuer === null) return
          setAcmeIssuer.mutate({ id: detail.id, value: pendingIssuer })
          setPendingIssuer(null)
        }}
        tone="primary"
        title={t('pages.agents.acmeIssuerConfirmTitle')}
        description={t('pages.agents.acmeIssuerConfirmBody')}
        confirmLabel={t('common.confirm')}
        loading={setAcmeIssuer.isPending}
      />

      {/* Command confirmation */}
      <ConfirmDialog
        open={pendingCommand !== null}
        onClose={() => setPendingCommand(null)}
        onConfirm={() => {
          if (!pendingCommand) return
          if (pendingCommand.command === 'flush_logs') flushLogs.mutate()
          else sendCommand.mutate(pendingCommand)
        }}
        tone="primary"
        title={
          pendingCommand
            ? t(`pages.agents.command_${pendingCommand.command}`, pendingCommand.command)
            : ''
        }
        description={t('pages.agents.commandConfirmDescription')}
        confirmLabel={t('common.confirm')}
        loading={sendCommand.isPending}
      >
        {pendingCommand && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="text-[13px] font-medium text-fg-strong">{displayName(pendingCommand.agent)}</p>
            <p className="pw-mono mt-0.5 text-xs text-fg-subtle">
              {pendingCommand.agent.ip_address}
            </p>
          </div>
        )}
      </ConfirmDialog>

      {/* Remove confirmation */}
      <ConfirmDialog
        open={pendingDelete !== null}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete.id)}
        title={t('pages.agents.removeTitle')}
        description={t('pages.agents.removeDescription')}
        confirmLabel={t('pages.agents.remove')}
        loading={remove.isPending}
      >
        {pendingDelete && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="text-[13px] font-medium text-fg-strong">{displayName(pendingDelete)}</p>
            <p className="pw-mono mt-0.5 text-xs text-fg-subtle">
              {pendingDelete.hostname} · {pendingDelete.ip_address}
            </p>
            <p className="mt-1.5 text-xs text-fg-subtle">
              {pendingDelete.site_domains.length > 0
                ? t('pages.agents.removeSiteNote', {
                    domain: pendingDelete.site_domains.join(', '),
                  })
                : t('pages.agents.removeUnassignedNote')}
            </p>
          </div>
        )}
      </ConfirmDialog>

      {/* Enrol a new node */}
      <Dialog
        open={enrollOpen}
        dismissible={!enrolling && !enrollResult}
        onClose={closeEnroll}
        size={packageInfo ? 'wide' : 'md'}
        title={t('pages.agents.addNode')}
        description={enrollResult ? undefined : t('pages.agents.addNodeDescription')}
        footer={
          enrollResult ? (
            <Button variant="primary" onClick={finishEnroll}>
              {t('pages.agents.done')}
            </Button>
          ) : (
            <>
              <Button variant="ghost" disabled={enrolling} onClick={closeEnroll}>
                {t('common.cancel')}
              </Button>
              <Button variant="primary" loading={enrolling} onClick={submitEnroll}
                disabled={invalidAddress || invalidName || enrollFailure?.uncertain}>
                {t('pages.agents.generateCommand')}
              </Button>
            </>
          )
        }
      >
        <div className="flex flex-col gap-4">
          {enrollFailure && (
            <div role="alert" className="space-y-1 text-sm text-fg-danger [overflow-wrap:anywhere]">
              {enrollFailure.message && <p>{enrollFailure.message}</p>}
              {enrollFailure.uncertain && <p>{t('pages.agents.enrollUncertain')}{' '}
                <Link className="text-link underline" to="/api-keys" target="_blank" rel="noopener noreferrer">
                  {t('pages.apiKeys.title')}
                </Link>
              </p>}
            </div>
          )}

          {enrollResult ? (
            <>
              {packageInfo ? (
                <div className="space-y-2 text-[13px] leading-relaxed">
                  <p className="font-medium text-fg-strong">{t('pages.agents.packageIntro')}</p>
                  <dl className="grid min-w-0 gap-2 rounded-md border border-line p-3 sm:grid-cols-2">
                    {[
                      [t('pages.agents.version'), packageInfo.version],
                      [t('pages.agents.packagePlatform'), packageInfo.platform],
                      [t('pages.agents.packageOrigin'), packageInfo.origin],
                      [t('pages.agents.grpcEndpoint'), enrollResult.server_url],
                    ].map(([label, value]) => (
                      <div key={label} className="min-w-0">
                        <dt className="text-xs text-fg-subtle">{label}</dt>
                        <dd className="pw-mono break-all text-fg-strong">{value}</dd>
                      </div>
                    ))}
                    <div className="min-w-0 sm:col-span-2">
                      <dt className="text-xs text-fg-subtle">SHA-256</dt>
                      <dd className="pw-mono break-all text-xs">{packageInfo.sha256}</dd>
                    </div>
                  </dl>
                </div>
              ) : <p className="text-[13px] leading-relaxed text-fg-subtle">{t('pages.agents.enrollIntro')}</p>}

              <div className="rounded-md border border-line bg-recessed/40 px-3 py-2.5 text-xs leading-relaxed">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-fg-subtle">
                    {t('pages.agents.controlPlaneCertificate')}
                  </span>
                  <Badge
                    tone={
                      enrollResult.certificate_source === 'self_signed'
                        ? 'warning'
                        : enrollResult.certificate_source === 'uploaded'
                          ? 'success'
                          : 'neutral'
                    }
                  >
                    {enrollResult.certificate_source === 'self_signed'
                      ? t('pages.agents.certSelfSigned')
                      : enrollResult.certificate_source === 'uploaded'
                        ? t('pages.agents.certUploaded')
                        : t('pages.agents.certUnknown')}
                  </Badge>
                  {!packageInfo && <span className="pw-mono break-all text-fg">{enrollResult.server_url}</span>}
                </div>
                {enrollResult.certificate_sans.length > 0 && (
                  <p className="mt-1.5 break-all text-fg-subtle">
                    {t('pages.agents.certSans', {
                      sans: enrollResult.certificate_sans.join(', '),
                    })}
                  </p>
                )}
                {enrollResult.server_tls_name && (
                  <p className="mt-1 break-all text-fg-subtle">
                    {t('pages.agents.certTlsName', { name: enrollResult.server_tls_name })}
                  </p>
                )}
                {enrollResult.server_ca_pem && (
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-fg-subtle">{t('pages.agents.certCaHint')}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={<DownloadSimple weight="duotone" className="h-3.5 w-3.5" />}
                      onClick={() =>
                        enrollResult.server_ca_pem &&
                        downloadPem('pingwaf-control-plane.crt', enrollResult.server_ca_pem)
                      }
                    >
                      {t('pages.agents.downloadCa')}
                    </Button>
                  </div>
                )}
              </div>

              {enrollResult.certificate_warning && (
                <p role="alert" className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-xs leading-relaxed text-fg [overflow-wrap:anywhere]">
                  <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
                  <span>{enrollResult.certificate_warning}</span>
                </p>
              )}

              <CommandBlock
                caption={t(packageInfo ? 'pages.agents.runCommand' : 'pages.agents.installDeploy')}
                copyLabel={packageInfo ? t('pages.agents.copyCommand') : undefined}
                command={enrollResult.install_command}
                onCopy={copyText}
              />

              {packageInfo && (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="min-w-0 flex-1 basis-60 text-[13px] leading-relaxed">{t('pages.agents.pasteKey')}</p>
                    <Button className="min-h-11 sm:min-h-9" variant="secondary" onClick={copyEnrollmentKey}
                      icon={<Copy weight="duotone" className="h-4 w-4" />}>
                      {t('pages.agents.copyKey')}
                    </Button>
                  </div>
                  {keyCopyFailed && <p role="alert" className="text-sm text-fg-danger">{t('pages.agents.keyCopyFailed')}</p>}
                  <p className="text-xs leading-relaxed text-fg-subtle">{t('pages.agents.installFailure')}</p>
                </div>
              )}

              <p className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-xs leading-relaxed text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
                <span>{t('pages.agents.enrollNeverExpires')}{' '}
                  <Link className="text-link underline" to="/api-keys" target="_blank" rel="noopener noreferrer">
                    {t('pages.apiKeys.title')}
                  </Link>
                  {enrollResult.token.length > 8 && <span className="pw-mono"> · {enrollResult.token.slice(0, 8)}…</span>}
                </span>
              </p>
            </>
          ) : (
            <>
              <Input
                label={t('pages.agents.enrollKeyName')}
                value={enrollName}
                autoFocus
                disabled={enrolling || enrollFailure?.uncertain}
                placeholder={t('pages.agents.nodeNamePlaceholder')}
                hint={t('pages.agents.nodeNameHint')}
                error={invalidName ? t('pages.agents.invalidKeyName') : undefined}
                onChange={(e) => { setEnrollName(e.target.value); setEnrollFailure(null) }}
              />
              <Input
                label={t('pages.agents.controlPlaneAddress')}
                value={enrollServerUrl}
                disabled={enrolling || enrollFailure?.uncertain}
                autoComplete="off"
                spellCheck={false}
                placeholder={t('pages.agents.autoEndpoint')}
                hint={t('pages.agents.controlPlaneAddressHint')}
                error={invalidAddress ? t('pages.agents.invalidEndpoint') : undefined}
                onPaste={e => {
                  // A single-line input would silently strip embedded line breaks.
                  if (/[\r\n]/.test(e.clipboardData.getData('text').trim())) {
                    e.preventDefault()
                    setPasteRejected(true)
                  }
                }}
                onChange={e => {
                  setEnrollServerUrl(e.target.value)
                  setPasteRejected(false)
                  setEnrollFailure(null)
                }}
              />
            </>
          )}
        </div>
      </Dialog>

      {/* Tunnel ingress address */}
      <Dialog
        open={ingressAgent !== null}
        onClose={() => setIngressAgent(null)}
        size="md"
        title={t('pages.agents.tunnelIngressTitle')}
        description={ingressAgent?.hostname}
        footer={
          <>
            <Button variant="ghost" onClick={() => setIngressAgent(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={saveIngress.isPending}
              onClick={() =>
                ingressAgent &&
                saveIngress.mutate({ id: ingressAgent.id, value: ingressValue.trim() })
              }
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Input
          label={t('pages.agents.tunnelIngress')}
          value={ingressValue}
          autoFocus
          placeholder={t('pages.agents.tunnelIngressPlaceholder')}
          hint={t('pages.agents.tunnelIngressHint')}
          onChange={(e) => setIngressValue(e.target.value)}
        />
      </Dialog>

      {/* Rename / display name */}
      <Dialog
        open={renameAgent !== null}
        dismissible={!rename.isPending}
        onClose={() => setRenameAgent(null)}
        size="md"
        title={t('pages.agents.renameTitle')}
        description={renameAgent?.hostname}
        footer={
          <>
            <Button variant="ghost" disabled={rename.isPending} onClick={() => setRenameAgent(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={rename.isPending}
              onClick={() =>
                renameAgent && rename.mutate({ id: renameAgent.id, value: renameValue.trim() })
              }
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Input
          label={t('pages.agents.displayNameLabel')}
          value={renameValue}
          autoFocus
          maxLength={100}
          disabled={rename.isPending}
          placeholder={renameAgent?.hostname}
          hint={t('pages.agents.displayNameHint')}
          onChange={(e) => setRenameValue(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && renameAgent && !rename.isPending) {
              rename.mutate({ id: renameAgent.id, value: renameValue.trim() })
            }
          }}
        />
      </Dialog>
    </div>
  )
}

/** One of the ready-to-paste enrolment commands, with its own copy button. */
function CommandBlock({
  caption,
  copyLabel,
  command,
  onCopy,
}: {
  caption: string
  copyLabel?: string
  command: string
  onCopy: (value: string) => void
}) {
  const { t } = useTranslation()
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <span className="min-w-0 flex-1 basis-60 text-[13px] leading-relaxed">{caption}</span>
        <Button
          size="sm"
          variant="ghost"
          className="min-h-11 sm:min-h-9"
          aria-label={copyLabel ?? `${t('pages.agents.copy')}: ${caption}`}
          icon={<Copy weight="duotone" className="h-3.5 w-3.5" />}
          onClick={() => onCopy(command)}
        >
          {copyLabel ?? t('pages.agents.copy')}
        </Button>
      </div>
      <pre tabIndex={0} aria-label={caption} className="pw-mono max-h-60 overflow-y-auto break-all whitespace-pre-wrap rounded-md border border-line bg-recessed px-3 py-2 text-xs text-fg">{command}</pre>
    </div>
  )
}

function MetricTile({
  icon,
  label,
  value,
}: {
  icon: ReactNode
  label: string
  value: string
}) {
  return (
    <div className="rounded-lg border border-line bg-recessed px-3 py-2.5">
      <span className="flex items-center gap-1.5 text-[11px] text-fg-subtle">
        {icon}
        {label}
      </span>
      <p className="mt-1 truncate text-sm font-medium text-fg-strong">{value}</p>
    </div>
  )
}

function DetailRow({
  label,
  value,
  mono,
  title,
}: {
  label: string
  /** A plain string, or a small inline control (the tunnel ingress editor). */
  value: ReactNode
  mono?: boolean
  title?: string
}) {
  const text = value === null || value === undefined || value === '' ? '—' : value
  return (
    <div className="flex min-w-0 items-baseline justify-between gap-3 border-b border-line/60 pb-1.5">
      <dt className="shrink-0 text-xs text-fg-subtle">{label}</dt>
      <dd
        className={cn('min-w-0 truncate text-right text-[13px] text-fg', mono && 'pw-mono text-xs')}
        title={title}
      >
        {text}
      </dd>
    </div>
  )
}

export default AgentsPage
