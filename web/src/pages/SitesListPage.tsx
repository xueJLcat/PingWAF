import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Plus,
  Globe,
  MagnifyingGlass,
  Pause,
  PencilSimple,
  Play,
  Trash,
  X,
  Warning,
  CopySimple,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { InventoryTabs, MaintenanceTargets } from './MaintenanceTargetsPage'
import { Card, CardBody } from '@/components/ui/Card'
import { Badge, type BadgeTone } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Switch } from '@/components/ui/Switch'
import { Table, type Column } from '@/components/ui/Table'
import { Dialog } from '@/components/ui/Dialog'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Pagination } from '@/components/ui/Pagination'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { EmptyState } from '@/components/ui/EmptyState'
import { TlsBadge } from '@/components/ssl/TlsBadge'
import { useToast } from '@/components/ui/Toast'
import { ErrorState } from '@/components/ErrorState'
import { sitesApi, siteKeys } from '@/api/sites'
import { staticApi } from '@/api/staticSites'
import { sslApi } from '@/api/ssl'
import { useAuthStore } from '@/stores/authStore'
import { Select } from '@/components/ui/Select'
import { allowsCertificateIssuance, changeIngressRows, hasHttpsIngress, ingressPortError, ingressRows, siteEditRequest } from './sites/ingressForm'
import { SiteArchiveField } from './sites/SiteArchiveField'
import { SiteIngressFields } from './sites/SiteIngressFields'
import { defaultIngress, ingressRequest, siteListener, type IngressDraft } from './sites/ingressForm'
import { ApiError } from '@/api/client'
import {
  isDomainConflictError,
  localizedErrorMessage,
  messageForErrorCode,
} from '@/lib/errorMessages'
import { analyticsApi, analyticsKeys } from '@/api/analytics'
import { useCanWrite, useDebouncedValue } from '@/hooks'
import {
  formatSiteAddress,
  formatDateTime,
  formatDateTimeWithZone,
  formatNumber,
} from '@/lib/format'
import type {
  CloneSiteRequest,
  CreateSiteRequest,
  Site,
  SiteStatus,
  RedirectHandler,
  StaticDirectoryHandler,
  ZipHandler,
  UpdateSiteRequest,
} from '@/api/types'

const STATUS_TONE: Record<SiteStatus, BadgeTone> = {
  active: 'success',
  paused: 'warning',
  pending: 'neutral',
}

/** Per-field form errors — one slot per validated field. */
interface SiteFormErrors {
  name?: string
  domain?: string
  alternateDomains?: string
  upstream?: string
  top?: string
}

interface SiteFormState {
  zip: ZipHandler | null
  draftId?: string
  directory: StaticDirectoryHandler | null
  handler: RedirectHandler | null
  certificateId: string
  ingress: IngressDraft
  name: string
  domain: string
  alternateDomains: string[]
  upstreamAddress: string
  upstreamTls: boolean
}

const emptyForm: SiteFormState = {
  zip: null,
  handler: null,
  directory: null,
  certificateId: '',
  ingress: defaultIngress,
  name: '',
  domain: '',
  alternateDomains: [],
  upstreamAddress: '',
  upstreamTls: false,
}

/**
 * A hostname, optionally a wildcard: `*.` may only lead, its base needs at
 * least two labels, so `*.com` is not a valid hostname.
 */
const DOMAIN_PATTERN = /^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/

/** Drops a pasted scheme/trailing path and lower-cases the hostname. */
function normaliseDomainInput(value: string): string {
  return value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')
}

function redirectPreview(handler: RedirectHandler) {
  try {
    const target = new URL(handler.target)
    if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) return ''
    if (handler.preserve_path) target.pathname = target.pathname.replace(/\/+$/, '') + '/example'
    if (handler.preserve_query) target.search += target.search ? '&page=1' : '?page=1'
    return target.href
  } catch {
    return ''
  }
}

function AdditionalListeners({ site }: { site: Site }) {
  if (!site.additional_ingresses?.length) return null
  const ports = site.additional_ingresses.map(row => row.replace(':', ' ').toUpperCase())
  return <span className="block max-w-64 text-xs text-fg-subtle [text-wrap:balance]">
    {ports.map(port => <span key={port} className="mr-2 inline-block whitespace-nowrap">+ {port}</span>)}
  </span>
}

type DeleteImpact = Awaited<ReturnType<typeof staticApi.deletion>>

function needsImpact(site: Site) {
  return site.site_handler?.kind === 'zip' || site.site_handler?.kind === 'static'
}

export function SitesListPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const isAdmin = useAuthStore(s => s.user?.role === 'admin')
  const user = useAuthStore(s => s.user?.id)

  const [query, setQuery] = useState('')
  const debouncedQuery = useDebouncedValue(query.trim(), 350)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<Site | null>(null)
  const [form, setForm] = useState<SiteFormState>(emptyForm)
  const [formErrors, setFormErrors] = useState<SiteFormErrors>({})
  const [archiveBusy, setArchiveBusy] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [batch, setBatch] = useState<{
    kind: 'pause' | 'resume' | 'delete'
    total: number
    done: number
    failed: string[]
  } | null>(null)
  const [pendingBatchToggle, setPendingBatchToggle] = useState<
    'pause' | 'resume' | null
  >(null)
  // Freeze the exact rows shown at confirmation, even if search or a refetch changes the list.
  const [pendingDelete, setPendingDelete] = useState<{ rows: Site[]; batch: boolean } | null>(null)
  const [pendingToggle, setPendingToggle] = useState<Site | null>(null)
  // Mobile card list pages client-side; the desktop table keeps its own pager.
  const [cardPage, setCardPage] = useState(1)

  /* ── Clone dialog ────────────────────────────────────────────────── */
  const [cloneOpen, setCloneOpen] = useState(false)
  const [cloneSource, setCloneSource] = useState<Site | null>(null)
  const [cloneForm, setCloneForm] = useState<SiteFormState>(emptyForm)
  const [cloneErrors, setCloneErrors] = useState<SiteFormErrors>({})
  /** Backend message for a domain conflict, shown as detail under the field. */
  const [cloneConflictDetail, setCloneConflictDetail] = useState<string | null>(null)
  /** Cloning copies secrets, so the operator must acknowledge it explicitly. */
  const [cloneSensitiveAck, setCloneSensitiveAck] = useState(false)

  const [searchParams, setSearchParams] = useSearchParams()
  const protectionView = searchParams.get('view') === 'protection'
  const sitesQuery = useQuery({
    enabled: !protectionView,
    queryKey: siteKeys.list({ search: debouncedQuery || undefined }),
    queryFn: () => sitesApi.inventory({ search: debouncedQuery || undefined }),
    select: (page) => page.items,
  })

  // Per-site request/blocked counters live in analytics, not in `/sites`.
  const trafficQuery = useQuery({
    enabled: !protectionView,
    queryKey: analyticsKeys.sites({}),
    queryFn: () => analyticsApi.sitesOverview(),
    staleTime: 60_000,
  })

  const trafficBySite = useMemo(() => {
    const map = new Map<string, { requests: number; blocked: number }>()
    for (const row of trafficQuery.data?.sites ?? []) {
      map.set(row.site_id, { requests: row.requests, blocked: row.blocked })
    }
    return map
  }, [trafficQuery.data])

  const sites = useMemo(() => sitesQuery.data ?? [], [sitesQuery.data])

  const activeIds = sites.filter(site => site.status === 'active').map(site => site.id)
  const summaries = useQuery({
    queryKey: [...siteKeys.all, 'deployment-summaries', activeIds],
    queryFn: () => sitesApi.deploymentSummaries(activeIds),
    enabled: !protectionView && activeIds.length > 0,
    refetchInterval: 20_000,
  })
  const statusCell = (site: Site) => {
    const entry = summaries.data?.[site.id]
    const base = 'pages.siteDetail.deployment.'
    if (site.status !== 'active') {
      return <Badge size="sm" tone={STATUS_TONE[site.status as SiteStatus] ?? 'neutral'} dot>{t(`status.${site.status}`, site.status)}</Badge>
    }
    let label = t(base + 'unknown')
    let tone: 'neutral' | 'success' | 'danger' | 'warning' = 'neutral'
    if (entry && !summaries.isError) {
      label = entry.total ? t(base + 'count', { ...entry }) : t(base + 'unassigned')
      if (entry.failed) {
        label += ' · ' + t(base + 'failed')
        tone = 'danger'
      } else if (entry.unknown) {
        label += ' · ' + t(base + 'unknown')
        tone = 'warning'
      } else if (entry.total > 0) {
        tone = entry.applied === entry.total ? 'success' : 'warning'
      }
    }
    return <Badge size="sm" tone={tone} dot className="tabular-nums" title={t(base + 'enabled') + ' · ' + label}>
      <span className="sr-only">{t(base + 'enabled')} · </span>{label}
    </Badge>
  }

  /* ── Row selection (Z1 batch operations) ─────────────────────────── */
  const selectedIds = useMemo(
    () => sites.filter((s) => selected.has(s.id)).map((s) => s.id),
    [sites, selected],
  )
  const allSelected = sites.length > 0 && selectedIds.length === sites.length
  const someSelected = selectedIds.length > 0 && !allSelected

  const toggleRow = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  const toggleAll = () =>
    setSelected(allSelected ? new Set() : new Set(sites.map((s) => s.id)))

  const clearSelection = () => setSelected(new Set())

  /**
   * Runs a mutation over the selection sequentially, tracking progress so the
   * batch bar can show "3/10" while it runs. Failures are collected and
   * summarised at the end; the list is invalidated once, after the loop.
   */
  const runBatch = async (
    kind: 'pause' | 'resume' | 'delete',
    rows: Site[],
    apply: (row: Site) => Promise<unknown>,
  ) => {
    const failed: string[] = []
    for (let done = 0; done < rows.length; done++) {
      setBatch({ kind, total: rows.length, done, failed: [...failed] })
      try {
        await apply(rows[done])
      } catch {
        failed.push(formatSiteAddress(rows[done]) || rows[done].id)
      }
    }
    setBatch({ kind, total: rows.length, done: rows.length, failed: [...failed] })
    invalidate()
    clearSelection()
    if (failed.length === 0) {
      toast.success(t('common.batch.done', { count: rows.length }))
    } else {
      toast.error(
        t('common.batch.partial', {
          failed: failed.length,
          total: rows.length,
          names: failed.slice(0, 3).join(', '),
        }),
      )
    }
    setBatch(null)
  }

  const batchPause = () => {
    setPendingBatchToggle(null)
    void runBatch(
      'pause',
      sites.filter((s) => selected.has(s.id) && s.status === 'active'),
      (s) => sitesApi.update(s.id, { status: 'paused' }),
    )
  }

  const batchResume = () => {
    setPendingBatchToggle(null)
    void runBatch(
      'resume',
      sites.filter((s) => selected.has(s.id) && s.status === 'paused'),
      (s) => sitesApi.update(s.id, { status: 'active' }),
    )
  }

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: siteKeys.all })
    void queryClient.invalidateQueries({ queryKey: analyticsKeys.all })
    void queryClient.invalidateQueries({ queryKey: ['maintenance-targets', user, 'sites'] })
    for (const key of ['static-sites', 'static-versions', 'static-operations', 'static-drafts-list']) {
      void queryClient.invalidateQueries({ queryKey: [key] })
    }
  }

  const refreshPortClaims = (err: unknown) => {
    if (err instanceof ApiError && (err.code === 'site.ingress_protocol_conflict' || err.status === 409)) {
      void ingressInventory.refetch()
    }
  }

  /** The site just created, while the HTTPS prompt is open. */
  const [createdSite, setCreatedSite] = useState<Site | null>(null)

  const dismissCreated = () => {
    const site = createdSite
    setCreatedSite(null)
    if (site) navigate(`/sites/${site.id}/basic`)
  }

  const goToCertificate = (mode: 'acme' | 'manual') => {
    const site = createdSite
    setCreatedSite(null)
    if (site) navigate(`/ssl?site=${site.id}&new=1&mode=${mode}`)
  }

  const createSite = useMutation({
    mutationFn: (data: CreateSiteRequest) => sitesApi.create(data),
    onSuccess: (site) => {
      toast.success(t('pages.sites.created'), site.domain)
      closeDialog()
      invalidate()
      // A new site always starts on a self-signed leaf. Say so where the
      // operator lands instead of letting them discover it in a browser.
      if (hasHttpsIngress(site) && site.tls?.serving_self_signed !== false) {
        setCreatedSite(site)
      } else {
        navigate(`/sites/${site.id}/basic`)
      }
    },
    onError: (err) => {
      refreshPortClaims(err)
      // The backend names the exact failure with a stable code (UX-05); show
      // the translated hint under the field instead of a raw English toast.
      if (isDomainConflictError(err)) {
        setFormErrors((e) => ({
          ...e,
          domain:
            messageForErrorCode('site.domain_conflict') ??
            t('errors.domainConflict'),
        }))
        return
      }
      setFormErrors((e) => ({ ...e, top: localizedErrorMessage(err) }))
    },
    // Inline error above; suppress the duplicate English toast.
    meta: { silentToast: true },
  })

  const updateSite = useMutation({
    mutationFn: ({ id, data }: { id: string; data: UpdateSiteRequest }) =>
      sitesApi.update(id, data),
    onSuccess: (site) => {
      toast.success(t('pages.sites.updated'), site.domain)
      closeDialog()
      invalidate()
    },
    onError: (err) => {
      refreshPortClaims(err)
      if (isDomainConflictError(err)) {
        setFormErrors((e) => ({
          ...e,
          domain:
            messageForErrorCode('site.domain_conflict') ??
            t('errors.domainConflict'),
        }))
        return
      }
      setFormErrors((e) => ({ ...e, top: localizedErrorMessage(err) }))
    },
    meta: { silentToast: true },
  })

  /** Pausing takes a site off the air, so it always goes through a confirm. */
  const toggleStatus = useMutation({
    mutationFn: ({ site, status }: { site: Site; status: SiteStatus }) =>
      sitesApi.update(site.id, { status }),
    onSuccess: (site) => {
      toast.success(
        site.status === 'active' ? t('pages.sites.activated') : t('pages.sites.deactivated'),
        site.domain,
      )
      setPendingToggle(null)
      invalidate()
    },
  })

  const staticIds = pendingDelete?.rows.filter(needsImpact).map(site => site.id) ?? []
  const impacts = useQuery({
    queryKey: ['site-delete-preview', user, staticIds],
    enabled: canWrite && staticIds.length > 0,
    // The reviewed snapshot must never change silently while the dialog is open.
    gcTime: 0, staleTime: 0, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
    queryFn: async ({ signal }) => {
      const result = new Map<string, DeleteImpact>()
      for (const id of staticIds) {
        signal.throwIfAborted()
        const impact = await staticApi.deletion(id)
        if (!impact?.token?.trim() || !Number.isSafeInteger(impact.versions) || impact.versions < 0 ||
            !Number.isSafeInteger(impact.drafts) || impact.drafts < 0 || !Array.isArray(impact.targets)) {
          throw new Error(t('pages.sites.invalidDeletionPreview'))
        }
        result.set(id, impact)
      }
      return result
    },
  })
  async function deleteReviewed(site: Site) {
    if (!needsImpact(site)) return sitesApi.delete(site.id)
    const token = impacts.data?.get(site.id)?.token
    if (!token) throw new Error(t('pages.sites.invalidDeletionPreview'))
    await staticApi.deleteSite(site.id, token)
  }
  const deleteSite = useMutation({
    mutationFn: deleteReviewed,
    onSuccess: (_data, site) => {
      toast.success(t('pages.sites.deleted'), site.domain)
      setPendingDelete(null)
      invalidate()
    },
  })
  const canDelete = canWrite && !!pendingDelete?.rows.length && !batch && !deleteSite.isPending &&
    (!staticIds.length || (impacts.isSuccess && impacts.fetchStatus === 'idle' && !deleteSite.isError &&
      staticIds.every(id => impacts.data.has(id))))
  function confirmDelete() {
    if (!canDelete || !pendingDelete) return
    if (pendingDelete.batch) {
      setPendingDelete(null)
      void runBatch('delete', pendingDelete.rows, deleteReviewed)
    } else {
      deleteSite.mutate(pendingDelete.rows[0])
    }
  }

  const openCreate = () => {
    setEditing(null)
    setForm(emptyForm)
    setFormErrors({})
    setDialogOpen(true)
  }

  // The ⌘K palette's "New site" action lands on /sites?new=1. The request is
  // latched into local state during render (a derived flag, not a side effect)
  // and the parameter is then removed with `replace` so refresh/back does not
  // re-open the dialog. A read-only account consumes the parameter without
  // opening a dialog it could not submit (the server would answer 403).
  const [urlCreateOpen, setUrlCreateOpen] = useState(false)
  const inventorySite = cloneOpen ? undefined : editing?.id
  const showCertificate = !editing && ingressRows(form.ingress).some(row => row.startsWith('https:'))
  const certificates = useQuery({
    queryKey: ['certificates', 'site-creation'],
    queryFn: () => sslApi.inventory(),
    enabled: canWrite && showCertificate && (dialogOpen || urlCreateOpen),
  })
  const ingressInventory = useQuery({
    queryKey: [...siteKeys.all, 'ingress-options', inventorySite ?? null],
    queryFn: () => sitesApi.ingressOptions(inventorySite),
    enabled: canWrite && (dialogOpen || urlCreateOpen || cloneOpen),
    refetchInterval: dialogOpen || urlCreateOpen || cloneOpen ? 20_000 : false,
  })
  const draftPortError = (ingress: IngressDraft, terminal: boolean) =>
    ingressPortError(ingress, ingressInventory.data?.admin_port, ingressInventory.data?.port_protocols, ingressInventory.data?.reserved_ports, terminal)
  const clonePortError = draftPortError(cloneForm.ingress, !!cloneSource?.site_handler)
  const wantsNewSite = canWrite && searchParams.get('new') === '1'
  if (wantsNewSite && !urlCreateOpen) setUrlCreateOpen(true)
  useEffect(() => {
    if (!urlCreateOpen || searchParams.get('new') !== '1') return
    const next = new URLSearchParams(searchParams)
    next.delete('new')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams, urlCreateOpen])

  const openClone = (site: Site) => {
    setCloneSource(site)
    setCloneForm({
      ...emptyForm,
      ingress: { ...defaultIngress, listener: siteListener(site), additional: site.additional_ingresses },
      // The suffix is localized ("copy"/"副本"/"コピー").
      name: site.name ? `${site.name} ${t('pages.sites.cloneNameSuffix', 'copy')}` : `${site.domain} ${t('pages.sites.cloneNameSuffix', 'copy')}`,
      alternateDomains: site.alternate_domains ?? [],
    })
    setCloneErrors({})
    setCloneConflictDetail(null)
    setCloneSensitiveAck(false)
    setCloneOpen(true)
  }

  const closeCloneDialog = () => {
    setCloneOpen(false)
    setCloneSource(null)
    setCloneForm(emptyForm)
    setCloneErrors({})
    setCloneConflictDetail(null)
    setCloneSensitiveAck(false)
  }

  const cloneSite = useMutation({
    mutationFn: ({ id, data }: { id: string; data: CloneSiteRequest }) =>
      sitesApi.cloneSite(id, data),
    onSuccess: (site) => {
      toast.success(t('pages.sites.cloneSuccess'), site.domain)
      closeCloneDialog()
      invalidate()
      clearSelection()
    },
    onError: (err) => {
      refreshPortClaims(err)
      // The backend names the conflict with `site.domain_conflict`; the shared
      // classifier also understands the older English message.
      if (isDomainConflictError(err)) {
        // Localized message under the Domain field; the backend's raw message
        // (English) is kept as a collapsed detail line, not as the alert.
        setCloneConflictDetail(err instanceof ApiError ? err.message || null : null)
        setCloneErrors((e) => ({
          ...e,
          domain:
            messageForErrorCode('site.domain_conflict') ??
            t('pages.sites.cloneDomainConflict', t('pages.sites.domainConflict')),
        }))
      } else {
        setCloneErrors((e) => ({
          ...e,
          top: localizedErrorMessage(err) || t('pages.sites.cloneFailed'),
        }))
      }
    },
    // The dialog renders the localized message inline (UX-05).
    meta: { silentToast: true },
  })

  const submitClone = () => {
    if (!cloneSource) return
    const domain = normaliseDomainInput(cloneForm.domain)
    const name = cloneForm.name.trim()
    const errors: SiteFormErrors = {}

    if (!domain) errors.domain = t('pages.sites.domainRequired')
    else if (!DOMAIN_PATTERN.test(domain)) errors.domain = t('pages.sites.domainInvalid')

    const alternateDomains: string[] = []
    for (const raw of cloneForm.alternateDomains) {
      const value = normaliseDomainInput(raw)
      if (!value) continue
      if (!DOMAIN_PATTERN.test(value)) {
        errors.alternateDomains = t('pages.sites.domainInvalid')
        break
      }
      if (value === domain || alternateDomains.includes(value)) {
        errors.alternateDomains = t('pages.sites.domainDuplicate', { domain: value })
        break
      }
      alternateDomains.push(value)
    }

    setCloneErrors(errors)
    if (clonePortError || Object.values(errors).some(Boolean)) return

    cloneSite.mutate({
      id: cloneSource.id,
      data: {
        domain,
        alternate_domains: alternateDomains,
        ...(name ? { name } : {}),
        ...ingressRequest(cloneForm.ingress, cloneSource, true),
      },
    })
  }

  const clonePending = cloneSite.isPending

  const openEdit = (site: Site) => {
    setEditing(site)
    setForm({
      ...emptyForm,
      zip: site.site_handler?.kind === 'zip' ? site.site_handler : null,
      handler: site.site_handler?.kind === 'redirect' ? site.site_handler : null,
      directory: site.site_handler?.kind === 'static' ? site.site_handler : null,
      ingress: { ...defaultIngress, listener: siteListener(site), additional: site.additional_ingresses },
      name: site.name,
      domain: site.domain,
      alternateDomains: site.alternate_domains ?? [],
    })
    setFormErrors({})
    setDialogOpen(true)
  }

  const closeDialog = () => {
    setDialogOpen(false)
    setUrlCreateOpen(false)
    setEditing(null)
    setForm(emptyForm)
    setFormErrors({})
  }

  /** Blur-level format check: cheap, per-field, no cross-field rules. */
  const validateName = () => {
    setFormErrors((e) => ({
      ...e,
      name: form.name.trim() ? undefined : t('pages.sites.nameRequired'),
    }))
  }

  const validateDomainField = () => {
    const domain = normaliseDomainInput(form.domain)
    setFormErrors((e) => ({
      ...e,
      domain: !domain || DOMAIN_PATTERN.test(domain) ? undefined : t('pages.sites.domainInvalid'),
    }))
  }

  /** Same blur-level format check, but for the clone dialog's fields. */
  const validateCloneDomainField = () => {
    const domain = normaliseDomainInput(cloneForm.domain)
    setCloneErrors((e) => ({ ...e, domain: !domain || DOMAIN_PATTERN.test(domain) ? undefined : t('pages.sites.domainInvalid') }))
  }

  const validateAlternateDomain = (index: number) => {
    const raw = form.alternateDomains[index]
    if (raw === undefined) return
    const value = normaliseDomainInput(raw)
    setFormErrors((e) => ({
      ...e,
      alternateDomains:
        !value || DOMAIN_PATTERN.test(value)
          ? undefined
          : t('pages.sites.domainInvalid'),
    }))
  }

  const directoryHistory = useQuery({
    queryKey: ['static-versions', editing?.id], enabled: !!editing && !!form.directory,
    queryFn: () => sitesApi.archiveVersions(editing!.id),
  })
  const activeHandler = form.directory ?? form.handler ?? form.zip
  const portError = draftPortError(form.ingress, !!activeHandler)
  const siteMode = activeHandler?.kind === 'zip' ? 'static' : activeHandler?.kind ?? 'proxy'
  function changeHandler(kind: 'proxy' | 'static' | 'zip' | 'redirect') {
    setForm(previous => {
      const ingress = changeIngressRows(previous.ingress, ingressRows(previous.ingress), kind !== 'proxy')
      return {
        ...previous,
        draftId: undefined,
        zip: kind === 'zip' ? {kind, digest: ''} : null,
        directory: kind === 'static' ? {kind, directory_id: '', digest: ''} : null,
        handler: kind === 'redirect' ? {kind, target: '', status: 302, preserve_path: true, preserve_query: true} : null,
        ingress,
      }
    })
  }
  const selectedAgents = [...new Set([...(form.ingress.agents ?? ingressInventory.data?.assigned_agent_ids ?? []), ...(ingressInventory.data?.agents ?? []).filter(node => node.automatic).map(node => node.id)])]
  const directoryNodes = (ingressInventory.data?.agents ?? []).filter(node => selectedAgents.includes(node.id))
  const directories = Object.entries(directoryNodes[0]?.static_directories ?? {}).filter(([id, digest]) =>
    digest && directoryNodes.length === selectedAgents.length && directoryNodes.every(node => node.static_directories?.[id] === digest))
  const mismatchedDirectories = [...new Set(directoryNodes.flatMap(node => Object.keys(node.static_directories ?? {})))]
    .filter(id => !directories.some(([available]) => available === id))
  const submit = () => {
    const domain = normaliseDomainInput(form.domain)
    const name = form.name.trim()
    const errors: SiteFormErrors = {}

    if (!name) errors.name = t('pages.sites.nameRequired')
    if (!domain) errors.domain = t('pages.sites.domainRequired')
    else if (!DOMAIN_PATTERN.test(domain)) errors.domain = t('pages.sites.domainInvalid')

    const alternateDomains: string[] = []
    for (const raw of form.alternateDomains) {
      const value = normaliseDomainInput(raw)
      if (!value) continue
      if (!DOMAIN_PATTERN.test(value)) {
        errors.alternateDomains = t('pages.sites.domainInvalid')
        break
      }
      if (value === domain || alternateDomains.includes(value)) {
        errors.alternateDomains = t('pages.sites.domainDuplicate', { domain: value })
        break
      }
      alternateDomains.push(value)
    }

    if (!editing && !activeHandler && !form.upstreamAddress.trim()) {
      errors.upstream = t('pages.sites.upstreamRequired')
    }

    if (form.directory && form.directory !== editing?.site_handler && !form.directory.rollback && !directories.some(([id, digest]) => id === form.directory?.directory_id && digest === form.directory.digest))
      errors.top = t('pages.sites.selectDirectory')
    if (form.zip && !form.zip.digest) errors.top = t('pages.sites.uploadZip')
    if (form.handler && !redirectPreview(form.handler)) errors.upstream = t('pages.sites.redirectInvalid')
    if (form.ingress.listener && !form.ingress.paused && (!editing || editing.status === 'active') &&
        (form.ingress.agents !== null || !editing) && !selectedAgents.length) {
      errors.top = t('pages.sites.ingressRequireAgent')
    }

    setFormErrors(errors)
    if (portError || Object.values(errors).some(Boolean)) return

    if (editing) {
      const data = siteEditRequest(editing, form.ingress, {
        name, domain, alternate_domains: alternateDomains, static_draft_id: form.draftId, site_handler: activeHandler ?? undefined,
      })
      if (!Object.keys(data).length) return closeDialog()
      updateSite.mutate({ id: editing.id, data })
      return
    }

    const upstreamAddress = form.upstreamAddress.trim()

    const payload: CreateSiteRequest = {
      name,
      domain,
      alternate_domains: alternateDomains,
      static_draft_id: form.draftId,
      ...(activeHandler ? { site_handler: activeHandler } : { upstream_address: upstreamAddress }),
      ...ingressRequest(form.ingress, ''),
    }
    if (!activeHandler && form.upstreamTls) payload.upstream_tls = true
    if (showCertificate && form.certificateId) payload.certificate_id = form.certificateId
    createSite.mutate(payload)
  }

  const pending = createSite.isPending || updateSite.isPending

  /** Row actions, shared by the desktop table and the mobile cards (UX-08). */
  const renderSiteActions = (r: Site) => (
    <div
      className="flex items-center justify-end gap-1"
      onClick={(e) => e.stopPropagation()}
    >
      <Button
        size="icon"
        variant="ghost"
        className="pw-touch-target"
        aria-label={
          r.status === 'active' ? t('pages.sites.deactivate') : t('pages.sites.activate')
        }
        disabled={!canWrite || toggleStatus.isPending}
        loading={toggleStatus.isPending && toggleStatus.variables?.site.id === r.id}
        onClick={() => setPendingToggle(r)}
        icon={
          r.status === 'active' ? (
            <Pause weight="duotone" className="h-4 w-4" />
          ) : (
            <Play weight="duotone" className="h-4 w-4" />
          )
        }
      />
      <Button
        size="icon"
        variant="ghost"
        className="pw-touch-target"
        aria-label={t('common.edit')}
        disabled={!canWrite}
        onClick={() => openEdit(r)}
        icon={<PencilSimple weight="duotone" className="h-4 w-4" />}
      />
      <Button
        size="icon"
        variant="ghost"
        className="pw-touch-target"
        aria-label={t('pages.sites.clone')}
        disabled={!canWrite || clonePending}
        onClick={() => openClone(r)}
        icon={<CopySimple weight="duotone" className="h-4 w-4" />}
      />
      <Button
        size="icon"
        variant="ghost"
        aria-label={t('common.delete')}
        disabled={!canWrite || !!batch}
        className="pw-touch-target hover:text-fg-danger"
        onClick={() => setPendingDelete({ rows: [r], batch: false })}
        icon={<Trash weight="duotone" className="h-4 w-4" />}
      />
    </div>
  )

  const siteTypes = {
    proxy: t('pages.sites.modeProxy'),
    zip: t('pages.sites.typeZip'),
    static: t('pages.sites.typeDirectory'),
    redirect: t('pages.sites.modeRedirect'),
  }
  const siteType = (site: Site) => siteTypes[site.site_handler?.kind ?? 'proxy']
  const columns: Column<Site>[] = [
    {
      key: 'select',
      header: (
        <input
          type="checkbox"
          aria-label={t('common.batch.selectAll')}
          checked={allSelected}
          ref={(el) => {
            if (el) el.indeterminate = someSelected
          }}
          onChange={toggleAll}
          disabled={batch !== null}
          className="h-4 w-4 cursor-pointer rounded border-border align-middle disabled:cursor-not-allowed disabled:opacity-50"
        />
      ),
      width: '1%',
      cell: (r) => (
        <input
          type="checkbox"
          aria-label={r.name || r.domain}
          checked={selected.has(r.id)}
          onChange={() => toggleRow(r.id)}
          onClick={(e) => e.stopPropagation()}
          disabled={batch !== null}
          className="h-4 w-4 cursor-pointer rounded border-border align-middle disabled:cursor-not-allowed disabled:opacity-50"
        />
      ),
    },
    {
      key: 'domain',
      header: t('pages.sites.domain'),
      accessor: (r) => formatSiteAddress(r),
      sortable: true,
      cell: (r) => (
        <div className="flex items-center gap-3">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-brand-soft text-fg-brand-strong">
            <Globe weight="duotone" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <p className="pw-mono truncate font-medium text-fg-strong">
              {formatSiteAddress(r)}
              {(r.alternate_domains?.length ?? 0) > 0 && (
                <span className="ml-1.5 text-xs font-normal text-fg-subtle">
                  +{r.alternate_domains.length}
                </span>
              )}
            </p>
            <p className="truncate text-xs text-fg-subtle">{r.name}</p>
            <AdditionalListeners site={r} />
            {(r.target_tags?.length ?? 0) > 0 && (
              <p
                className="truncate text-xs text-fg-subtle"
                title={r.target_tags.join(', ')}
              >
                {t('pages.sites.deliveryTagsShort', {
                  tags: r.target_tags.join(', '),
                })}
              </p>
            )}
          </div>
        </div>
      ),
    },
    {
      key: 'type',
      header: t('pages.sites.siteMode'),
      cell: (r) => <span className="whitespace-nowrap text-[13px] text-fg-subtle">{siteType(r)}</span>,
    },
    {
      key: 'status',
      header: t('common.status'),
      accessor: (r) => (r.status === 'active' ? 1 : 0),
      width: '120px',
      cell: (r) => (
        statusCell(r)
      ),
    },
    {
      key: 'tls',
      header: t('pages.sites.https'),
      // Self-signed first: the sites a browser warns about are the ones the
      // operator needs to see at a glance.
      accessor: (r) => (r.tls?.serving_self_signed ? 0 : 1),
      width: '1%',
      cell: (r) => (
        <button
          type="button"
          className="cursor-pointer"
          onClick={(e) => {
            e.stopPropagation()
            navigate(`/sites/${r.id}/ssl`)
          }}
        >
          <TlsBadge tls={r.tls} />
        </button>
      ),
    },
    {
      key: 'requests',
      header: t('pages.sites.requests'),
      align: 'right',
      sortable: true,
      accessor: (r) => trafficBySite.get(r.id)?.requests ?? 0,
      cell: (r) => (
        <span className="tabular-nums text-[13px]">
          {trafficQuery.isPending
            ? '…'
            : formatNumber(trafficBySite.get(r.id)?.requests ?? 0)}
        </span>
      ),
    },
    {
      key: 'blocked',
      header: t('pages.sites.blocked'),
      align: 'right',
      sortable: true,
      accessor: (r) => trafficBySite.get(r.id)?.blocked ?? 0,
      cell: (r) => (
        <span className="tabular-nums text-[13px] text-fg-danger">
          {trafficQuery.isPending
            ? '…'
            : formatNumber(trafficBySite.get(r.id)?.blocked ?? 0)}
        </span>
      ),
    },
    {
      key: 'created_at',
      header: t('pages.sites.added'),
      accessor: (r) => r.created_at,
      sortable: true,
      cell: (r) => (
        <span
          className="text-[13px] text-fg-subtle"
          title={formatDateTimeWithZone(r.created_at)}
        >
          {formatDateTime(r.created_at)}
        </span>
      ),
    },
    {
      key: 'actions',
      header: '',
      align: 'right',
      width: '1%',
      cell: (r) => renderSiteActions(r),
    },
  ]

  /* ── Mobile cards (UX-08) ─────────────────────────────────────
     Below 768px the desktop table cannot be read without a blind
     horizontal scroll, so each site becomes a card: identity + status first,
     traffic counters next, actions as 44px targets. Desktop keeps the table. */
  const CARD_PAGE_SIZE = 20
  const cardPageCount = Math.max(1, Math.ceil(sites.length / CARD_PAGE_SIZE))
  const safeCardPage = Math.min(cardPage, cardPageCount)
  const cardSites = sites.slice(
    (safeCardPage - 1) * CARD_PAGE_SIZE,
    safeCardPage * CARD_PAGE_SIZE,
  )

  const siteCard = (r: Site) => (
    <li key={r.id} className="flex flex-col gap-2 px-4 py-3">
      <div className="flex items-start gap-2">
        {/* 44px hit area around the 20px box (UX-08): the label is the target. */}
        <label className="-ml-3 flex h-11 w-11 shrink-0 items-center justify-center">
          <input
            type="checkbox"
            aria-label={r.name || r.domain}
            checked={selected.has(r.id)}
            onChange={() => toggleRow(r.id)}
            onClick={(e) => e.stopPropagation()}
            disabled={batch !== null}
            className="h-5 w-5 cursor-pointer rounded border-border disabled:cursor-not-allowed disabled:opacity-50"
          />
        </label>
        <button
          type="button"
          onClick={() => navigate(`/sites/${r.id}/basic`)}
          className="flex min-w-0 flex-1 flex-col gap-1 text-left"
        >
          <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <span className="pw-mono truncate font-medium text-fg-strong">
              {formatSiteAddress(r)}
              {(r.alternate_domains?.length ?? 0) > 0 && (
                <span className="ml-1.5 text-xs font-normal text-fg-subtle">
                  +{r.alternate_domains.length}
                </span>
              )}
            </span>
            {statusCell(r)}
          </span>
          <span className="max-w-full truncate text-xs text-fg-subtle">{r.name}</span>
          <AdditionalListeners site={r} />
          <span className="text-xs text-fg-subtle">{siteType(r)}</span>
          <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-subtle">
            <span>
              {t('pages.sites.requests')}:{' '}
              <span className="tabular-nums text-fg">
                {trafficQuery.isPending
                  ? '…'
                  : formatNumber(trafficBySite.get(r.id)?.requests ?? 0)}
              </span>
            </span>
            <span>
              {t('pages.sites.blocked')}:{' '}
              <span className="tabular-nums text-fg-danger">
                {trafficQuery.isPending
                  ? '…'
                  : formatNumber(trafficBySite.get(r.id)?.blocked ?? 0)}
              </span>
            </span>
            <span
              className="tabular-nums"
              title={formatDateTimeWithZone(r.created_at)}
            >
              {formatDateTime(r.created_at)}
            </span>
          </span>
        </button>
      </div>
      {renderSiteActions(r)}
    </li>
  )

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.sites.title')}
        description={t(protectionView ? 'nav.chooseProtectionSite' : 'pages.sites.description')}
        actions={
          canWrite ? (
            <Button
              variant="primary"
              icon={<Plus weight="bold" className="h-4 w-4" />}
              onClick={openCreate}
            >
              {t('pages.sites.addSite')}
            </Button>
          ) : undefined
        }
      />

      <InventoryTabs
        label={t('pages.sites.title')}
        className="mb-4"
        items={[
          { value: 'sites', label: t('consoleExt.siteList') },
          { value: 'protection', label: t('pages.sites.pageProtection') },
        ]}
        value={protectionView ? 'protection' : 'sites'}
        onChange={value => {
          const next = new URLSearchParams(searchParams)
          if (value === 'protection') next.set('view', value)
          else next.delete('view')
          setSearchParams(next)
        }}
      />
      {protectionView ? <MaintenanceTargets target="sites" /> : <>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="w-full max-w-sm">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('pages.sites.searchPlaceholder')}
            prefixIcon={<MagnifyingGlass weight="duotone" />}
            aria-label={t('common.search')}
          />
        </div>
        {!sitesQuery.isPending && (
          <span className="text-[13px] text-fg-subtle tabular-nums">
            {t('pages.sites.count', { count: sites.length })}
          </span>
        )}
      </div>

      {/* Batch operations bar */}
      {batch ? (
        <div className="mb-4 flex flex-wrap items-center gap-3 rounded-md border border-line bg-recessed px-4 py-2.5 text-[13px]">
          <span className="inline-flex items-center gap-2">
            <span className="h-4 w-4 animate-spin-slow rounded-full border-2 border-brand border-t-transparent" />
            {t('common.batch.progress', { done: batch.done, total: batch.total })}
          </span>
          <span className="text-fg-subtle">
            {batch.kind === 'delete'
              ? t('common.batch.deleting')
              : batch.kind === 'pause'
                ? t('common.batch.pausing')
                : t('common.batch.resuming')}
          </span>
        </div>
      ) : selectedIds.length > 0 && canWrite ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-md border border-brand/40 bg-brand-soft px-4 py-2.5 text-[13px]">
          <span className="font-medium text-fg-strong">
            {t('common.batch.selected', { count: selectedIds.length })}
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Button size="sm" variant="secondary" icon={<Pause weight="duotone" className="h-4 w-4" />} onClick={() => setPendingBatchToggle('pause')}>
              {t('pages.sites.deactivate')}
            </Button>
            <Button size="sm" variant="secondary" icon={<Play weight="duotone" className="h-4 w-4" />} onClick={() => setPendingBatchToggle('resume')}>
              {t('pages.sites.activate')}
            </Button>
            <Button size="sm" variant="secondary" className="hover:text-fg-danger" icon={<Trash weight="duotone" className="h-4 w-4" />} onClick={() => setPendingDelete({ rows: sites.filter(site => selected.has(site.id)), batch: true })}>
              {t('common.delete')}
            </Button>
            <Button size="sm" variant="ghost" icon={<X weight="bold" className="h-4 w-4" />} onClick={clearSelection}>
              {t('common.batch.clear')}
            </Button>
          </div>
        </div>
      ) : null}

      {sitesQuery.isError && !sitesQuery.data ? (
        <ErrorState
          error={sitesQuery.error}
          onRetry={() => sitesQuery.refetch()}
          retrying={sitesQuery.isFetching}
        />
      ) : (
        <Card>
          <CardBody className="p-0">
            {sitesQuery.isPending ? (
              <SkeletonRows rows={6} columns={5} />
            ) : sites.length === 0 ? (
              debouncedQuery ? (
                <EmptyState
                  className="py-14"
                  icon={<MagnifyingGlass weight="duotone" className="h-8 w-8" />}
                  title={t('pages.sites.noResults')}
                  description={t('pages.sites.noResultsDescription', { query: debouncedQuery })}
                  action={
                    <Button variant="secondary" onClick={() => setQuery('')}>
                      {t('common.reset')}
                    </Button>
                  }
                />
              ) : (
                <EmptyState
                  className="py-14"
                  icon={<Globe weight="duotone" className="h-8 w-8" />}
                  title={t('pages.sites.emptyTitle')}
                  description={t('pages.sites.emptyDescription')}
                  action={
                    canWrite ? (
                      <Button
                        variant="primary"
                        icon={<Plus weight="bold" className="h-4 w-4" />}
                        onClick={openCreate}
                      >
                        {t('pages.sites.addSite')}
                      </Button>
                    ) : undefined
                  }
                />
              )
            ) : (
              <>
                <ul className="divide-y divide-line md:hidden">
                  {cardSites.map(siteCard)}
                </ul>
                <div className="hidden md:block">
                  <Table
                    columns={columns}
                    data={sites}
                    rowKey={(r) => r.id}
                    pageSize={20}
                    scrollLabel={t('mobile.sitesTable')}
                    onRowClick={(r) => navigate(`/sites/${r.id}/basic`)}
                  />
                </div>
                <div className="md:hidden">
                  <Pagination
                    page={safeCardPage}
                    pageSize={CARD_PAGE_SIZE}
                    total={sites.length}
                    onChange={setCardPage}
                  />
                </div>
              </>
            )}
          </CardBody>
        </Card>
      )}

      </>}
      {/* Create / edit dialog */}
      <Dialog
        size="lg"
        open={dialogOpen || urlCreateOpen}
        onClose={pending ? () => undefined : closeDialog}
        title={editing ? t('pages.sites.editSite') : t('pages.sites.addSite')}
        description={editing ? t('pages.sites.editDescription') : t('pages.sites.createDescription')}
        footer={
          <>
            <Button variant="ghost" onClick={closeDialog} disabled={pending}>
              {t('common.cancel')}
            </Button>
            <Button variant="primary" onClick={submit} loading={pending} disabled={archiveBusy || (!!form.zip && !form.zip.digest) || !!portError}>
              {editing ? t('common.save') : t('common.create')}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          {formErrors.top && (
            <p
              role="alert"
              className="rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg-danger"
            >
              {formErrors.top}
            </p>
          )}
          <Input
            label={t('pages.sites.domain')}
            value={form.domain}
            placeholder="example.com"
            hint={t('pages.sites.domainHint')}
            error={formErrors.domain}
            prefixIcon={<Globe weight="duotone" />}
            onChange={(e) => setForm((f) => ({ ...f, domain: e.target.value }))}
            onBlur={validateDomainField}
            autoFocus
            required
          />

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-medium text-fg-subtle">
                {t('pages.sites.alternateDomains')}
              </span>
              <Button
                size="sm"
                variant="ghost"
                icon={<Plus weight="bold" className="h-3.5 w-3.5" />}
                onClick={() =>
                  setForm((f) => ({ ...f, alternateDomains: [...f.alternateDomains, ''] }))
                }
              >
                {t('common.add')}
              </Button>
            </div>
            {form.alternateDomains.map((value, index) => (
              <div key={index} className="flex items-center gap-2">
                <div className="flex-1">
                  <Input
                    value={value}
                    placeholder="*.example.com"
                    aria-label={t('pages.sites.alternateDomains')}
                    prefixIcon={<Globe weight="duotone" />}
                    onChange={(e) =>
                      setForm((f) => ({
                        ...f,
                        alternateDomains: f.alternateDomains.map((item, i) =>
                          i === index ? e.target.value : item,
                        ),
                      }))
                    }
                    onBlur={() => validateAlternateDomain(index)}
                  />
                </div>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={t('common.remove')}
                  className="hover:text-fg-danger"
                  onClick={() =>
                    setForm((f) => ({
                      ...f,
                      alternateDomains: f.alternateDomains.filter((_, i) => i !== index),
                    }))
                  }
                  icon={<X weight="bold" className="h-4 w-4" />}
                />
              </div>
            ))}
            <p className="text-xs text-fg-subtle">{t('pages.sites.alternateDomainsHint')}</p>
          </div>

          <fieldset disabled={!!editing} className="space-y-2">
            <legend className="text-sm font-medium">{t('pages.sites.siteMode')}</legend>
            <div className="grid gap-2 sm:grid-cols-3">
              {(['proxy','static','redirect'] as const).map(kind => <label key={kind}
                className="pw-touch-check flex min-h-9 items-center gap-2 rounded-md border border-line px-3 text-sm has-checked:border-brand has-checked:bg-brand-soft has-checked:text-fg-brand-strong">
                <input type="radio" name="site-type" value={kind} checked={siteMode === kind}
                  onChange={() => changeHandler(kind === 'static' ? 'zip' : kind)} />
                {t('pages.sites.' + ({proxy:'modeProxy',static:'modeStatic',redirect:'modeRedirect'}[kind]))}
              </label>)}
            </div>
            {siteMode === 'static' && <Select label={t('pages.sites.staticSource')} value={activeHandler?.kind}
              onChange={e => changeHandler(e.target.value === 'zip' ? 'zip' : 'static')}>
              <option value="zip">{t('pages.sites.modeZip')}</option>
              <option value="static">{t('pages.sites.modeDirectory')}</option>
            </Select>}
          </fieldset>
          <SiteIngressFields archive={!!form.zip} terminal={!!activeHandler} autoAssign={!editing} value={form.ingress} onChange={ingress => {
            setForm(f => ({ ...f, ingress }))
            setFormErrors(e => ({ ...e, top: undefined }))
          }}
            inventory={ingressInventory.data}
            loadError={ingressInventory.isError} canPause={!editing || editing.status === 'active'} />
          {showCertificate && <Select label={t('pages.sites.ingressCertificate')} value={form.certificateId}
            onChange={event => setForm(f => ({ ...f, certificateId: event.target.value }))}>
            <option value="">{t('pages.sites.ingressCertificateLater')}</option>
            {(certificates.data?.items ?? []).filter(cert => cert.has_certificate && cert.has_private_key).map(cert =>
              <option key={cert.id} value={cert.id}>{cert.domain}</option>)}
          </Select>}
          {showCertificate && certificates.isError && <ErrorState variant="inline" error={certificates.error} onRetry={() => void certificates.refetch()} />}
          {form.zip && <SiteArchiveField site={editing?.id} digest={form.zip.digest} onBusy={setArchiveBusy} disabled={pending}
            onChange={(digest, draftId) => setForm(f => ({ ...f, zip: { kind: 'zip', digest }, draftId }))} />}
          {form.directory && <Select label={t('pages.sites.selectDirectory')} value={form.directory.directory_id}
            onChange={e => setForm(f => ({ ...f, directory: { kind: 'static', directory_id: e.target.value,
              digest: directories.find(([id]) => id === e.target.value)?.[1] ?? '' } }))}>
            <option value="">{t('pages.sites.selectDirectory')}</option>
            {directories.map(([id]) => <option key={id} value={id}>{id}</option>)}
          </Select>}
          {form.directory && isAdmin && <div className="flex flex-wrap items-center gap-3 text-sm">
            {directoryNodes.length ? directoryNodes.map(node =>
              <Link key={node.id} to={'/agents?directories='+encodeURIComponent(node.id)} target="_blank" rel="noopener noreferrer"
                className="text-fg-brand underline">{node.name} · 维护静态目录</Link>) :
              <Link to="/agents" target="_blank" rel="noopener noreferrer" className="underline">前往节点维护静态目录</Link>}
            <Button size="sm" onClick={()=>void ingressInventory.refetch()} loading={ingressInventory.isFetching}>刷新目录</Button>
          </div>}
          {form.directory && editing && <Select label={t('pages.sites.publishedVersions')}
            value={form.directory.rollback ? form.directory.directory_id + ':' + form.directory.digest : ''}
            onChange={event => {
              if (!event.target.value) {
                setForm(f => ({ ...f, directory: { kind: 'static', directory_id: '', digest: '' } }))
                return
              }
              const version = directoryHistory.data?.find(v => v.directory_id + ':' + v.digest === event.target.value)
              if (version?.directory_id) setForm(f => ({ ...f, directory: { kind: 'static', rollback: true, directory_id: version.directory_id!, digest: version.digest } }))
            }}>
            <option value="">—</option>
            {directoryHistory.data?.filter(v => v.directory_id).map(v => <option key={v.directory_id + ':' + v.digest} value={v.directory_id + ':' + v.digest}>
              {v.directory_id} · {v.digest.slice(0, 16)} · {new Date(v.published_at).toLocaleString()}
            </option>)}
          </Select>}
          {form.directory && mismatchedDirectories.map(id =>
            <details key={id} className="text-xs text-fg-subtle">
              <summary>{id} · {t('pages.sites.directoryMismatch')}</summary>
              {directoryNodes.map(node => <p key={node.id} className="break-all">{node.name} · {node.static_directories?.[id] || t('pages.sites.directoryMissing')}</p>)}
            </details>)}
          {form.directory && editing && directoryHistory.isError && <ErrorState variant="inline" error={directoryHistory.error} onRetry={() => void directoryHistory.refetch()} />}
          {form.handler && <div className="flex flex-col gap-3">
            <Input required type="url" label={t('pages.sites.redirectTarget')} value={form.handler.target} error={formErrors.upstream}
              placeholder="https://example.com/" onChange={e => setForm(f => ({ ...f, handler: f.handler && { ...f.handler, target: e.target.value } }))}/>
            <Select label={t('pages.sites.redirectStatus')} value={form.handler.status}
              onChange={e => setForm(f => ({ ...f, handler: f.handler && { ...f.handler, status: Number(e.target.value) as RedirectHandler['status'] } }))}>
              {[301,302,307,308].map(code => <option key={code} value={code}>{code}</option>)}
            </Select>
            {(['preserve_path','preserve_query'] as const).map(key =>
              <Switch key={key} label={t(key === 'preserve_path' ? 'pages.sites.keepPath' : 'pages.sites.keepQuery')}
                checked={form.handler![key]} onCheckedChange={value => setForm(f => ({ ...f, handler: f.handler && { ...f.handler, [key]: value } }))}/>
            )}
            {redirectPreview(form.handler) && <p className="break-all text-sm">{t('pages.sites.redirectExample')} <code>{redirectPreview(form.handler)}</code></p>}
          </div>}
          {!editing && !activeHandler && (
            <>
              <Input
                label={t('pages.sites.upstream')}
                value={form.upstreamAddress}
                placeholder="https://origin.example.com:443"
                hint={t('pages.sites.upstreamHint')}
                error={formErrors.upstream}
                onChange={(e) => setForm((f) => ({ ...f, upstreamAddress: e.target.value }))}
                required
              />
              <div className="grid grid-cols-2 gap-3">
                <div className="flex items-end pb-1">
                  <Switch
                    checked={form.upstreamTls}
                    onCheckedChange={(upstreamTls) => setForm((f) => ({ ...f, upstreamTls }))}
                    label={t('pages.sites.upstreamTls')}
                    description={t('pages.sites.upstreamTlsHint')}
                  />
                </div>
              </div>
            </>
          )}
          <Input
            label={t('common.name')}
            value={form.name}
            placeholder={t('pages.sites.namePlaceholder')}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
            onBlur={validateName}
            error={formErrors.name}
            required
          />
        </div>
      </Dialog>

      {/* Clone dialog — reuses the site's config, but the primary domain must be new */}
      <Dialog
        open={cloneOpen}
        onClose={clonePending ? () => undefined : closeCloneDialog}
        title={t('pages.sites.cloneTitle')}
        description={t('pages.sites.cloneDescription')}
        footer={
          <>
            <Button variant="ghost" onClick={closeCloneDialog} disabled={clonePending}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={submitClone}
              loading={clonePending}
              disabled={!cloneSensitiveAck || !!clonePortError}
            >
              {t('pages.sites.clone')}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          {cloneSource && (
            <p className="flex items-center gap-1.5 text-[13px] text-fg-subtle">
              <Globe weight="duotone" className="h-3.5 w-3.5 shrink-0" />
              <span>
                {t('pages.sites.cloneFrom', { domain: formatSiteAddress(cloneSource) })}
              </span>
            </p>
          )}
          <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2.5">
            <Warning weight="duotone" className="mt-px h-4 w-4 shrink-0 text-fg-warning" />
            <div className="min-w-0 text-[13px] leading-relaxed text-fg">
              <p className="font-medium">{t('pages.sites.cloneSensitiveTitle')}</p>
              <p className="mt-1">{t('pages.sites.cloneSensitiveBody')}</p>
            </div>
          </div>
          <label className="flex items-start gap-2.5 text-[13px]">
            <input
              type="checkbox"
              className="mt-0.5 rounded border-border accent-brand"
              checked={cloneSensitiveAck}
              onChange={(e) => setCloneSensitiveAck(e.target.checked)}
            />
            <span>{t('pages.sites.cloneSensitiveAck')}</span>
          </label>
          {cloneErrors.top && (
            <p
              role="alert"
              className="rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg-danger"
            >
              {cloneErrors.top}
            </p>
          )}
          <SiteIngressFields terminal={!!cloneSource?.site_handler} value={cloneForm.ingress} onChange={ingress => {
            setCloneForm(f => ({ ...f, ingress }))
            setCloneErrors(e => ({ ...e, top: undefined }))
          }}
            inventory={ingressInventory.data} loadError={ingressInventory.isError} clone canPause={false} />
          <Input
            label={t('common.name')}
            value={cloneForm.name}
            placeholder={t('pages.sites.namePlaceholder')}
            onChange={(e) => setCloneForm((f) => ({ ...f, name: e.target.value }))}
            autoFocus
          />
          <Input
            label={t('pages.sites.domain')}
            value={cloneForm.domain}
            placeholder="example.com"
            hint={t('pages.sites.cloneDomainHint')}
            error={cloneErrors.domain}
            prefixIcon={<Globe weight="duotone" />}
            onChange={(e) =>
              setCloneForm((f) => ({ ...f, domain: e.target.value }))
            }
            onBlur={validateCloneDomainField}
            required
          />
          {cloneErrors.domain && cloneConflictDetail && (
            <details className="-mt-2 text-xs text-fg-subtle">
              <summary className="cursor-pointer select-none">{t('common.details')}</summary>
              <span title={cloneConflictDetail}>{cloneConflictDetail}</span>
            </details>
          )}

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-medium text-fg-subtle">
                {t('pages.sites.alternateDomains')}
              </span>
              <Button
                size="sm"
                variant="ghost"
                icon={<Plus weight="bold" className="h-3.5 w-3.5" />}
                onClick={() =>
                  setCloneForm((f) => ({
                    ...f,
                    alternateDomains: [...f.alternateDomains, ''],
                  }))
                }
              >
                {t('common.add')}
              </Button>
            </div>
            {cloneForm.alternateDomains.map((value, index) => (
              <div key={index} className="flex items-center gap-2">
                <div className="flex-1">
                  <Input
                    value={value}
                    placeholder="*.example.com"
                    aria-label={t('pages.sites.alternateDomains')}
                    prefixIcon={<Globe weight="duotone" />}
                    onChange={(e) =>
                      setCloneForm((f) => ({
                        ...f,
                        alternateDomains: f.alternateDomains.map((item, i) =>
                          i === index ? e.target.value : item,
                        ),
                      }))
                    }
                  />
                </div>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={t('common.remove')}
                  className="hover:text-fg-danger"
                  onClick={() =>
                    setCloneForm((f) => ({
                      ...f,
                      alternateDomains: f.alternateDomains.filter((_, i) => i !== index),
                    }))
                  }
                  icon={<X weight="bold" className="h-4 w-4" />}
                />
              </div>
            ))}
            {cloneErrors.alternateDomains && (
              <p className="text-xs text-fg-danger">{cloneErrors.alternateDomains}</p>
            )}
            <p className="text-xs text-fg-subtle">{t('pages.sites.alternateDomainsHint')}</p>
          </div>
        </div>
      </Dialog>

      {/* Post-create HTTPS prompt: every new site starts on a self-signed
          leaf, so say it here instead of letting the browser do it later. */}
      <Dialog
        open={createdSite !== null}
        onClose={dismissCreated}
        title={t('pages.siteDetail.createdTitle')}
        description={createdSite?.domain}
        footer={
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button variant="ghost" onClick={dismissCreated}>
              {t('pages.siteDetail.configureLater')}
            </Button>
            <Button variant="secondary" onClick={() => goToCertificate('manual')}>
              {t('pages.siteDetail.uploadCertificate')}
            </Button>
            <Button variant="primary" disabled={!allowsCertificateIssuance(createdSite)} onClick={() => goToCertificate('acme')}>
              {t('pages.siteDetail.applyCertificate')}
            </Button>
          </div>
        }
      >
        <p className="text-[13px] leading-relaxed text-fg">
          {t('pages.siteDetail.createdBody')}
        </p>
      </Dialog>

      {/* Pause / resume confirmation */}
      <ConfirmDialog
        open={pendingToggle !== null}
        onClose={() => setPendingToggle(null)}
        onConfirm={() =>
          pendingToggle &&
          toggleStatus.mutate({
            site: pendingToggle,
            status: pendingToggle.status === 'active' ? 'paused' : 'active',
          })
        }
        title={
          pendingToggle?.status === 'active'
            ? t('pages.sites.pauseTitle')
            : t('pages.sites.resumeTitle')
        }
        description={
          pendingToggle?.status === 'active'
            ? t('pages.sites.pauseDescription')
            : t('pages.sites.resumeDescription')
        }
        confirmLabel={
          pendingToggle?.status === 'active'
            ? t('pages.sites.deactivate')
            : t('pages.sites.activate')
        }
        tone={pendingToggle?.status === 'active' ? 'danger' : 'primary'}
        loading={toggleStatus.isPending}
      >
        {pendingToggle && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="pw-mono text-[13px] font-medium text-fg-strong">
              {formatSiteAddress(pendingToggle)}
            </p>
          </div>
        )}
      </ConfirmDialog>

      {/* Single and batch deletes share one impact review. */}
      <ConfirmDialog
        open={pendingDelete !== null}
        onClose={() => { deleteSite.reset(); setPendingDelete(null) }}
        onConfirm={confirmDelete}
        disabled={!canDelete}
        title={t(pendingDelete?.batch ? 'common.batch.deleteTitle' : 'pages.sites.deleteTitle')}
        description={pendingDelete?.batch
          ? t('common.batch.deleteDescription', { count: pendingDelete.rows.length })
          : t('pages.sites.deleteDescription')}
        confirmLabel={t('common.delete')}
        loading={deleteSite.isPending}
      >
        {staticIds.length > 0 && impacts.fetchStatus !== 'idle' && <p role="status">{t('pages.sites.checkingDeletion')}</p>}
        {(impacts.error || deleteSite.error) && <ErrorState variant="inline" error={impacts.error ?? deleteSite.error}
          retrying={impacts.isFetching} onRetry={staticIds.length ? () => { deleteSite.reset(); void impacts.refetch() } : undefined} />}
        <ul className="max-h-72 divide-y divide-line overflow-y-auto rounded-md border border-line bg-recessed px-3 text-[13px]">
          {pendingDelete?.rows.map(site => {
            const impact = impacts.data?.get(site.id)
            return <li key={site.id} className="space-y-1 break-all py-2">
              <p className="pw-mono font-medium text-fg-strong">{formatSiteAddress(site)}</p>
              {!pendingDelete.batch && <p className="text-xs text-fg-subtle">
                {t('pages.sites.deleteMeta', { requests: formatNumber(trafficBySite.get(site.id)?.requests ?? 0) })}
              </p>}
              {impact && <>
                <p>{t('staticSites.deletionCounts', { versions: impact.versions, drafts: impact.drafts })}</p>
                {!impact.targets.length && <p>{t('staticSites.unassigned')}</p>}
                {impact.targets.map(node => <p key={node.node_id} className="text-xs text-fg-subtle">
                  {node.name} · {node.node_id} · {node.entries.map(entry => entry.protocol + ':' + entry.port).join(', ')}
                </p>)}
              </>}
            </li>
          })}
        </ul>
      </ConfirmDialog>
      {/* Batch pause / resume confirmation */}
      <ConfirmDialog
        open={pendingBatchToggle !== null}
        onClose={() => setPendingBatchToggle(null)}
        onConfirm={pendingBatchToggle === 'resume' ? batchResume : batchPause}
        title={
          pendingBatchToggle === 'resume'
            ? t('common.batch.resumeTitle')
            : t('common.batch.pauseTitle')
        }
        description={
          pendingBatchToggle === 'resume'
            ? t('common.batch.resumeDescription', { count: selectedIds.length })
            : t('common.batch.pauseDescription', { count: selectedIds.length })
        }
        confirmLabel={
          pendingBatchToggle === 'resume'
            ? t('pages.sites.activate')
            : t('pages.sites.deactivate')
        }
        tone={pendingBatchToggle === 'resume' ? 'primary' : 'danger'}
      >
        <div className="max-h-40 overflow-y-auto rounded-md border border-line bg-recessed px-3 py-2">
          {sites
            .filter((s) =>
              pendingBatchToggle === 'resume'
                ? selected.has(s.id) && s.status === 'paused'
                : selected.has(s.id) && s.status === 'active',
            )
            .map((s) => (
              <p key={s.id} className="pw-mono truncate text-[13px] text-fg-strong">
                {formatSiteAddress(s)}
              </p>
            ))}
        </div>
      </ConfirmDialog>
    </div>
  )
}
