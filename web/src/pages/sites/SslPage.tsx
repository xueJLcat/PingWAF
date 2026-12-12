import { useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowClockwise,
  ArrowsClockwise,
  Certificate,
  Check,
  Info,
  Link as LinkIcon,
  Lock,
  ShieldCheck,
  Trash,
  LinkBreak,
  Users,
  Warning,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Badge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { Tabs } from '@/components/ui/Tabs'
import { Textarea } from '@/components/ui/Textarea'
import { Table, type Column } from '@/components/ui/Table'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { useRegisterUnsaved } from '@/hooks/useUnsavedGuard'
import { EmptyState } from '@/components/ui/EmptyState'
import { SkeletonRows, SkeletonStat } from '@/components/ui/Skeleton'
import { useToast } from '@/components/ui/Toast'
import { ErrorState } from '@/components/ErrorState'
import { readInventory } from '@/api/pagination'
import { CertWarningsBadge } from '@/components/ssl/CertWarnings'
import { Tooltip } from '@/components/ui/Tooltip'
import { sslApi, sslKeys, daysUntilExpiry, expiryTone, groupCertsByRelation } from '@/api/ssl'
import { agentKeys, agentsApi, assignmentSnapshot } from '@/api/agents'
import { ApiError } from '@/api/client'
import { MtlsMaterial } from '@/pages/sites/MtlsMaterial'
import { useCanWrite, useNow, useSiteDetail } from '@/hooks'
import { matchedAgentsForTags, siteDeliveryMode } from '@/lib/tags'
import { cn } from '@/lib/utils'
import { formatDate, formatDateTime } from '@/lib/format'
import {
  TLS_VERSIONS,
  type Agent,
  type SslCertificate,
  type SslSettings,

  type UpdateSslSettingsRequest,
} from '@/api/types'
import { sitesApi, siteKeys } from '@/api/sites'
import { allowsCertificateIssuance } from './ingressForm'
import { editTls, mergeTlsDraft, protocolFields, tlsChanges, tlsFields, type TlsDraft, type TlsEdits } from './tlsDraft'
import {
  verifyCertMode,
  verifyCertPayload,
  type VerifyCertMode,
} from './basic/types'

/** Largest HSTS lifetime the server accepts, in seconds (two years). */
const MAX_HSTS_AGE = 63_072_000

/** Pre-filled HSTS window when the switch is turned on: 180 days. */
const DEFAULT_HSTS_AGE = 15_552_000

/** Which card a save belongs to — the server merges, so each sends its fields. */
type SaveScope = 'https' | 'tls' | 'protocols' | 'mtls'

interface HttpsDraft {
  https_enabled: boolean
  self_signed: boolean
  certificate_id: string | null
}

interface MtlsDraft {
  mtls_enabled: boolean
  mtls_require_client_cert: boolean
  mtls_organization: string
}

interface PostureDrafts {
  https: HttpsDraft
  mtls: MtlsDraft
}

const toHttpsDraft = (s: SslSettings): HttpsDraft => ({
  https_enabled: s.https_enabled,
  self_signed: s.self_signed,
  certificate_id: s.certificate_id,
})

const toTlsDraft = (s: SslSettings): TlsDraft => ({
  min_tls_version: String(s.min_tls_version),
  max_tls_version: s.max_tls_version ? String(s.max_tls_version) : null,
  pq_mode: String(s.pq_mode ?? 'prefer'),
  hsts_enabled: s.hsts_enabled,
  hsts_max_age: s.hsts_max_age,
  always_use_https: s.always_use_https,
  http1_enabled: s.http1_enabled ?? true,
  http2_enabled: s.http2_enabled ?? true,
})

const toMtlsDraft = (s: SslSettings): MtlsDraft => ({
  mtls_enabled: s.mtls_enabled,
  mtls_require_client_cert: s.mtls_require_client_cert,
  mtls_organization: s.mtls_organization ?? '',
})

const toDrafts = (s: SslSettings): PostureDrafts => ({
  https: toHttpsDraft(s),
  mtls: toMtlsDraft(s),
})

/** A label for the certificate picker: domain plus expiry, when recorded. */
function certOptionLabel(cert: SslCertificate): string {
  return cert.expires_at ? `${cert.domain} · ${formatDate(cert.expires_at)}` : cert.domain
}

/**
 * Site-wide origin certificate check — the middle tier of the pool → site →
 * global cascade. `null` ("follow the deployment default") leaves every pool
 * without its own pin on `Settings → Origin TLS verification`. Pools that
 * pin a value keep it; the Basic page shows each pool's effective state.
 */
function OriginVerifyCard({ siteId, canWrite }: { siteId: string; canWrite: boolean }) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const siteQuery = useQuery({
    queryKey: siteKeys.detail(siteId),
    queryFn: () => sitesApi.get(siteId),
    enabled: Boolean(siteId),
  })
  const site = siteQuery.data?.site ?? null

  // Local draft, seeded once from the first server copy; unsaved edits must
  // survive background refetches (window focus, cache invalidation) — the
  // same seed-once pattern the SSL posture cards below use. Re-keyed on the
  // site id so navigating between sites re-seeds from that site's data.
  const [draft, setDraft] = useState<VerifyCertMode | null>(null)
  const [seededFor, setSeededFor] = useState<string | null>(null)
  if (site && seededFor !== site.id) {
    setSeededFor(site.id)
    setDraft(verifyCertMode(site.origin_verify_cert ?? null))
  }

  const save = useMutation({
    mutationFn: (mode: VerifyCertMode) =>
      sitesApi.update(siteId, { origin_verify_cert: verifyCertPayload(mode) }),
    onSuccess: (_data, mode) => {
      // The Basic page pools section shares this cache entry.
      queryClient.invalidateQueries({ queryKey: siteKeys.detail(siteId) })
      setDraft(mode)
      toast.success(t('pages.ssl.originVerify.saved'))
    },
  })

  const dirty =
    draft !== null &&
    site !== null &&
    draft !== verifyCertMode(site.origin_verify_cert ?? null)

  useRegisterUnsaved(dirty)

  return (
    <Card className="min-w-0">
      <CardHeader
        title={t('pages.ssl.originVerify.title')}
        description={t('pages.ssl.originVerify.description')}
        action={
          canWrite && (
            <Button
              variant="primary"
              size="sm"
              loading={save.isPending}
              disabled={!dirty}
              onClick={() => draft && save.mutate(draft)}
            >
              {t('common.save')}
            </Button>
          )
        }
      />
      <CardBody className="flex flex-col gap-4">
        {siteQuery.isPending && !draft ? (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <SkeletonStat />
            <SkeletonStat />
          </div>
        ) : (
          <>
            <Select
              label={t('pages.ssl.originVerify.label')}
              value={draft ?? 'inherit'}
              disabled={!canWrite}
              hint={t('pages.ssl.originVerify.cascadeHint')}
              options={[
                { value: 'inherit', label: t('pages.ssl.originVerify.inherit') },
                { value: 'verify', label: t('pages.ssl.originVerify.verify') },
                { value: 'skip', label: t('pages.ssl.originVerify.skip') },
              ]}
              onChange={(e) => setDraft(e.target.value as VerifyCertMode)}
            />
            <p className="flex items-start gap-1.5 text-xs text-fg-subtle">
              <Info weight="duotone" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              {t('pages.ssl.originVerify.effectiveHint')}
            </p>
          </>
        )}
      </CardBody>
    </Card>
  )
}

/**
 * Per-site TLS posture: which certificate the site serves (an installed one or
 * a self-signed fallback), whether HTTPS and mTLS are on, the TLS version
 * window and HSTS. Issuing and uploading certificates lives on the global
 * SSL/TLS page; this page only points at it.
 */
export function SslPage() {
  const { siteId = '' } = useParams<{ siteId: string }>()
  return <SiteSslSettings key={siteId} siteId={siteId} />
}

function SiteSslSettings({ siteId }: { siteId: string }) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const now = useNow(60_000)
  const navigate = useNavigate()
  const siteQuery = useSiteDetail(siteId)
  /** Non-empty: the site is delivered by tag, so manual binding is moot. */
  const targetTags = useMemo(
    () => siteQuery.data?.site.target_tags ?? [],
    [siteQuery.data],
  )
  const siteDetail = siteQuery.data
  const allowIssuance = allowsCertificateIssuance(siteDetail?.site)

  const [savedDrafts, setDrafts] = useState<PostureDrafts | null>(null)
  const [tlsEdits, setTlsEdits] = useState<TlsEdits>({})
  const [hasClientCa, setHasClientCa] = useState(false)
  const [clientCa, setClientCa] = useState('')
  const [httpsError, setHttpsError] = useState<string | null>(null)
  const [tlsError, setTlsError] = useState<string | null>(null)
  const [mtlsError, setMtlsError] = useState<string | null>(null)
  const [protocolsError, setProtocolsError] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<SslCertificate | null>(null)
  const [details, setDetails] = useState<SslCertificate | null>(null)
  /** "share" opens the shared-certificate picker; "unlink" confirms unbinding. */
  const [shareOpen, setShareOpen] = useState(false)
  const [pendingUnlink, setPendingUnlink] = useState(false)
  const [howToShareOpen, setHowToShareOpen] = useState(false)
  /**
   * Set to the certificate id when removing a share hit a 409: the
   * certificate is still selected. Kept as an id (not a boolean) so the
   * highlight is a derived value — switching to another certificate (via
   * save or clear) makes it disappear on its own.
   */
  const [unlinkConflictCertId, setUnlinkConflictCertId] = useState<string | null>(null)
  const clearCertRef = useRef<HTMLDivElement | null>(null)

  const certsQuery = useQuery({
    queryKey: sslKeys.list(siteId),
    queryFn: () => readInventory(page => sslApi.list(siteId, { page })),
    select: (page) => page.items,
    enabled: Boolean(siteId),
  })

  const settingsQuery = useQuery({
    queryKey: sslKeys.settings(siteId),
    queryFn: () => sslApi.getSettings(siteId),
    enabled: Boolean(siteId),
  })

  // The nodes that serve this site: the site-side view of the agent's site
  // scope. Binding here writes the same `agent_sites` rows the agent page's
  // "manage sites" dialog writes, so either direction stays consistent.
  const agentsQuery = useQuery({
    queryKey: agentKeys.deliveryCandidates(siteId),
    queryFn: () => agentsApi.inventory({ delivery_candidate_for: siteId }),
    enabled: Boolean(siteId),
  })
  const agents = useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data],
  )
  // A tag-targeted site follows the tag match alone; otherwise the agent's
  // own site scope decides. Mirrors `site_is_visible` on the server.
  const servingAgents = useMemo(
    () =>
      siteDeliveryMode(targetTags) === 'tags'
        ? matchedAgentsForTags(agents, targetTags)
        : agents.filter(
            (agent) =>
              agent.site_scope === 'all' || agent.site_ids.includes(siteId),
          ),
    [agents, siteId, targetTags],
  )
  const issuerAgents = useMemo(
    () => servingAgents.filter((agent) => agent.acme_issuer),
    [servingAgents],
  )

  const bindAgent = useMutation({
    mutationFn: ({ agent, bind }: { agent: Agent; bind: boolean }) => {
      const next = bind
        ? Array.from(new Set([...agent.site_ids, siteId]))
        : agent.site_ids.filter((id) => id !== siteId)
      return agentsApi.updateSites(agent.id, {
        scope: 'selected',
        site_ids: next,
        expected: assignmentSnapshot(agent),
      })
    },
    onSuccess: (_data, vars) => {
      toast.success(
        vars.bind ? t('pages.ssl.agentBound') : t('pages.ssl.agentUnbound'),
        vars.agent.display_name ?? vars.agent.hostname,
      )
      void queryClient.invalidateQueries({ queryKey: agentKeys.all })
      void queryClient.invalidateQueries({ queryKey: sslKeys.settings(siteId) })
    },
    onError: (e) => {
      void queryClient.invalidateQueries({ queryKey: agentKeys.all })
      toast.error(t('pages.ssl.agentBindFailed'), e instanceof Error ? e.message : undefined)
    },
  })

  const setIssuer = useMutation({
    mutationFn: ({ certId, agentId }: { certId: string; agentId: string | null }) =>
      sslApi.update(siteId, certId, { acme_issuer_agent_id: agentId }),
    onSuccess: () => {
      toast.success(t('pages.ssl.issuerSaved'))
      void queryClient.invalidateQueries({ queryKey: sslKeys.list(siteId) })
      void queryClient.invalidateQueries({ queryKey: sslKeys.settings(siteId) })
    },
    onError: (e) =>
      toast.error(
        t('pages.ssl.issuerFailed'),
        e instanceof Error ? e.message : undefined,
      ),
  })

  const serverSettings = settingsQuery.data
  const drafts = savedDrafts && serverSettings
    ? { ...savedDrafts, tls: mergeTlsDraft(toTlsDraft(serverSettings), tlsEdits) }
    : null
  const unlinkConflict =
    unlinkConflictCertId !== null && unlinkConflictCertId === drafts?.https.certificate_id
  const tlsCard = serverSettings && tlsChanges(serverSettings, tlsEdits, tlsFields)
  const protocolCard = serverSettings && tlsChanges(serverSettings, tlsEdits, protocolFields)
  useRegisterUnsaved(Boolean(tlsCard?.dirty || protocolCard?.dirty))
  const serverMaxVersion = serverSettings?.max_tls_version ?? null

  // Each card edits its own draft so that saving one never discards what is
  // half-typed in another. The stored client CA is write-only — the GET only
  // reports whether one exists — so it is tracked as "configured" plus
  // whatever has been pasted since the last save.
  // `null` until the first seed: cached query data present at mount must still
  // reach the drafts.
  const [lastServerSettings, setLastServerSettings] = useState<typeof serverSettings | null>(null)
  if (serverSettings && serverSettings !== lastServerSettings) {
    setLastServerSettings(serverSettings)
    setHasClientCa(serverSettings.has_mtls_client_ca)
    setDrafts((prev) => prev ?? toDrafts(serverSettings))
  }

  const certs = useMemo(
    () =>
      [...(certsQuery.data ?? [])].sort((a, b) => {
        const da = daysUntilExpiry(a.expires_at, now) ?? Number.MAX_SAFE_INTEGER
        const db = daysUntilExpiry(b.expires_at, now) ?? Number.MAX_SAFE_INTEGER
        return da - db
      }),
    [certsQuery.data, now],
  )

  const { ownerCerts, linkedCerts } = useMemo(() => {
    const grouped = groupCertsByRelation(certs)
    return { ownerCerts: grouped.owner, linkedCerts: grouped.linked }
  }, [certs])

  const currentCert = useMemo(
    () => certs.find((c) => c.id === drafts?.https.certificate_id) ?? null,
    [certs, drafts?.https.certificate_id],
  )

  const patchHttps = (part: Partial<HttpsDraft>) =>
    setDrafts((prev) => (prev ? { ...prev, https: { ...prev.https, ...part } } : prev))

  const patchTls = (part: Partial<TlsDraft>) => {
    if (!serverSettings) return
    setTlsEdits(previous => {
      let next = previous
      for (const key of [...tlsFields, ...protocolFields]) {
        const value = part[key]
        if (value !== undefined) next = editTls(next, serverSettings, key, value)
      }
      return next
    })
  }
  const resetTlsCard = (scope: 'tls' | 'protocols') => {
    setTlsEdits(previous => {
      const next = { ...previous }
      for (const key of scope === 'tls' ? tlsFields : protocolFields) delete next[key]
      return next
    })
  }

  const invalidateCerts = () => {
    void queryClient.invalidateQueries({ queryKey: sslKeys.list(siteId) })
  }

  /**
   * One mutation for all three cards: `scope` says which draft to refresh from
   * the response, so the fields of the other cards survive untouched.
   */
  // Shared certificates other sites offer this one — fetched only while the
  // picker dialog is open.
  const availableQuery = useQuery({
    queryKey: sslKeys.available(siteId),
    queryFn: () => readInventory(page => sslApi.listAvailable(siteId, { page })),
    enabled: shareOpen && Boolean(siteId),
  })
  const availableCerts = availableQuery.data?.items ?? []

  const linkCert = useMutation({
    mutationFn: (certId: string) => sslApi.createLink(siteId, { certificate_id: certId }),
    onSuccess: (_data, certId) => {
      toast.success(t('pages.ssl.linkCreated'), availableCerts.find((c) => c.id === certId)?.domain)
      void queryClient.invalidateQueries({ queryKey: sslKeys.site(siteId) })
    },
    onError: (e) =>
      toast.error(t('pages.ssl.linkFailed'), e instanceof Error ? e.message : undefined),
  })

  const unlinkCert = useMutation({
    mutationFn: (certId: string) => sslApi.deleteLink(siteId, certId),
    onSuccess: (_data, certId) => {
      toast.success(t('pages.ssl.linkRemoved'), certs.find((c) => c.id === certId)?.domain)
      setPendingDelete(null)
      // A removed share must not stay selected, or the next save would
      // reference a certificate this site can no longer serve.
      setDrafts((prev) =>
        prev && prev.https.certificate_id === certId
          ? { ...prev, https: { ...prev.https, certificate_id: null } }
          : prev,
      )
      void queryClient.invalidateQueries({ queryKey: sslKeys.site(siteId) })
    },
    onError: (e, certId) => {
      // 409 — this site still serves the shared certificate; point at the
      // clear button inline instead of only toasting.
      if (e instanceof ApiError && e.status === 409) {
        setPendingDelete(null)
        setUnlinkConflictCertId(certId)
        clearCertRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })
        toast.error(t('pages.ssl.unlinkFailed'), e.message)
        return
      }
      toast.error(t('pages.ssl.unlinkFailed'), e instanceof Error ? e.message : undefined)
    },
  })

  /** Clears the selected certificate — `clear_certificate: true`, mutually exclusive with the id. */
  const clearCurrentCert = useMutation({
    mutationFn: () => sslApi.updateSettings(siteId, { clear_certificate: true }),
    onSuccess: (saved) => {
      queryClient.setQueryData(sslKeys.settings(siteId), saved)
      void queryClient.invalidateQueries({ queryKey: sslKeys.posture(siteId) })
      setDrafts((prev) =>
        prev ? { ...prev, https: { ...prev.https, certificate_id: null } } : prev,
      )
      setPendingUnlink(false)
      setUnlinkConflictCertId(null)
      toast.success(t('pages.ssl.certificateCleared'))
    },
    onError: (e) =>
      toast.error(t('pages.ssl.clearFailed'), e instanceof Error ? e.message : undefined),
  })

  const saveSettings = useMutation({
    mutationFn: ({
      payload,
    }: {
      scope: SaveScope
      payload: UpdateSslSettingsRequest
    }) => sslApi.updateSettings(siteId, payload),
    onSuccess: (saved, { scope, payload }) => {
      queryClient.setQueryData(sslKeys.settings(siteId), saved)
      void queryClient.invalidateQueries({ queryKey: sslKeys.posture(siteId) })
      setDrafts((prev) =>
        prev
          ? {
              https: scope === 'https' ? toHttpsDraft(saved) : prev.https,
              mtls: scope === 'mtls' ? toMtlsDraft(saved) : prev.mtls,
            }
          : prev,
      )
      setHttpsError(null)
      setTlsError(null)
      setMtlsError(null)
      setProtocolsError(null)
      // The CA is never echoed back — drop the pasted copy once it is stored.
      if (scope === 'mtls' && payload.mtls_client_ca) setClientCa('')
      // Switching the certificate (or clearing it) resolves a pending
      // unlink-409 highlight; the derived flag would also drop it, but the
      // stored id should not linger for a re-selected certificate.
      if (scope === 'https') setUnlinkConflictCertId(null)
      if (scope === 'tls' || scope === 'protocols') resetTlsCard(scope)
      toast.success(t('pages.ssl.settingsSaved'))
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) void settingsQuery.refetch()
    },
  })

  const savingScope = saveSettings.isPending ? saveSettings.variables?.scope ?? null : null

  const renew = useMutation({
    mutationFn: (cert: SslCertificate) => sslApi.renew(siteId, cert.id),
    onSuccess: (ack, cert) => {
      toast.success(t('pages.ssl.renewStarted'), ack.message || cert.domain)
      invalidateCerts()
    },
  })

  const remove = useMutation({
    mutationFn: (id: string) => sslApi.delete(siteId, id),
    onSuccess: (_data, id) => {
      toast.success(t('pages.ssl.certDeleted'), certs.find((c) => c.id === id)?.domain)
      // A deleted certificate must not stay selected, or the next save would
      // send an id the server no longer recognises.
      setDrafts((prev) =>
        prev && prev.https.certificate_id === id
          ? { ...prev, https: { ...prev.https, certificate_id: null } }
          : prev,
      )
      setPendingDelete(null)
      invalidateCerts()
    },
  })

  const saveHttps = () => {
    if (!drafts) return
    setHttpsError(null)
    saveSettings.mutate({
      scope: 'https',
      payload: {
        https_enabled: drafts.https.https_enabled,
        self_signed: drafts.https.self_signed,
        // Null means "leave unchanged" server-side; a self-signed choice
        // clears the stored id on the server regardless.
        certificate_id: drafts.https.certificate_id,
      },
    })
  }

  const saveTls = (scope: 'tls' | 'protocols') => {
    if (!drafts) return
    const changes = scope === 'tls' ? tlsCard : protocolCard
    if (!changes?.dirty || changes.conflicts.length) return
    setTlsError(null)
    setProtocolsError(null)
    const { min_tls_version, max_tls_version } = drafts.tls
    if (scope === 'tls' && max_tls_version && Number(max_tls_version) < Number(min_tls_version)) {
      setTlsError(t('pages.ssl.versionRangeInvalid'))
      return
    }
    // At least one protocol must stay on — the server rejects the pair-off.
    if (scope === 'protocols' && !drafts.tls.http1_enabled && !drafts.tls.http2_enabled) {
      setProtocolsError(t('pages.ssl.protocolsRequired'))
      return
    }
    saveSettings.mutate({ scope, payload: changes.payload })
  }

  const saveMtls = () => {
    if (!drafts) return
    setMtlsError(null)
    const ca = clientCa.trim()
    if (drafts.mtls.mtls_enabled && !hasClientCa && !ca) {
      setMtlsError(t('pages.ssl.clientCaRequired'))
      return
    }
    const payload: UpdateSslSettingsRequest = {
      mtls_enabled: drafts.mtls.mtls_enabled,
      mtls_require_client_cert: drafts.mtls.mtls_require_client_cert,
    }
    if (ca) payload.mtls_client_ca = ca
    const organization = drafts.mtls.mtls_organization.trim()
    if (organization) payload.mtls_organization = organization
    saveSettings.mutate({ scope: 'mtls', payload })
  }

  const setAsCurrent = (cert: SslCertificate) => {
    saveSettings.mutate(
      { scope: 'https', payload: { self_signed: false, certificate_id: cert.id } },
      { onSuccess: () => toast.success(t('pages.ssl.currentSet'), cert.domain) },
    )
  }

  const isCurrent = (cert: SslCertificate) =>
    !drafts?.https.self_signed && drafts?.https.certificate_id === cert.id

  /**
   * Source of the certificate for this site: shared in via the server's
   * `relation` flag, or a foreign row (owned by another site). A link row on
   * the owner's own certificate does not make it shared.
   */
  const isSharedCert = (cert: SslCertificate) =>
    cert.relation === 'linked' ||
    (cert.site_id != null && cert.site_id !== siteId)

  const columns: Column<SslCertificate>[] = [
    {
      key: 'domain',
      header: t('pages.ssl.domain'),
      accessor: (c) => c.domain,
      sortable: true,
      cell: (c) => (
        <div className="flex items-center gap-2">
          <span
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-md',
              isCurrent(c) ? 'bg-brand text-white' : 'bg-brand-soft text-fg-brand-strong',
            )}
          >
            <Lock weight="duotone" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <p className="pw-mono truncate text-[13px] font-medium text-fg-strong">
                {c.domain}
              </p>
              {isCurrent(c) && (
                <Badge tone="brand" size="sm">
                  {t('pages.ssl.current')}
                </Badge>
              )}
              {isSharedCert(c) && (
                <Badge tone="info" size="sm">
                  {t('pages.ssl.sharedBadge')}
                </Badge>
              )}
              <CertWarningsBadge warnings={c.warnings} />
            </div>
            <p className="truncate text-xs text-fg-subtle">
              {c.issuer || t('pages.ssl.unknownIssuer')}
            </p>
          </div>
        </div>
      ),
    },
    {
      key: 'expires',
      header: t('pages.ssl.expires'),
      accessor: (c) => c.expires_at ?? '',
      width: '1%',
      cell: (c) => {
        const days = daysUntilExpiry(c.expires_at, now)
        const tone = expiryTone(days)
        return (
          <div className="flex flex-col items-start gap-1">
            <span className="text-[13px] text-fg">{formatDateTime(c.expires_at)}</span>
            {days !== null && (
              <Badge tone={tone} size="sm" dot>
                {days < 0 ? t('status.expired') : t('pages.ssl.daysLeft', { days })}
              </Badge>
            )}
          </div>
        )
      },
    },
    {
      key: 'auto_renew',
      header: t('pages.ssl.autoRenew'),
      accessor: (c) => (c.auto_renew ? 1 : 0),
      width: '1%',
      cell: (c) =>
        c.auto_renew ? (
          <Badge tone="success" size="sm">
            {t('common.enabled')}
          </Badge>
        ) : (
          <Badge tone="neutral" size="sm">
            {t('common.disabled')}
          </Badge>
        ),
    },
    {
      key: 'row-actions',
      header: '',
      align: 'right',
      width: '1%',
      cell: (c) => (
        <div className="flex items-center justify-end gap-1">
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('common.details')}
            onClick={() => setDetails(c)}
            icon={<Info weight="duotone" className="h-4 w-4" />}
          />
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('pages.ssl.setAsCurrent')}
            disabled={!canWrite || isCurrent(c) || saveSettings.isPending}
            onClick={() => setAsCurrent(c)}
            icon={<Check weight="duotone" className="h-4 w-4" />}
          />
          <Tooltip
            content={
              c.relation === 'linked' ? t('pages.ssl.renewSharedHint') : t(allowIssuance ? 'pages.ssl.renew' : 'pages.ssl.issuancePorts')
            }
          >
            <Button
              size="icon"
              variant="ghost"
              aria-label={t('pages.ssl.renew')}
              disabled={!canWrite || renew.isPending || c.relation === 'linked' || !allowIssuance}
              onClick={() => renew.mutate(c)}
              icon={<ArrowsClockwise weight="duotone" className="h-4 w-4" />}
            />
          </Tooltip>
          {c.relation === 'linked' ? (
            <Button
              size="icon"
              variant="ghost"
              className="hover:text-fg-danger"
              aria-label={t('pages.ssl.removeShare')}
              disabled={!canWrite || unlinkCert.isPending}
              onClick={() => setPendingDelete(c)}
              icon={<LinkBreak weight="duotone" className="h-4 w-4" />}
            />
          ) : (
            <Button
              size="icon"
              variant="ghost"
              className="hover:text-fg-danger"
              aria-label={t('common.delete')}
              disabled={!canWrite}
              onClick={() => setPendingDelete(c)}
              icon={<Trash weight="duotone" className="h-4 w-4" />}
            />
          )}
        </div>
      ),
    },
  ]

  const expiringSoon = certs.filter((c) => {
    const d = daysUntilExpiry(c.expires_at, now)
    return d !== null && d >= 0 && d < 30
  }).length

  const currentDays = currentCert ? daysUntilExpiry(currentCert.expires_at, now) : null

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.ssl.title')}
        description={t('pages.ssl.siteDescription')}
        actions={
          <Button
            variant="secondary"
            loading={certsQuery.isFetching || settingsQuery.isFetching}
            onClick={() => {
              void certsQuery.refetch()
              void settingsQuery.refetch()
            }}
            icon={<ArrowClockwise weight="duotone" className="h-4 w-4" />}
          >
            {t('common.refresh')}
          </Button>
        }
      />

      {expiringSoon > 0 && (
        <div className="mb-4 flex items-center gap-3 rounded-lg border border-warning/40 bg-warning/10 px-4 py-3">
          <ShieldCheck weight="duotone" className="h-5 w-5 shrink-0 text-warning" />
          <p className="text-sm text-fg">
            {t('pages.ssl.expiringWarning', { count: expiringSoon })}
          </p>
        </div>
      )}

      {/* Site-wide origin certificate check: the middle tier between the
          deployment default and each pool's own pin. */}
      <div className="mb-6 grid grid-cols-1 gap-6 lg:grid-cols-2">
        <OriginVerifyCard siteId={siteId} canWrite={canWrite} />
        <TlsPostureCard siteId={siteId} />
      </div>

      {/* HTTPS + certificate source — the posture that matters most */}
      <Card className="mb-6">
        <CardHeader
          title={t('pages.ssl.httpsCardTitle')}
          description={t('pages.ssl.httpsCardHint')}
          action={
            canWrite &&
            drafts && (
              <Button
                variant="primary"
                size="sm"
                loading={savingScope === 'https'}
                disabled={saveSettings.isPending}
                onClick={saveHttps}
              >
                {t('common.save')}
              </Button>
            )
          }
        />
        <CardBody className="flex flex-col gap-5">
          {settingsQuery.isPending && !drafts ? (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <SkeletonStat />
              <SkeletonStat />
            </div>
          ) : !drafts ? (
            <ErrorState
              variant="inline"
              error={settingsQuery.error}
              onRetry={() => settingsQuery.refetch()}
              retrying={settingsQuery.isFetching}
            />
          ) : (
            <>
              <Switch
                checked={drafts.https.https_enabled}
                disabled={!canWrite}
                onCheckedChange={(https_enabled) => patchHttps({ https_enabled })}
                label={t('pages.ssl.httpsEnabled')}
                description={t('pages.ssl.httpsEnabledHint')}
              />

              {/* At a glance: what this site serves right now (as edited). */}
              <div className="rounded-md border border-line bg-recessed px-4 py-3">
                <p className="text-xs text-fg-subtle">{t('pages.ssl.currentCertificate')}</p>
                <div className="mt-1.5 flex flex-wrap items-center gap-2">
                  {!drafts.https.https_enabled && (
                    <Badge tone="neutral" size="sm">
                      {t('pages.ssl.httpsOff')}
                    </Badge>
                  )}
                  {drafts.https.self_signed ? (
                    <Badge tone="warning" size="sm" dot>
                      {t('pages.ssl.selfSignedInUse')}
                    </Badge>
                  ) : currentCert ? (
                    <>
                      <span className="pw-mono text-[13px] font-medium text-fg-strong">
                        {currentCert.domain}
                      </span>
                      <span className="text-xs text-fg-subtle">
                        {currentCert.issuer || t('pages.ssl.unknownIssuer')}
                      </span>
                      {currentDays !== null && (
                        <Badge tone={expiryTone(currentDays)} size="sm" dot>
                          {currentDays < 0
                            ? t('status.expired')
                            : t('pages.ssl.daysLeft', { days: currentDays })}
                        </Badge>
                      )}
                    </>
                  ) : (
                    <span className="flex items-center gap-1.5 text-[13px] text-fg-subtle">
                      <Warning weight="duotone" className="h-4 w-4 shrink-0 text-warning" />
                      {t('pages.ssl.noCertificateWarning')}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-col gap-3">
                <p className="text-[13px] font-medium text-fg-subtle">
                  {t('pages.ssl.certSource')}
                </p>
                <Tabs
                  variant="pill"
                  value={drafts.https.self_signed ? 'self-signed' : 'certificate'}
                  onChange={(value) => {
                    const self_signed = value === 'self-signed'
                    patchHttps({
                      self_signed,
                      // Pre-select a usable installed certificate so the
                      // "use a certificate" mode is never empty by accident.
                      certificate_id:
                        !self_signed && !drafts.https.certificate_id
                          ? (certs.find((c) => c.status === 'active') ?? certs[0])?.id ?? null
                          : drafts.https.certificate_id,
                    })
                  }}
                  items={[
                    { value: 'self-signed', label: t('pages.ssl.selfSigned'), disabled: !allowIssuance },
                    { value: 'certificate', label: t('pages.ssl.useCertificate') },
                  ]}
                />

                {siteDetail && !allowIssuance && <p className="text-xs text-fg-subtle">{t('pages.ssl.issuancePorts')}</p>}
                {drafts.https.self_signed ? (
                  <p className="max-w-2xl text-xs leading-relaxed text-fg-subtle">
                    {t('pages.ssl.selfSignedHint')}
                  </p>
                ) : (
                  <div className="flex flex-col gap-2">
                    <Select
                      label={t('pages.ssl.certificate')}
                      value={drafts.https.certificate_id ?? ''}
                      disabled={!canWrite}
                      containerClassName="max-w-md"
                      hint={t('pages.ssl.certificateSelectHint')}
                      options={[
                        { value: '', label: t('pages.ssl.selectCertificate') },
                        // Group headers are disabled placeholder rows so the
                        // native select shows owned vs shared-in clearly.
                        ...(ownerCerts.length > 0
                          ? [
                              {
                                value: '__group-owner',
                                label: t('pages.ssl.groupOwner'),
                                disabled: true,
                              },
                              ...ownerCerts.map((c) => ({
                                value: c.id,
                                label: certOptionLabel(c),
                              })),
                            ]
                          : []),
                        ...(linkedCerts.length > 0
                          ? [
                              {
                                value: '__group-linked',
                                label: t('pages.ssl.groupLinked'),
                                disabled: true,
                              },
                              ...linkedCerts.map((c) => ({
                                value: c.id,
                                label: certOptionLabel(c),
                              })),
                            ]
                          : []),
                      ]}
                      onChange={(e) => {
                        const value = e.target.value
                        if (value.startsWith('__group-')) return
                        patchHttps({ certificate_id: value || null })
                      }}
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => setShareOpen(true)}
                        icon={<Users weight="duotone" className="h-4 w-4" />}
                      >
                        {t('pages.ssl.sharedCertificates')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setHowToShareOpen(true)}
                        icon={<LinkIcon weight="duotone" className="h-4 w-4" />}
                      >
                        {t('pages.ssl.shareOut')}
                      </Button>
                      {/* Unbind: clear_certificate, confirmed below. The ref +
                          highlight drive the 409 recovery flow from the
                          "remove share" action below. */}
                      <div
                        ref={clearCertRef}
                        className={cn(
                          'flex items-center rounded-md',
                          unlinkConflict && 'ring-2 ring-danger/60',
                        )}
                      >
                        {canWrite &&
                          !drafts.https.self_signed &&
                          drafts.https.certificate_id && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="hover:text-fg-danger"
                              loading={clearCurrentCert.isPending}
                              onClick={() => setPendingUnlink(true)}
                              icon={<LinkBreak weight="duotone" className="h-4 w-4" />}
                            >
                              {t('pages.ssl.unbind')}
                            </Button>
                          )}
                      </div>
                    </div>
                    {certs.length === 0 && (
                      <div className="flex flex-col gap-2">
                        <p className="text-xs leading-relaxed text-fg-subtle">
                          {t('pages.ssl.emptyDescription')}
                        </p>
                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => navigate(`/ssl?site=${siteId}&new=1&mode=acme`)}
                          >
                            {t('pages.ssl.applyAcme')}
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => navigate(`/ssl?site=${siteId}&new=1&mode=manual`)}
                          >
                            {t('pages.ssl.uploadCertificate')}
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>

              <CardError message={httpsError} />
              {unlinkConflict && (
                <p
                  role="alert"
                  className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg-warning"
                >
                  {t('pages.ssl.clearFirst')}
                </p>
              )}
            </>
          )}
        </CardBody>
      </Card>

      {/* Agents serving this site + the certificate's issuer node. The agent
          page has the mirror image of this control; both write the same
          `agent_sites` rows, so a site owner can stay on this page. */}
      <Card className="mb-6">
        <CardHeader
          title={t('pages.ssl.agentsCardTitle')}
          description={t('pages.ssl.agentsCardHint')}
        />
        <CardBody className="flex flex-col gap-5">
          <div className="flex flex-col gap-2">
            <p className="text-[13px] font-medium text-fg">
              {t('pages.ssl.servingAgents')}
            </p>
            {agentsQuery.isError ? (
              <ErrorState variant="inline" error={agentsQuery.error} onRetry={() => void agentsQuery.refetch()} />
            ) : agentsQuery.isPending ? (
              <SkeletonRows rows={2} columns={2} />
            ) : targetTags.length > 0 ? (
              <div className="flex flex-col gap-1.5 rounded-md border border-line bg-recessed/40 px-3 py-2.5">
                <p className="text-[13px] text-fg">
                  {t('pages.ssl.deliveryByTags', {
                    tags: targetTags.join(', '),
                    count: servingAgents.length,
                  })}
                </p>
                <Link
                  to={`/sites/${siteId}/basic`}
                  className="text-xs font-medium text-link underline underline-offset-2"
                >
                  {t('pages.ssl.deliveryByTagsEdit')}
                </Link>
              </div>
            ) : agents.length === 0 ? (
              <p className="text-xs text-fg-subtle">
                {t('pages.ssl.noAgents')}
              </p>
            ) : (
              <div className="flex flex-col divide-y divide-line rounded-md border border-line">
                {agents.map((agent) => {
                  const allSites = agent.site_scope === 'all'
                  const serves = allSites || agent.site_ids.includes(siteId)
                  return (
                    <label
                      key={agent.id}
                      className={cn(
                        'flex items-center gap-3 px-3 py-2',
                        allSites ? 'cursor-default' : 'cursor-pointer',
                      )}
                    >
                      <input
                        type="checkbox"
                        className="h-4 w-4 accent-[var(--color-brand)]"
                        checked={serves}
                        disabled={!canWrite || allSites || bindAgent.isPending}
                        onChange={(e) =>
                          bindAgent.mutate({
                            agent,
                            bind: e.target.checked,
                          })
                        }
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[13px] text-fg">
                          {agent.display_name ?? agent.hostname}
                        </span>
                        <span className="block truncate text-xs text-fg-subtle">
                          {allSites
                            ? t('pages.ssl.agentAllSites')
                            : t('pages.ssl.agentSelectedSites')}
                        </span>
                      </span>
                      <Badge
                        tone={agent.acme_issuer ? 'brand' : 'neutral'}
                        size="sm"
                        dot
                      >
                        {agent.acme_issuer
                          ? t('pages.agents.agentRoleIssuer')
                          : t('pages.agents.agentRoleConsumer')}
                      </Badge>
                    </label>
                  )
                })}
              </div>
            )}
            {agentsQuery.isSuccess &&
              agents.length > 0 &&
              servingAgents.length === 0 && (
                <p className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-fg">
                  <Warning
                    weight="duotone"
                    className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning"
                  />
                  {t('pages.ssl.noServingAgents')}
                </p>
              )}
            <p className="text-xs leading-relaxed text-fg-subtle">
              {t('pages.ssl.agentDnsHint')}
            </p>
          </div>

          {currentCert && (currentCert.auto_renew || currentCert.acme_email) && (
            <Select
              label={t('pages.ssl.issuerAgent')}
              hint={t('pages.ssl.issuerAgentHint')}
              options={[
                { value: '', label: t('pages.ssl.issuerAgentAuto') },
                ...issuerAgents
                  .map((agent) => ({
                    value: agent.id,
                    label: agent.display_name ?? agent.hostname,
                  })),
              ]}
              value={currentCert.acme_issuer_agent_id ?? ''}
              disabled={!canWrite || setIssuer.isPending}
              onChange={(e) =>
                setIssuer.mutate({
                  certId: currentCert.id,
                  agentId: e.target.value || null,
                })
              }
            />
          )}
          {currentCert &&
            (currentCert.auto_renew || currentCert.acme_email) &&
            issuerAgents.length === 0 && (
              <p className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-fg">
                <Warning
                  weight="duotone"
                  className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning"
                />
                {t('pages.ssl.noIssuerAgents')}
              </p>
            )}
        </CardBody>
      </Card>

      {/* TLS version window + HSTS */}
      {drafts && (
        <Card className="mb-6">
          <CardHeader
            title={t('pages.ssl.settingsTitle')}
            description={t('pages.ssl.settingsHint')}
            action={
              canWrite && (
                <Button
                  variant="primary"
                  size="sm"
                  loading={savingScope === 'tls'}
                  disabled={saveSettings.isPending || !tlsCard?.dirty || Boolean(tlsCard.conflicts.length)}
                  onClick={() => saveTls('tls')}
                >
                  {t('common.save')}
                </Button>
              )
            }
          />
          <CardBody className="flex flex-col gap-5">
            <div className="grid max-w-2xl grid-cols-1 gap-4 sm:grid-cols-2">
              <Select
                label={t('pages.ssl.minVersion')}
                value={drafts.tls.min_tls_version}
                disabled={!canWrite || savingScope === 'tls'}
                hint={t('pages.ssl.minVersionHint')}
                options={TLS_VERSIONS.map((v) => ({ value: v, label: `TLS ${v}` }))}
                onChange={(e) => patchTls({ min_tls_version: e.target.value })}
              />
              <Select
                label={t('pages.ssl.maxVersion')}
                value={drafts.tls.max_tls_version ?? ''}
                disabled={!canWrite || savingScope === 'tls'}
                hint={t('pages.ssl.maxVersionHint')}
                options={[
                  { value: '', label: t('pages.ssl.noUpperBound') },
                  ...TLS_VERSIONS.map((v) => ({ value: v, label: `TLS ${v}` })),
                ]}
                onChange={(e) => patchTls({ max_tls_version: e.target.value || null })}
              />
            </div>
            {drafts.tls.max_tls_version === null && serverMaxVersion && (
              <p className="-mt-3 text-xs text-fg-subtle">{t('pages.ssl.maxVersionSticky')}</p>
            )}

            <Select
              label={t('pages.ssl.pqMode')}
              value={drafts.tls.pq_mode}
              disabled={!canWrite || savingScope === 'tls'}
              hint={t('pages.ssl.pqModeHint')}
              options={[
                { value: 'prefer', label: t('pages.ssl.pqPrefer') },
                { value: 'require', label: t('pages.ssl.pqRequire') },
                { value: 'off', label: t('pages.ssl.pqOff') },
              ]}
              onChange={(e) => patchTls({ pq_mode: e.target.value })}
            />

            <Switch
              checked={drafts.tls.hsts_enabled}
              disabled={!canWrite || savingScope === 'tls'}
              onCheckedChange={(hsts_enabled) =>
                patchTls({
                  hsts_enabled,
                  // A fresh switch would otherwise save max-age=0, which the
                  // edge reads as "send no header" — seed the common window.
                  hsts_max_age:
                    hsts_enabled && drafts.tls.hsts_max_age <= 0
                      ? DEFAULT_HSTS_AGE
                      : drafts.tls.hsts_max_age,
                })
              }
              label={t('pages.ssl.hsts')}
              description={t('pages.ssl.hstsHint')}
            />
            {drafts.tls.hsts_enabled && (
              <Input
                type="number"
                label={t('pages.ssl.hstsMaxAge')}
                value={drafts.tls.hsts_max_age}
                min={0}
                max={MAX_HSTS_AGE}
                step={86400}
                disabled={!canWrite || savingScope === 'tls'}
                containerClassName="max-w-xs"
                hint={t('pages.ssl.hstsMaxAgeHint')}
                onChange={(e) => patchTls({ hsts_max_age: Number(e.target.value) })}
              />
            )}
            <Switch
              checked={drafts.tls.always_use_https}
              disabled={!canWrite || savingScope === 'tls'}
              onCheckedChange={(always_use_https) => patchTls({ always_use_https })}
              label={t('pages.ssl.alwaysHttps')}
              description={t('pages.ssl.alwaysHttpsHint')}
            />

            <CardError message={tlsError} />
            {Boolean(tlsCard?.conflicts.length) && <div role="alert">
              <p>{t('pages.ssl.concurrentEdit', { fields: tlsCard?.conflicts.join(', ') })}</p>
              <Button size="sm" onClick={() => resetTlsCard('tls')}>{t('pages.ssl.reloadCard')}</Button>
            </div>}
          </CardBody>
        </Card>
      )}

      {/* HTTP protocol switches — HTTP/1.1 vs HTTP/2 */}
      {drafts && (
        <Card className="mb-6">
          <CardHeader
            title={t('pages.ssl.protocolsTitle')}
            description={t('pages.ssl.protocolsHint')}
            action={
              canWrite && (
                <Button
                  variant="primary"
                  size="sm"
                  loading={savingScope === 'protocols'}
                  disabled={saveSettings.isPending || !protocolCard?.dirty || Boolean(protocolCard.conflicts.length) ||
                    (!drafts.tls.http1_enabled && !drafts.tls.http2_enabled)}
                  onClick={() => saveTls('protocols')}
                >
                  {t('common.save')}
                </Button>
              )
            }
          />
          <CardBody className="flex flex-col gap-5">
            <Switch
              checked={drafts.tls.http1_enabled}
              disabled={!canWrite || savingScope === 'protocols'}
              onCheckedChange={(http1_enabled) => patchTls({ http1_enabled })}
              label={t('pages.ssl.http1Enabled')}
              description={t('pages.ssl.http1Hint')}
            />
            <Switch
              checked={drafts.tls.http2_enabled}
              disabled={!canWrite || savingScope === 'protocols'}
              onCheckedChange={(http2_enabled) => patchTls({ http2_enabled })}
              label={t('pages.ssl.http2Enabled')}
              description={t('pages.ssl.http2Hint')}
            />
            {drafts.tls.http2_enabled && (
              <p className="-mt-3 flex max-w-2xl items-start gap-1.5 text-xs text-fg-subtle">
                <Info weight="duotone" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {t('pages.ssl.http2Info')}
              </p>
            )}
            {protocolsError && <CardError message={protocolsError} />}
            {Boolean(protocolCard?.conflicts.length) && <div role="alert">
              <p>{t('pages.ssl.concurrentEdit', { fields: protocolCard?.conflicts.join(', ') })}</p>
              <Button size="sm" onClick={() => resetTlsCard('protocols')}>{t('pages.ssl.reloadCard')}</Button>
            </div>}
            {/* Both switches off is not a savable state — say so inline, next
                to the controls, instead of only greying the Save button. */}
            {!drafts.tls.http1_enabled && !drafts.tls.http2_enabled && (
              <CardError
                message={t('pages.ssl.protocols.atLeastOne', t('pages.ssl.protocolsRequired'))}
              />
            )}
          </CardBody>
        </Card>
      )}

      {/* Mutual TLS */}
      {drafts && (
        <Card className="mb-6">
          <CardHeader
            title={t('pages.ssl.mtlsTitle')}
            description={t('pages.ssl.mtlsHint')}
            action={
              canWrite && (
                <Button
                  variant="primary"
                  size="sm"
                  loading={savingScope === 'mtls'}
                  disabled={saveSettings.isPending}
                  onClick={saveMtls}
                >
                  {t('common.save')}
                </Button>
              )
            }
          />
          <CardBody className="flex flex-col gap-5">
            <Switch
              checked={drafts.mtls.mtls_enabled}
              disabled={!canWrite}
              onCheckedChange={(mtls_enabled) => {
                setDrafts((prev) => (prev ? { ...prev, mtls: { ...prev.mtls, mtls_enabled } } : prev))
              }}
              label={t('pages.ssl.mtlsEnabled')}
              description={t('pages.ssl.mtlsEnabledHint')}
            />

            {drafts.mtls.mtls_enabled && !drafts.https.https_enabled && (
              <p className="flex items-center gap-1.5 text-xs text-fg-subtle">
                <Warning weight="duotone" className="h-4 w-4 shrink-0 text-warning" />
                {t('pages.ssl.mtlsNeedsHttps')}
              </p>
            )}

            {drafts.mtls.mtls_enabled && (
              <>
                <Switch
                  checked={drafts.mtls.mtls_require_client_cert}
                  disabled={!canWrite}
                  onCheckedChange={(mtls_require_client_cert) =>
                    setDrafts((prev) =>
                      prev ? { ...prev, mtls: { ...prev.mtls, mtls_require_client_cert } } : prev,
                    )
                  }
                  label={t('pages.ssl.mtlsRequire')}
                  description={t('pages.ssl.mtlsRequireHint')}
                />
                <Input
                  label={t('pages.ssl.mtlsOrganization')}
                  value={drafts.mtls.mtls_organization}
                  disabled={!canWrite}
                  containerClassName="max-w-2xl"
                  placeholder="Acme Corp"
                  hint={t('pages.ssl.mtlsOrganizationHint')}
                  onChange={(e) =>
                    setDrafts((prev) =>
                      prev
                        ? { ...prev, mtls: { ...prev.mtls, mtls_organization: e.target.value } }
                        : prev,
                    )
                  }
                />
              </>
            )}

            <div className="flex flex-wrap items-center gap-2">
              {hasClientCa ? (
                <Badge tone="success" size="sm" dot>
                  {t('pages.ssl.clientCaConfigured')}
                </Badge>
              ) : (
                <Badge tone="neutral" size="sm" dot>
                  {t('pages.ssl.clientCaNotSet')}
                </Badge>
              )}
              {clientCa.trim() !== '' && (
                <Badge tone="warning" size="sm">
                  {t('pages.ssl.clientCaPending')}
                </Badge>
              )}
            </div>

            {drafts.mtls.mtls_enabled && (
              <Textarea
                label={t('pages.ssl.clientCa')}
                mono
                rows={6}
                value={clientCa}
                disabled={!canWrite}
                containerClassName="max-w-2xl"
                placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                hint={t('pages.ssl.clientCaHint')}
                onChange={(e) => setClientCa(e.target.value)}
              />
            )}

            <CardError message={mtlsError} />
          </CardBody>
        </Card>
      )}

      {/* Managed CAs and client certificates (admins only — the routes are write-scoped) */}
      {canWrite && siteId !== '' && <MtlsMaterial siteId={siteId} />}

      {/* Certificates installed on this site */}
      {certsQuery.isError && !certsQuery.data ? (
        <ErrorState
          error={certsQuery.error}
          onRetry={() => certsQuery.refetch()}
          retrying={certsQuery.isFetching}
        />
      ) : (
        <Card>
          <CardHeader
            title={t('pages.ssl.certificates')}
            description={t('pages.ssl.certificatesHint')}
            action={
              <Link to="/ssl">
                <Button variant="ghost" size="sm">
                  {t('pages.ssl.openGlobalSsl')}
                </Button>
              </Link>
            }
          />
          <CardBody className="p-0">
            {certsQuery.isPending ? (
              <SkeletonRows rows={3} columns={4} />
            ) : certs.length === 0 ? (
              <EmptyState
                className="border-0 py-12"
                icon={<Certificate weight="duotone" className="h-8 w-8" />}
                title={t('pages.ssl.empty')}
                description={t('pages.ssl.emptyDescription')}
              />
            ) : (
              <Table
                columns={columns}
                data={certs}
                rowKey={(c) => c.id}
                dense
                onRowClick={(c) => setDetails(c)}
              />
            )}
            <div className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3 text-xs text-fg-subtle">
              <Info weight="duotone" className="h-4 w-4 shrink-0" />
              <span>{t('pages.ssl.issueElsewhereHint')}</span>
              <Link to="/ssl" className="font-medium text-link underline underline-offset-2">
                {t('pages.ssl.viewAllCertificates')}
              </Link>
            </div>
          </CardBody>
        </Card>
      )}

      {/* Certificate details */}
      <Dialog
        open={details !== null}
        onClose={() => setDetails(null)}
        size="md"
        title={t('pages.ssl.detailsTitle')}
        footer={
          <Button variant="secondary" onClick={() => setDetails(null)}>
            {t('common.close')}
          </Button>
        }
      >
        {details && (
          <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            <Detail label={t('pages.ssl.domain')} value={details.domain} mono />
            {details.relation && (
              <Detail
                label={t('pages.ssl.relation')}
                value={
                  isSharedCert(details)
                    ? t('pages.ssl.groupLinked')
                    : t('pages.ssl.groupOwner')
                }
              />
            )}
            {details.bound_count !== undefined && (
              <Detail
                label={t('pages.sslGlobal.bindSites')}
                value={(details.bound_sites ?? []).map((b) => b.domain).join(', ') || '—'}
                mono
              />
            )}
            {details.warnings && details.warnings.length > 0 && (
              <div className="sm:col-span-2">
                <p className="text-[13px] font-medium text-fg-warning">
                  {details.warnings.length > 1
                    ? t('pages.ssl.certDomainWarnings', { count: details.warnings.length })
                    : t('pages.ssl.certDomainWarning')}
                </p>
                <ul className="mt-1 list-inside list-disc text-xs text-fg-subtle">
                  {details.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </div>
            )}
            <Detail label={t('pages.ssl.issuer')} value={details.issuer || '—'} />
            <Detail label={t('pages.ssl.expires')} value={formatDateTime(details.expires_at)} />
            <Detail
              label={t('pages.ssl.autoRenew')}
              value={details.auto_renew ? t('common.yes') : t('common.no')}
            />
            <Detail label={t('pages.ssl.acmeEmail')} value={details.acme_email || '—'} />
            <Detail
              label={t('pages.ssl.challengeType')}
              value={(details.acme_challenge_type || '—').toUpperCase()}
            />
            <Detail label={t('pages.ssl.dnsProvider')} value={details.acme_dns_provider || '—'} />
            <Detail label={t('pages.ssl.created')} value={formatDateTime(details.created_at)} />
          </dl>
        )}
      </Dialog>

      <ConfirmDialog
        open={pendingDelete !== null}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => {
          if (!pendingDelete) return
          if (pendingDelete.relation === 'linked') unlinkCert.mutate(pendingDelete.id)
          else remove.mutate(pendingDelete.id)
        }}
        title={
          pendingDelete?.relation === 'linked'
            ? t('pages.ssl.removeShareTitle')
            : t('pages.ssl.deleteTitle')
        }
        description={
          pendingDelete?.relation === 'linked'
            ? t('pages.ssl.removeShareDescription')
            : t('pages.ssl.deleteDescription')
        }
        confirmLabel={
          pendingDelete?.relation === 'linked' ? t('pages.ssl.removeShare') : t('common.delete')
        }
        loading={remove.isPending || unlinkCert.isPending}
      >
        {pendingDelete && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="pw-mono text-[13px] font-medium text-fg-strong">
              {pendingDelete.domain}
            </p>
          </div>
        )}
      </ConfirmDialog>
      {/* Shared-certificate picker: link a certificate owned by another site. */}
      <Dialog
        open={shareOpen}
        onClose={() => setShareOpen(false)}
        size="md"
        title={t('pages.ssl.sharedCertificates')}
        description={t('pages.ssl.sharedCertificatesHint')}
        footer={
          <Button variant="secondary" onClick={() => setShareOpen(false)}>
            {t('common.close')}
          </Button>
        }
      >
        <div className="flex flex-col gap-2">
          {availableQuery.isPending ? (
            <SkeletonRows rows={3} columns={2} />
          ) : availableQuery.error ? (
            <ErrorState error={availableQuery.error} onRetry={() => void availableQuery.refetch()} />
          ) : availableCerts.length === 0 ? (
            <EmptyState
              className="border-0 py-8"
              icon={<Certificate weight="duotone" className="h-7 w-7" />}
              title={t('pages.ssl.sharedEmpty')}
              description={t('pages.ssl.sharedEmptyHint')}
            />
          ) : (
            availableCerts.map((cert) => {
              const linked = certs.some((c) => c.id === cert.id)
              const days = daysUntilExpiry(cert.expires_at, now)
              return (
                <div
                  key={cert.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-elevated px-3 py-2"
                >
                  <div className="min-w-0">
                    <p className="pw-mono truncate text-[13px] font-medium text-fg-strong">
                      {cert.domain}
                    </p>
                    <p className="text-xs text-fg-subtle">
                      {cert.expires_at ? formatDateTime(cert.expires_at) : '—'}
                      {days !== null && days < 0 ? ` · ${t('status.expired')}` : ''}
                    </p>
                    {cert.warnings && cert.warnings.length > 0 && (
                      <p className="mt-1 flex items-start gap-1 text-xs text-fg-warning">
                        <Warning weight="duotone" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        {cert.warnings.join(' ')}
                      </p>
                    )}
                  </div>
                  {linked ? (
                    <Badge tone="success" size="sm" dot>
                      {t('pages.ssl.alreadyLinked')}
                    </Badge>
                  ) : (
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={linkCert.isPending && linkCert.variables === cert.id}
                      disabled={!canWrite}
                      onClick={() => linkCert.mutate(cert.id)}
                      icon={<LinkIcon weight="duotone" className="h-4 w-4" />}
                    >
                      {t('pages.ssl.link')}
                    </Button>
                  )}
                </div>
              )
            })
          )}
        </div>
      </Dialog>

      {/* Sharing out happens from the target site — explain the flow. */}
      <Dialog
        open={howToShareOpen}
        onClose={() => setHowToShareOpen(false)}
        size="sm"
        title={t('pages.ssl.shareOutTitle')}
        footer={
          <Button variant="secondary" onClick={() => setHowToShareOpen(false)}>
            {t('common.close')}
          </Button>
        }
      >
        <p className="text-[13px] leading-relaxed text-fg-subtle">
          {t('pages.ssl.shareOutHint')}
        </p>
      </Dialog>

      <ConfirmDialog
        open={pendingUnlink}
        onClose={() => setPendingUnlink(false)}
        onConfirm={() => clearCurrentCert.mutate()}
        title={t('pages.ssl.unbindTitle')}
        description={t('pages.ssl.unbindDescription')}
        confirmLabel={t('pages.ssl.unbind')}
        tone="danger"
        loading={clearCurrentCert.isPending}
      >
        {currentCert && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="pw-mono text-[13px] font-medium text-fg-strong">
              {currentCert.domain}
            </p>
          </div>
        )}
      </ConfirmDialog>
    </div>
  )
}

/** Inline validation notice for a card; server errors surface as toasts. */
function CardError({ message }: { message: string | null }) {
  if (!message) return null
  return (
    <p
      role="alert"
      className="rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg-danger"
    >
      {message}
    </p>
  )
}

function Detail({
  label,
  value,
  mono,
}: {
  label: string
  value: string
  mono?: boolean
}) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-fg-subtle">{label}</dt>
      <dd
        className={
          mono
            ? 'pw-mono mt-0.5 truncate text-[13px] font-medium text-fg-strong'
            : 'mt-0.5 truncate text-[13px] font-medium text-fg-strong'
        }
      >
        {value}
      </dd>
    </div>
  )
}

export default SslPage

/* ── TLS posture summary: the six facts the PQ feature exposes ── */

function TlsPostureCard({ siteId }: { siteId: string }) {
  const { t } = useTranslation()
  const query = useQuery({
    queryKey: sslKeys.posture(siteId),
    queryFn: () => sitesApi.getSsl(siteId),
    enabled: Boolean(siteId),
  })
  const ssl = query.data
  if (!ssl) return null

  const pq =
    ssl.downstream_pq === 'hybrid'
      ? t('pages.ssl.pqHybrid')
      : ssl.downstream_pq === 'unavailable'
        ? t('pages.ssl.pqUnavailable')
        : t('pages.ssl.pqClassical')
  const backend = ssl.openssl_version
    ? `OpenSSL ${ssl.openssl_version}`
    : ssl.tls_backend
  const cert =
    [ssl.cert_key_type, ssl.cert_signature_algorithm]
      .filter(Boolean)
      .join(' / ') || t('pages.ssl.postureUnknown')
  const upstream =
    ssl.upstream_pq === null
      ? t('pages.ssl.postureUnknown')
      : ssl.upstream_pq
        ? t('pages.ssl.postureYes')
        : t('pages.ssl.postureNo')

  const kx =
    ssl.downstream_kx_source === 'negotiated'
      ? ssl.downstream_kx_group
      : `${ssl.downstream_kx_group} (${t('pages.ssl.postureConfigured')})`
  const rows: Array<[string, string]> = [
    [
      t('pages.ssl.postureProtocol'),
      ssl.negotiated_tls_version
        ? `${ssl.negotiated_tls_version} (${ssl.min_tls_version} – ${
            ssl.max_tls_version ?? t('pages.ssl.postureNoUpperBound')
          })`
        : `${ssl.min_tls_version} – ${
            ssl.max_tls_version ?? t('pages.ssl.postureNoUpperBound')
          }`,
    ],
    [t('pages.ssl.postureKx'), kx],
    [t('pages.ssl.posturePq'), pq],
    [t('pages.ssl.postureCert'), cert],
    [t('pages.ssl.postureBackend'), backend],
    [t('pages.ssl.postureUpstreamPq'), upstream],
  ]

  return (
    <Card className="min-w-0">
      <CardHeader
        title={t('pages.ssl.postureTitle')}
        description={t('pages.ssl.postureDescription')}
      />
      <CardBody>
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2">
          {rows.map(([label, value]) => (
            <div key={label} className="flex items-baseline justify-between gap-4 border-b border-line/60 pb-2">
              <dt className="text-xs text-fg-subtle">{label}</dt>
              <dd className="pw-mono text-right text-[13px] text-fg">{value}</dd>
            </div>
          ))}
        </dl>
      </CardBody>
    </Card>
  )
}
