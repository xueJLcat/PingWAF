import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Textarea } from '@/components/ui/Textarea'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { PillMultiSelect } from '@/components/ui/MultiSelect'
import { useToast } from '@/components/ui/Toast'
import { sitesApi, siteKeys } from '@/api/sites'
import { errorMessage } from '@/api/errors'
import { useCanWrite } from '@/hooks'
import { useRegisterUnsaved } from '@/hooks/useUnsavedGuard'
import type { IpGroupResponse, Site } from '@/api/types'
import {
  isTrustedHeaderPreset,
  normalizeTrustedHeader,
  parseTrustedRanges,
  TRUSTED_HEADER_CUSTOM,
  TRUSTED_HEADER_CUSTOM_OPTION,
  TRUSTED_HEADER_OPTIONS,
  trustedHeaderIssue,
} from './types'

const sameIds = (a: string[], b: string[]) =>
  [...a].sort().join(',') === [...b].sort().join(',')

/**
 * Sites behind a CDN/reverse proxy derive the client IP from a trusted
 * forwarded header; IP blocks, CC rules and logs all key on the resolved
 * address instead of the TCP peer. The trust scope is the union of the
 * hand-entered CIDRs and the ranges of the referenced IP groups (e.g. the
 * built-in Cloudflare subscription).
 *
 * The header is either one of the four presets or any other name the CDN
 * uses (`cdn-src-ip`, …) — the data plane reads whatever name the site
 * stores, so the custom entry only has to satisfy the server's name
 * validation.
 */
export function ProxyTrustCard({
  site,
  ipGroups,
}: {
  site: Site
  ipGroups: IpGroupResponse[]
}) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const storedHeader = site.trusted_header || 'x-forwarded-for'
  const storedIsPreset = isTrustedHeaderPreset(storedHeader)
  const [enabled, setEnabled] = useState(site.trust_proxy_headers)
  // A stored header outside the presets opens in custom mode with the value
  // already in the input; a preset keeps the dropdown on that preset.
  const [custom, setCustom] = useState(!storedIsPreset)
  const [preset, setPreset] = useState(
    storedIsPreset ? storedHeader : 'x-forwarded-for',
  )
  const [customHeader, setCustomHeader] = useState(
    storedIsPreset ? '' : storedHeader,
  )
  const header = custom ? customHeader : preset
  const headerIssue = enabled ? trustedHeaderIssue(header) : null
  const [lastHop, setLastHop] = useState(site.trust_last_hop)
  const [ranges, setRanges] = useState(
    site.trusted_proxy_ranges.join('\n'),
  )
  const [groupIds, setGroupIds] = useState(
    site.trusted_proxy_group_ids ?? [],
  )
  const [error, setError] = useState<string | null>(null)

  const savedGroupIds = site.trusted_proxy_group_ids ?? []
  const selectedGroups = ipGroups.filter((g) => groupIds.includes(g.id))
  const parsedRanges = parseTrustedRanges(ranges)
  const effectiveCount =
    parsedRanges === null
      ? null
      : new Set([
          ...parsedRanges,
          ...selectedGroups.flatMap((g) => g.ip_ranges),
        ]).size
  // `trust_last_hop` only exists for the comma-separated X-Forwarded-For
  // chain; every other header is read as a single address.
  const lastHopApplies = normalizeTrustedHeader(header) === 'x-forwarded-for'

  const dirty =
    enabled !== site.trust_proxy_headers ||
    header !== storedHeader ||
    lastHop !== site.trust_last_hop ||
    ranges !== site.trusted_proxy_ranges.join('\n') ||
    !sameIds(groupIds, savedGroupIds)
  // Aggregated by `SiteDetailPage`, which owns the single leave-guard dialog.
  useRegisterUnsaved(dirty)

  const save = useMutation({
    mutationFn: (parsedRanges: string[]) =>
      sitesApi.update(site.id, {
        trust_proxy_headers: enabled,
        trusted_header: enabled ? normalizeTrustedHeader(header) : '',
        trust_last_hop: lastHop,
        trusted_proxy_ranges: parsedRanges,
        trusted_proxy_group_ids: groupIds,
      }),
    onSuccess: () => {
      toast.success(t('pages.basic.proxyTrust.saved'))
      void queryClient.invalidateQueries({
        queryKey: siteKeys.detail(site.id),
      })
    },
    onError: (e) => setError(errorMessage(e)),
  })

  return (
    <Card>
      <CardHeader
        title={t('pages.basic.proxyTrust.title')}
        description={t('pages.basic.proxyTrust.description')}
      />
      <CardBody className="space-y-4">
        <Switch
          checked={enabled}
          disabled={!canWrite}
          label={t('pages.basic.proxyTrust.enabled')}
          description={t('pages.basic.proxyTrust.enabledHint')}
          onCheckedChange={setEnabled}
        />
        {enabled && (
          <>
            <Select
              label={t('pages.basic.proxyTrust.header')}
              hint={t('pages.basic.proxyTrust.headerHint')}
              value={custom ? TRUSTED_HEADER_CUSTOM : preset}
              options={[...TRUSTED_HEADER_OPTIONS, TRUSTED_HEADER_CUSTOM_OPTION].map(
                (o) => ({
                  value: o.value,
                  label: t(o.labelKey),
                }),
              )}
              disabled={!canWrite}
              onChange={(e) => {
                const value = e.target.value
                if (value === TRUSTED_HEADER_CUSTOM) {
                  // Open the input on the current selection instead of an
                  // empty field, so the operator edits a plausible name.
                  setCustom(true)
                  setCustomHeader((current) => current || preset)
                  return
                }
                // Back to a preset: the custom draft is dropped so a later
                // switch to Custom… starts from the preset again.
                setCustom(false)
                setPreset(value)
                setCustomHeader('')
              }}
            />
            {custom && (
              <Input
                label={t('pages.basic.proxyTrust.headerCustomLabel')}
                hint={t('pages.basic.proxyTrust.headerCustomHint')}
                placeholder="cdn-src-ip"
                value={customHeader}
                disabled={!canWrite}
                error={
                  headerIssue && customHeader.trim() !== ''
                    ? t(`pages.basic.proxyTrust.headerErrors.${headerIssue}`)
                    : undefined
                }
                onChange={(e) => setCustomHeader(e.target.value)}
              />
            )}
            <Switch
              checked={lastHop}
              disabled={!canWrite || !lastHopApplies}
              label={t('pages.basic.proxyTrust.lastHop')}
              description={
                lastHopApplies
                  ? t('pages.basic.proxyTrust.lastHopHint')
                  : t('pages.basic.proxyTrust.lastHopXffOnly')
              }
              onCheckedChange={setLastHop}
            />
            <PillMultiSelect
              label={t('pages.basic.proxyTrust.groups')}
              hint={t('pages.basic.proxyTrust.groupsHint')}
              options={ipGroups.map((g) => ({
                value: g.id,
                label: g.name,
                hint: `${g.ip_ranges.length} CIDR`,
              }))}
              value={groupIds}
              onChange={setGroupIds}
              disabled={!canWrite}
            />
            <Textarea
              label={t('pages.basic.proxyTrust.ranges')}
              hint={t('pages.basic.proxyTrust.rangesHint')}
              value={ranges}
              rows={4}
              mono
              disabled={!canWrite}
              placeholder={'173.245.48.0/20\n2400:cb00::/32'}
              onChange={(e) => setRanges(e.target.value)}
            />
            {effectiveCount !== null && (
              <p className="text-xs leading-relaxed text-fg-subtle">
                {effectiveCount > 0
                  ? t('pages.basic.proxyTrust.effectiveRanges', {
                      count: effectiveCount,
                    })
                  : t('pages.basic.proxyTrust.effectiveEmpty')}
              </p>
            )}
          </>
        )}
        {error && (
          <p
            role="alert"
            className="rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg-danger"
          >
            {error}
          </p>
        )}
        {canWrite && (
          <div className="flex justify-end">
            <Button
              variant="primary"
              loading={save.isPending}
              disabled={!dirty}
              onClick={() => {
                if (parsedRanges === null) {
                  setError(t('pages.basic.proxyTrust.rangesInvalid'))
                  return
                }
                // Mirror the server's name validation here so a typo is
                // reported next to the field instead of as a 400 round-trip.
                if (enabled && headerIssue) {
                  setError(
                    t(`pages.basic.proxyTrust.headerErrors.${headerIssue}`),
                  )
                  return
                }
                setError(null)
                save.mutate(parsedRanges)
              }}
            >
              {t('common.save')}
            </Button>
          </div>
        )}
      </CardBody>
    </Card>
  )
}
