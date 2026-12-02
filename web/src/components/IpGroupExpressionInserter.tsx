import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ipGroupsApi } from '@/api/ipGroups'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'

interface IpGroupExpressionInserterProps {
  siteId: string
  targets: { key: string; label: string; value: string; onChange: (expression: string) => void }[]
}

export function IpGroupExpressionInserter({
  siteId,
  targets,
}: IpGroupExpressionInserterProps) {
  const { t } = useTranslation()
  const [selectedKey, setSelectedKey] = useState('')

  // Only enabled global groups and enabled groups explicitly linked to this site.
  const groupsQuery = useQuery({
    queryKey: ['sites', siteId, 'expression-ip-groups'],
    queryFn: () => ipGroupsApi.listForSite(siteId),
    enabled: Boolean(siteId),
  })

  const groups = groupsQuery.data ?? []
  const selectedGroup = groups.find((group) => group.group_key === selectedKey)
  const validKey = selectedGroup && /^[a-z0-9_-]{1,120}$/.test(selectedGroup.group_key)
  const insert = (target: (typeof targets)[number]) => {
    if (!validKey) return
    const expression = `ip.src in ip.src.group(${JSON.stringify(selectedKey)})`
    const existing = target.value.trim()
    target.onChange(existing ? `(${existing}) and ${expression}` : expression)
  }

  return (
    <div className="rounded-lg border border-line bg-recessed/40 p-3">
      <p className="mb-2 text-xs font-medium text-fg-strong">
        {t('pages.rateLimiting.namedIpGroups')}
      </p>
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-0 flex-1">
          <Select
            value={selectedKey}
            onChange={(event) => setSelectedKey(event.target.value)}
            options={[
              { value: '', label: t('pages.rateLimiting.selectIpGroup') },
              ...groups.map((group) => ({
                value: group.group_key,
                label: `${group.name} · ${group.is_global ? t('pages.ipGroups.scopeGlobal') : t('pages.ipGroups.scopeSite')}`,
              })),
            ]}
            disabled={groupsQuery.isPending || groups.length === 0}
            aria-label={t('pages.rateLimiting.namedIpGroups')}
          />
        </div>
        {targets.map((target) => (
          <Button
            key={target.key}
            size="sm"
            variant="secondary"
            disabled={!validKey}
            onClick={() => insert(target)}
          >
            {target.label}
          </Button>
        ))}
      </div>
      <p className="mt-2 text-xs text-fg-subtle">
        {groupsQuery.isError
          ? t('pages.rateLimiting.ipGroupsLoadFailed')
          : groups.length === 0 && !groupsQuery.isPending
            ? t('pages.rateLimiting.noApplicableIpGroups')
            : t('pages.rateLimiting.ipGroupsHint')}
      </p>
    </div>
  )
}
