import { useTranslation } from 'react-i18next'
import { Badge, type BadgeTone } from '@/components/ui/Badge'
import type { SiteTlsSummary } from '@/api/types'
import { tlsBadgeState, type TlsBadgeState } from '@/lib/tlsBadge'

const TONE: Record<TlsBadgeState, BadgeTone> = {
  disabled: 'neutral',
  selfSigned: 'warning',
  pending: 'info',
  failed: 'danger',
  expired: 'danger',
  trusted: 'success',
}

/**
 * The one place a site's HTTPS state is rendered, so the list, the site
 * detail header and the agent's site picker cannot disagree about it.
 */
export function TlsBadge({
  tls,
  size = 'sm',
  className,
}: {
  tls: SiteTlsSummary | null | undefined
  size?: 'sm' | 'md'
  className?: string
}) {
  const { t } = useTranslation()
  const state = tlsBadgeState(tls)
  return (
    <Badge tone={TONE[state]} size={size} dot className={className}>
      {t(`common.tls.${state}`)}
    </Badge>
  )
}