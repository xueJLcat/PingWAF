import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CheckCircle, Info, XCircle } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { useToast } from '@/components/ui/Toast'
import { agentKeys, agentsApi } from '@/api/agents'
import { sslKeys } from '@/api/ssl'
import { errorMessage } from '@/api/errors'
import type { AcmeReadiness } from '@/api/types'

/**
 * The issuer row of the ACME preflight.
 *
 * When no agent serving the site may issue, the order can never run
 * (`scope_acme_for_agent` strips the ACME material from every bundle), so the
 * console names the serving agents that could be promoted and does it here —
 * the operator should not have to find the toggle on another page.
 */
export function IssuerPromote({
  siteId,
  readiness,
  loading,
  onPromoted,
}: {
  siteId: string
  readiness: AcmeReadiness | undefined
  loading: boolean
  onPromoted?: () => void
}) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()

  const promote = useMutation({
    mutationFn: (agentId: string) =>
      agentsApi.update(agentId, { acme_issuer: true }),
    onSuccess: (agent) => {
      toast.success(
        t('pages.agents.acmeIssuerSaved'),
        agent.display_name ?? agent.hostname,
      )
      queryClient.invalidateQueries({ queryKey: sslKeys.settings(siteId) })
      queryClient.invalidateQueries({ queryKey: agentKeys.all })
      onPromoted?.()
    },
    onError: (e) =>
      toast.error(t('pages.agents.acmeIssuerFailed'), errorMessage(e)),
  })

  if (loading) {
    return (
      <li className="flex items-start gap-1.5 text-fg-subtle">
        <span className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-pulse rounded-full bg-recessed" />
        {t('pages.sslGlobal.acmeReadiness')}…
      </li>
    )
  }

  if (!readiness) {
    // The readiness read failed (the query is no longer pending). Stay
    // neutral: claiming "no issuer" would send the operator to fix a state
    // nobody has verified.
    return (
      <li className="flex items-start gap-1.5 text-fg-subtle">
        <Info
          weight="duotone"
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-link"
        />
        {t('pages.sslGlobal.checkIssuerUnknown')}
      </li>
    )
  }

  if (readiness.ready) {
    const names = readiness.issuer_agents.map((agent) => agent.name).join(', ')
    return (
      <li className="flex items-start gap-1.5 text-fg">
        <CheckCircle
          weight="fill"
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-success"
        />
        <span>
          {t('pages.sslGlobal.checkIssuer')}
          {names && (
            <span className="text-fg-subtle"> · {names}</span>
          )}
        </span>
      </li>
    )
  }

  return (
    <li className="flex flex-col gap-1.5 text-fg">
      <span className="flex items-start gap-1.5">
        <XCircle
          weight="fill"
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-danger"
        />
        {t('pages.sslGlobal.checkNoIssuer')}
      </span>
      {(readiness?.candidate_agents ?? []).length > 0 ? (
        <div className="flex flex-wrap gap-1.5 pl-5">
          {readiness?.candidate_agents.map((agent) => (
            <Button
              key={agent.id}
              size="sm"
              variant="secondary"
              loading={promote.isPending && promote.variables === agent.id}
              onClick={() => promote.mutate(agent.id)}
            >
              {t('pages.agents.setIssuerNow')} · {agent.name}
            </Button>
          ))}
        </div>
      ) : (
        <span className="pl-5 text-xs text-fg-subtle">
          {t('pages.agents.useUploadInstead')}
        </span>
      )}
    </li>
  )
}