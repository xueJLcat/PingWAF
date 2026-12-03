import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Warning, X } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { useToast } from '@/components/ui/Toast'
import { ErrorState } from '@/components/ErrorState'
import { agentKeys, agentsApi } from '@/api/agents'
import { siteKeys, sitesApi } from '@/api/sites'
import { sslKeys } from '@/api/ssl'
import { useCanWrite } from '@/hooks'
import { cn } from '@/lib/utils'
import { matchedAgentsForTags, siteDeliveryMode } from '@/lib/tags'
import type { Site } from '@/api/types'

type Mode = 'agent' | 'tags'

/**
 * Where a site's rules and certificate are delivered.
 *
 * Default: each node's own site scope decides (the legacy behaviour, and the
 * only thing that existed before tags). By tag: every node carrying one of the
 * tags receives the site, regardless of its per-site assignment — which is
 * what makes "this site runs on the HK cluster" one setting instead of one
 * assignment per node.
 */
export function DeliveryScopeCard({ site }: { site: Site }) {
  const { t } = useTranslation()
  const toast = useToast()
  const canWrite = useCanWrite()
  const queryClient = useQueryClient()

  const [draft, setDraft] = useState<{
    mode: Mode
    tags: string[]
  }>({
    mode: siteDeliveryMode(site.target_tags),
    tags: site.target_tags,
  })
  const [input, setInput] = useState('')

  const agentsQuery = useQuery({
    queryKey: [...agentKeys.all, 'delivery-candidates', site.id],
    queryFn: () => agentsApi.inventory({ delivery_candidate_for: site.id }),
    enabled: canWrite || draft.mode === 'tags',
  })
  const agents = useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data],
  )

  /** Every tag the loaded agents carry, for suggestions. */
  const suggestions = useMemo(() => {
    const values = new Set<string>()
    for (const agent of agents) {
      for (const tag of agent.tags) values.add(tag)
    }
    return [...values].sort()
  }, [agents])

  // A tag-targeted site follows the tag match alone, so the count ignores the
  // agent's own site scope — exactly what the server's visibility predicate
  // does.
  const matched = useMemo(() => {
    if (draft.mode !== 'tags') return 0
    return matchedAgentsForTags(agents, draft.tags).length
  }, [agents, draft])

  const save = useMutation({
    mutationFn: () =>
      sitesApi.update(site.id, {
        target_tags: draft.mode === 'tags' ? draft.tags : [],
      }),
    onSuccess: () => {
      toast.success(t('pages.sites.deliverySaved'), site.domain)
      void queryClient.invalidateQueries({ queryKey: siteKeys.all })
      void queryClient.invalidateQueries({ queryKey: sslKeys.all })
      void queryClient.invalidateQueries({ queryKey: agentKeys.all })
    },
    onError: (e) =>
      toast.error(
        t('pages.sites.deliveryFailed'),
        e instanceof Error ? e.message : undefined,
      ),
  })

  const addTag = () => {
    const value = input.trim().toLowerCase()
    if (!value) return
    setDraft((current) => ({
      ...current,
      tags: [...current.tags.filter((tag) => tag !== value), value],
    }))
    setInput('')
  }

  return (
    <Card className="mt-6">
      <CardHeader
        title={t('pages.sites.deliveryTitle')}
        description={t('pages.sites.deliveryHint')}
        action={
          canWrite && (
            <Button
              variant="primary"
              size="sm"
              loading={save.isPending}
              onClick={() => save.mutate()}
            >
              {t('common.save')}
            </Button>
          )
        }
      />
      <CardBody className="flex flex-col gap-4">
        <div
          className="inline-flex w-fit rounded-lg border border-line bg-recessed p-0.5"
          role="radiogroup"
          aria-label={t('pages.sites.deliveryTitle')}
        >
          {(
            [
              { value: 'agent', label: t('pages.sites.deliveryScopeAgent') },
              { value: 'tags', label: t('pages.sites.deliveryScopeTags') },
            ] as const
          ).map((option) => (
            <button
              key={option.value}
              type="button"
              role="radio"
              aria-checked={draft.mode === option.value}
              disabled={!canWrite}
              onClick={() =>
                setDraft((current) => ({ ...current, mode: option.value }))
              }
              className={cn(
                'rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors',
                draft.mode === option.value
                  ? 'bg-elevated text-fg shadow-sm'
                  : 'text-fg-subtle hover:text-fg',
                !canWrite && 'cursor-not-allowed opacity-60',
              )}
            >
              {option.label}
            </button>
          ))}
        </div>

        {draft.mode === 'tags' && (
          <>
            <p className="max-w-2xl text-xs leading-relaxed text-fg-subtle">
              {t('pages.sites.deliveryTagsHint')}
            </p>
            <div className="flex flex-wrap items-center gap-1.5">
              {draft.tags.map((tag) => (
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
                        setDraft((current) => ({
                          ...current,
                          tags: current.tags.filter((item) => item !== tag),
                        }))
                      }
                    >
                      <X weight="bold" className="h-3 w-3" />
                    </button>
                  )}
                </span>
              ))}
              {draft.tags.length === 0 && (
                <span className="text-xs text-fg-subtle">
                  {t('pages.sites.deliveryTagsPlaceholder')}
                </span>
              )}
            </div>
            {canWrite && (
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={input}
                  list="site-delivery-tag-suggestions"
                  placeholder={t('pages.sites.deliveryTagsPlaceholder')}
                  aria-label={t('pages.sites.deliveryTagsPlaceholder')}
                  className="h-8 w-56 rounded-md border border-line bg-elevated px-2 text-[13px] text-fg outline-none focus:border-brand"
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key !== 'Enter') return
                    e.preventDefault()
                    addTag()
                  }}
                />
                <datalist id="site-delivery-tag-suggestions">
                  {suggestions.map((tag) => (
                    <option key={tag} value={tag} />
                  ))}
                </datalist>
                <Button size="sm" variant="ghost" onClick={addTag}>
                  {t('common.add')}
                </Button>
              </div>
            )}
            {agentsQuery.isError && <ErrorState error={agentsQuery.error} variant="inline" onRetry={() => void agentsQuery.refetch()} />}
            {agentsQuery.isPending && <p className="text-xs text-fg-subtle">{t('common.loading')}</p>}
            {agentsQuery.isSuccess && <p className="text-xs text-fg-subtle">
              {t('pages.sites.deliveryMatched', { count: matched })}
            </p>}
            {agentsQuery.isSuccess && draft.tags.length > 0 && matched === 0 && (
              <p className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-fg">
                <Warning
                  weight="duotone"
                  className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning"
                />
                {t('pages.sites.deliveryNoMatch')}
              </p>
            )}
          </>
        )}
      </CardBody>
    </Card>
  )
}
