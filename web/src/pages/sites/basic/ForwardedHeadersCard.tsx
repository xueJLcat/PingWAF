import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { useToast } from '@/components/ui/Toast'
import { sitesApi, siteKeys } from '@/api/sites'
import { errorMessage } from '@/api/errors'
import { useCanWrite } from '@/hooks'
import { useRegisterUnsaved } from '@/hooks/useUnsavedGuard'
import { cn } from '@/lib/utils'
import type { ForwardedHeadersMode, Site } from '@/api/types'

const MODES: ForwardedHeadersMode[] = ['append', 'replace', 'off']

/**
 * What the origin receives as the client's identity.
 *
 * This is deliberately separate from the proxy-trust card: trust decides
 * whether an inbound `X-Forwarded-For` is believed (and therefore what the
 * WAF/rate limiter see), while this decides what is sent to the origin. The
 * old implementation tied both to one environment flag, so a deployment could
 * trust XFF for its WAF and still forward the client's spoofable header
 * unchanged.
 */
export function ForwardedHeadersCard({ site }: { site: Site }) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const current: ForwardedHeadersMode = site.forwarded_headers ?? 'append'
  const [mode, setMode] = useState<ForwardedHeadersMode>(current)
  const dirty = mode !== current
  useRegisterUnsaved(dirty)

  const save = useMutation({
    mutationFn: () =>
      sitesApi.update(site.id, { forwarded_headers: mode }),
    onSuccess: () => {
      toast.success(t('pages.forwardedHeaders.saved'), site.domain)
      void queryClient.invalidateQueries({ queryKey: siteKeys.all })
    },
    onError: (e) =>
      toast.error(
        t('pages.forwardedHeaders.saveFailed'),
        errorMessage(e),
      ),
  })

  return (
    <Card>
      <CardHeader
        title={t('pages.forwardedHeaders.title')}
        description={t('pages.forwardedHeaders.description')}
        action={
          canWrite && (
            <Button
              variant="primary"
              size="sm"
              loading={save.isPending}
              disabled={!dirty}
              onClick={() => save.mutate()}
            >
              {t('common.save')}
            </Button>
          )
        }
      />
      <CardBody className="space-y-3">
        <div
          className="inline-flex w-fit rounded-lg border border-line bg-recessed p-0.5"
          role="radiogroup"
          aria-label={t('pages.forwardedHeaders.title')}
        >
          {MODES.map((value) => (
            <button
              key={value}
              type="button"
              role="radio"
              aria-checked={mode === value}
              disabled={!canWrite}
              onClick={() => setMode(value)}
              className={cn(
                'rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors',
                mode === value
                  ? 'bg-elevated text-fg shadow-sm'
                  : 'text-fg-subtle hover:text-fg',
                !canWrite && 'cursor-not-allowed opacity-60',
              )}
            >
              {t(`pages.forwardedHeaders.mode_${value}`)}
            </button>
          ))}
        </div>
        <p className="max-w-2xl text-xs leading-relaxed text-fg-subtle">
          {t(`pages.forwardedHeaders.hint_${mode}`)}
        </p>
        <p className="max-w-2xl text-xs leading-relaxed text-fg-subtle">
          {t('pages.forwardedHeaders.trustNote')}
        </p>
      </CardBody>
    </Card>
  )
}