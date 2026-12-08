import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { WafAutoBan } from '@/api/types'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Switch } from '@/components/ui/Switch'

const fields = [
  { key: 'window_secs', min: 1, max: 600 },
  { key: 'threshold', min: 1, max: 100 },
  { key: 'duration_secs', min: 1, max: 86400 },
] as const

export function WafAutoBanCard({
  policy,
  canWrite,
  pending,
  onSave,
}: {
  policy: WafAutoBan
  canWrite: boolean
  pending: boolean
  onSave: (policy: WafAutoBan) => void
}) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState(policy)
  const disabled = !canWrite || pending
  const changed = draft.enabled !== policy.enabled ||
    fields.some(({ key }) => draft[key] !== policy[key])

  return (
    <form
      className="space-y-3 rounded-lg border border-line bg-elevated px-4 py-3"
      onSubmit={(event) => {
        event.preventDefault()
        if (!disabled && changed) onSave(draft)
      }}
    >
      <Switch
        label={t('pages.waf.autoBan.title')}
        description={t('pages.waf.autoBan.hint')}
        checked={draft.enabled}
        disabled={disabled}
        onCheckedChange={(enabled) => setDraft((current) => ({
          ...(enabled ? current : policy),
          enabled,
        }))}
      />
      {draft.enabled && (
        <div className="grid gap-3 sm:grid-cols-3">
          {fields.map(({ key, min, max }) => (
            <Input
              key={key}
              type="number"
              label={t(`pages.waf.autoBan.${key}`)}
              value={draft[key] || ''}
              min={min}
              max={max}
              step={1}
              required
              disabled={disabled}
              onChange={(event) => {
                const value = Number(event.target.value)
                setDraft((current) => ({ ...current, [key]: value }))
              }}
            />
          ))}
        </div>
      )}
      {canWrite && (
        <div className="flex justify-end">
          <Button size="sm" type="submit" disabled={disabled || !changed} loading={pending}>
            {t('common.save')}
          </Button>
        </div>
      )}
    </form>
  )
}
