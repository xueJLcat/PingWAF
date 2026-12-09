import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck, WarningCircle } from '@phosphor-icons/react'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Switch } from '@/components/ui/Switch'
import { Badge } from '@/components/ui/Badge'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { ErrorState } from '@/components/ErrorState'
import { useToast } from '@/components/ui/Toast'
import { consoleAuthApi } from '@/api/consoleAuth'

/**
 * Deployment-wide console sign-in policy. OIDC-only is guarded by the server;
 * the card mirrors the same checklist so the operator sees why it is refused.
 */
export function ConsoleLoginPolicyCard() {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const [form, setForm] = useState<{
    password_enabled: boolean
    passkey_enabled: boolean
    oidc_enabled: boolean
  } | null>(null)

  const query = useQuery({
    queryKey: ['console-auth', 'policy'],
    queryFn: consoleAuthApi.policy,
  })

  // Seed the toggles once per server snapshot.
  if (query.data && form === null) {
    setForm({
      password_enabled: query.data.password_enabled,
      passkey_enabled: query.data.passkey_enabled,
      oidc_enabled: query.data.oidc_enabled,
    })
  }

  const save = useMutation({
    mutationFn: () => consoleAuthApi.updatePolicy(form ?? {}),
    onSuccess: (data) => {
      toast.success(t('pages.consoleAuth.saved'))
      setForm({
        password_enabled: data.password_enabled,
        passkey_enabled: data.passkey_enabled,
        oidc_enabled: data.oidc_enabled,
      })
      void queryClient.invalidateQueries({ queryKey: ['console-auth'] })
      void queryClient.invalidateQueries({ queryKey: ['auth', 'status'] })
    },
    onError: (error: unknown) => {
      toast.error(error instanceof Error ? error.message : String(error))
    },
  })

  if (query.isLoading) {
    return (
      <Card>
        <CardHeader title={t('pages.consoleAuth.policyTitle')} />
        <CardBody><SkeletonRows rows={3} /></CardBody>
      </Card>
    )
  }
  if (query.isError || !query.data) {
    return (
      <Card>
        <CardHeader title={t('pages.consoleAuth.policyTitle')} />
        <CardBody>
          <ErrorState error={query.error} onRetry={() => void query.refetch()} />
        </CardBody>
      </Card>
    )
  }

  const policy = query.data
  const current = form ?? {
    password_enabled: policy.password_enabled,
    passkey_enabled: policy.passkey_enabled,
    oidc_enabled: policy.oidc_enabled,
  }
  const oidcOnly =
    !current.password_enabled && !current.passkey_enabled && current.oidc_enabled
  const blockers = policy.blockers

  return (
    <Card>
      <CardHeader
        title={t('pages.consoleAuth.policyTitle')}
        description={t('pages.consoleAuth.policyHint')}
      />
      <CardBody className="flex flex-col gap-5">
        <Switch
          checked={current.password_enabled}
          onCheckedChange={(value) =>
            setForm({ ...current, password_enabled: value })
          }
          label={t('pages.consoleAuth.password')}
          description={t('pages.consoleAuth.passwordHint')}
        />
        <Switch
          checked={current.passkey_enabled}
          onCheckedChange={(value) =>
            setForm({ ...current, passkey_enabled: value })
          }
          label={t('pages.consoleAuth.passkey')}
          description={t('pages.consoleAuth.passkeyHint')}
        />
        <Switch
          checked={current.oidc_enabled}
          onCheckedChange={(value) =>
            setForm({ ...current, oidc_enabled: value })
          }
          label={t('pages.consoleAuth.oidc')}
          description={t('pages.consoleAuth.oidcHint')}
        />

        <div className="grid gap-3 rounded-lg border border-line bg-recessed p-3 text-[13px] sm:grid-cols-3">
          <div>
            <div className="text-fg-subtle">{t('pages.consoleAuth.enabledProviders')}</div>
            <div className="mt-1 font-medium text-fg-strong">{policy.enabled_provider_count}</div>
          </div>
          <div>
            <div className="text-fg-subtle">{t('pages.consoleAuth.oidcAdmins')}</div>
            <div className="mt-1 font-medium text-fg-strong">{policy.oidc_admin_count}</div>
          </div>
          <div>
            <div className="text-fg-subtle">{t('pages.consoleAuth.breakGlass')}</div>
            <div className="mt-1 flex items-center gap-1.5 font-medium text-fg-strong">
              {policy.break_glass_admin ? (
                <>
                  <ShieldCheck weight="fill" className="h-4 w-4 text-success" />
                  <span className="truncate">{policy.break_glass_admin.email}</span>
                </>
              ) : (
                <span className="text-fg-subtle">{t('pages.consoleAuth.noBreakGlass')}</span>
              )}
            </div>
          </div>
        </div>

        {oidcOnly && blockers.length > 0 && (
          <div className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-[13px]">
            <div className="flex items-center gap-2 font-medium text-fg">
              <WarningCircle weight="fill" className="h-4 w-4 text-fg-warning" />
              {t('pages.consoleAuth.cannotEnable')}
            </div>
            <ul className="mt-2 list-disc pl-5 text-fg-subtle">
              {blockers.map((blocker) => (
                <li key={blocker}>{blocker}</li>
              ))}
            </ul>
          </div>
        )}

        {oidcOnly && (
          <Badge tone="warning">{t('pages.consoleAuth.oidcOnly')}</Badge>
        )}

        <div>
          <Button
            variant="primary"
            loading={save.isPending}
            disabled={oidcOnly && !policy.can_enable_oidc_only}
            onClick={() => save.mutate()}
          >
            {t('pages.consoleAuth.save')}
          </Button>
        </div>
      </CardBody>
    </Card>
  )
}
