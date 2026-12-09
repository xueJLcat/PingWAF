import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ShieldCheck, WarningCircle } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { authApi } from '@/api/auth'
import { localizedErrorMessage } from '@/lib/errorMessages'
import { useAuthStore } from '@/stores/authStore'

function safeNext(raw: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/login')) {
    return '/dashboard'
  }
  return raw
}

/** Completes the console OIDC handshake: exchange the one-time code for tokens. */
export function OidcCallbackPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  const login = useAuthStore((s) => s.login)
  const initialCode = new URLSearchParams(location.search).get('code')
  const [error, setError] = useState<string | null>(
    initialCode ? null : t('auth.oidcCallbackMissingCode'),
  )
  const started = useRef(false)

  useEffect(() => {
    if (started.current) return
    started.current = true
    const params = new URLSearchParams(location.search)
    const code = params.get('code')
    const next = safeNext(params.get('next'))
    // Keep the one-time code out of the address bar and Referer.
    window.history.replaceState({}, '', '/login/oidc/callback')
    if (!code) return
    authApi
      .oidcExchange(code)
      .then((data) => {
        login(data.access_token, data.user, data.refresh_token)
        queryClient.clear()
        navigate(next, { replace: true })
      })
      .catch((err) => {
        setError(localizedErrorMessage(err) || t('auth.oidcCallbackFailed'))
      })
  }, [location.search, login, navigate, queryClient, t])

  return (
    <div className="flex min-h-screen items-center justify-center bg-base px-6">
      <div className="w-full max-w-md rounded-xl border border-line bg-surface p-8 text-center">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-brand-soft text-brand">
          <ShieldCheck weight="duotone" className="h-6 w-6" />
        </span>
        <h1 className="mt-5 text-xl font-semibold text-fg-strong">
          {error ? t('auth.oidcCallbackFailedTitle') : t('auth.oidcCallbackTitle')}
        </h1>
        {error ? (
          <>
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/10 px-3 py-2.5 text-left text-[13px] text-fg">
              <WarningCircle weight="fill" className="mt-0.5 h-4 w-4 shrink-0 text-fg-danger" />
              <span>{error}</span>
            </div>
            <Button
              className="mt-6"
              variant="secondary"
              fullWidth
              onClick={() => navigate('/login', { replace: true })}
            >
              {t('auth.backToLogin')}
            </Button>
          </>
        ) : (
          <p className="mt-3 text-sm text-fg-subtle">{t('auth.oidcCallbackDescription')}</p>
        )}
      </div>
    </div>
  )
}

export default OidcCallbackPage
