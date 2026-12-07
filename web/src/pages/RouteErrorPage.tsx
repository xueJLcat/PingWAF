import { useEffect } from 'react'
import {
  isRouteErrorResponse,
  useNavigate,
  useRouteError,
} from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { WarningCircle } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'

/** The message shown for whatever the router caught. */
function errorText(error: unknown): string {
  if (isRouteErrorResponse(error)) {
    return `${error.status} ${error.statusText}`
  }
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  return 'Unknown error'
}

/**
 * Route-level error boundary for the console.
 *
 * Without it a render error (issue #135: the IP-group dialog's render loop)
 * replaced the whole panel with React Router's default developer page, which
 * offers no way back. This page keeps the console usable: it names the error,
 * reloads the route, and returns to the dashboard. The stack still goes to the
 * console for a developer to read.
 */
export function RouteErrorPage() {
  const { t } = useTranslation()
  const error = useRouteError()
  const navigate = useNavigate()
  const detail = errorText(error)

  useEffect(() => {
    // The default React Router page printed the stack; replacing it must not
    // take the only copy away.
    console.error('console route render error', error)
  }, [error])

  return (
    <div className="flex min-h-dvh items-center justify-center bg-base p-6">
      <div className="w-full max-w-xl rounded-xl border border-line bg-elevated p-6 shadow-sm">
        <div className="flex items-start gap-3">
          <WarningCircle
            weight="duotone"
            className="mt-0.5 h-6 w-6 shrink-0 text-danger"
          />
          <div className="min-w-0">
            <h1 className="text-lg font-semibold text-fg-strong">
              {t('pages.routeError.title')}
            </h1>
            <p className="mt-1 text-sm text-fg-subtle">
              {t('pages.routeError.description')}
            </p>
            <pre className="mt-3 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-recessed p-3 text-xs text-fg-subtle">
              {detail}
            </pre>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                variant="primary"
                onClick={() => window.location.reload()}
              >
                {t('pages.routeError.reload')}
              </Button>
              <Button
                variant="secondary"
                onClick={() => navigate('/dashboard')}
              >
                {t('pages.routeError.backToDashboard')}
              </Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default RouteErrorPage
