import { Navigate, useLocation } from 'react-router-dom'
import { useAuthStore } from '@/stores/authStore'
import { accountRedirect } from './accountRedirect'

/**
 * Compatibility entry for the old `/account` page.
 *
 * The page was split into `/admin-auth`, `/site-auth` and `/api-keys`; this
 * component only forwards old bookmarks, including the former section hashes.
 * It stays outside `RequireAdmin` so a non-administrator still reaches their
 * own API keys instead of the dashboard.
 */
export function AccountPage() {
  const location = useLocation()
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin'
  const target = accountRedirect(location.hash, isAdmin)
  return <Navigate to={`${target.to}${target.hash ?? ''}`} replace />
}

export default AccountPage
