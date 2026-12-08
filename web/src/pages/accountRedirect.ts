/**
 * Maps the retired `/account` page to the phase-one authentication split.
 *
 * `/account` used to hold API keys, console users, site identity providers
 * and site visitors in one page. The old hash links are still in bookmarks
 * and in the assistant's page history, so they must keep working:
 *
 * - `#users` → console users
 * - `#oidc-providers` / `#visitors` → site authentication
 * - `#api-keys` → API keys
 *
 * Non-administrators can only manage their own API keys; every other target
 * would be a 403 page, so they land on `/api-keys` instead.
 */
export interface AccountRedirectTarget {
  to: string
  hash?: string
}

export function accountRedirect(
  hash: string,
  isAdmin: boolean,
): AccountRedirectTarget {
  if (!isAdmin) return { to: '/api-keys' }

  switch (hash.replace(/^#/, '')) {
    case 'users':
      return { to: '/admin-auth' }
    case 'oidc-providers':
      return { to: '/site-auth', hash: '#oidc-providers' }
    case 'visitors':
      return { to: '/site-auth', hash: '#visitors' }
    case 'api-keys':
      return { to: '/api-keys' }
    default:
      return { to: '/admin-auth' }
  }
}
