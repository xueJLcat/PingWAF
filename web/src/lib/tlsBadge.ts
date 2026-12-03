import type { SiteTlsSummary } from '@/api/types'

/** Visual state of a site's TLS badge. */
export type TlsBadgeState =
  | 'disabled'
  | 'selfSigned'
  | 'pending'
  | 'failed'
  | 'expired'
  | 'trusted'

/**
 * Maps a site's TLS summary to the badge the console shows.
 *
 * The order matters: a site whose ACME order is still pending keeps serving
 * the generated self-signed leaf (issue #132), so it must read as
 * "self-signed" — the state the browser actually reacts to — rather than as a
 * healthy "pending" order. `pending` is only for a selected certificate that
 * is not serving yet because no generated leaf exists.
 */
export function tlsBadgeState(
  tls: SiteTlsSummary | null | undefined,
): TlsBadgeState {
  if (!tls || !tls.https_enabled) return 'disabled'
  if (tls.serving_self_signed) return 'selfSigned'
  switch (tls.certificate_status) {
    case 'pending':
      return 'pending'
    case 'failed':
      return 'failed'
    case 'expired':
      return 'expired'
    default:
      return 'trusted'
  }
}