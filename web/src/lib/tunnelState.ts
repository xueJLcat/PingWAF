import type { Tunnel } from '@/api/types'

export type TunnelState = 'active' | 'pending' | 'disabled'

/**
 * The state a tunnel row actually is in.
 *
 * Disabled wins over "never paired": a tunnel that was disabled before it was
 * ever paired has `status = disabled` (and usually `paired = false`), and the
 * row must say Disabled — otherwise the action button flips to Enable while
 * the badge still claims the tunnel is merely waiting for pairing.
 *
 * `paired` answers "is there a credential at all": a tunnel that was never
 * paired, or whose credential was revoked, is pending even when its status is
 * active.
 */
export function tunnelState(
  tunnel: Pick<Tunnel, 'status' | 'paired' | 'enabled'>,
): TunnelState {
  if (tunnel.status === 'disabled' || !tunnel.enabled) return 'disabled'
  if (!tunnel.paired) return 'pending'
  return 'active'
}
