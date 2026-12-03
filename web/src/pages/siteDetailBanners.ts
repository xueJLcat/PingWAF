/**
 * Persistent warnings the site-detail layout shows above the tab bar.
 *
 * The TLS warning exists because a new site is created with HTTPS on and a
 * control-plane-generated self-signed leaf (the data plane has to be able to
 * complete a handshake), and nothing on the page the operator lands on after
 * creation said so. The only hint used to live on the SSL tab, so a site that
 * was never configured for ACME or a real certificate looked healthy until the
 * operator opened `https://<domain>` and the browser rejected the certificate.
 *
 * The flag is `serving_self_signed`, not `self_signed`: a site that switched
 * to ACME keeps serving the generated leaf as the fallback until the order
 * completes (issue #132), and during that window the browser still warns. Kept
 * pure so the four states are unit-testable without a DOM.
 */
export interface TlsWarningState {
  /** Whether the site serves HTTPS at all; plain-HTTP sites have no cert to warn about. */
  https_enabled?: boolean | null
  /** Whether the certificate the edge presents is the generated self-signed leaf. */
  serving_self_signed?: boolean | null
}

/** True when browsers will reject the certificate the edge presents. */
export function shouldWarnSelfSigned(
  ssl: TlsWarningState | null | undefined,
): boolean {
  return Boolean(ssl?.https_enabled && ssl?.serving_self_signed)
}