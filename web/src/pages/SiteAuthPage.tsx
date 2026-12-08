import { useEffect, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router-dom'
import { PageHeader } from '@/components/PageHeader'
import { QuickNav } from '@/components/ui/QuickNav'
import { OidcProvidersCard } from '@/components/account/OidcProvidersCard'
import { VisitorsCard } from '@/components/account/VisitorsCard'
import { useCanWrite } from '@/hooks'

const SECTIONS = [
  { id: 'oidc-providers', labelKey: 'pages.account.oidcProviders' },
  { id: 'visitors', labelKey: 'pages.account.visitors' },
] as const

/**
 * Site authentication administration: the deployment-wide identity providers
 * sites can select, and the visitor accounts they can admit.
 *
 * Per-site decisions (which provider, which paths, who may enter) stay on the
 * site's access-control tab; this page only owns the shared inventory.
 */
export function SiteAuthPage() {
  const { t } = useTranslation()
  const location = useLocation()
  const canWrite = useCanWrite()
  useEffect(() => {
    const id = location.hash.slice(1)
    if (!id) return
    requestAnimationFrame(() => {
      document.getElementById(id)?.scrollIntoView({ block: 'start' })
    })
  }, [location.hash])

  const navItems = useMemo(
    () => SECTIONS.map(({ id, labelKey }) => ({ id, label: t(labelKey) })),
    [t],
  )

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.siteAuth.title')}
        description={t('pages.siteAuth.description')}
      />
      <div className="flex max-w-6xl items-start gap-8">
        <QuickNav ariaLabel={t('pages.siteAuth.quickNav')} items={navItems} />
        <div className="flex min-w-0 max-w-4xl flex-1 flex-col gap-4">
          <section id="oidc-providers" className="scroll-mt-6">
            <OidcProvidersCard canWrite={canWrite} />
          </section>
          <section id="visitors" className="scroll-mt-6">
            <VisitorsCard canWrite={canWrite} />
          </section>
        </div>
      </div>
    </div>
  )
}

export default SiteAuthPage
