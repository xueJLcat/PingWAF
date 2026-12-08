import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/PageHeader'
import { UsersAdminCard } from '@/components/account/UsersAdminCard'

/**
 * Console authentication administration.
 *
 * Phase one exposes the existing dashboard accounts here. Console OIDC and
 * the login policy are deliberately not shown until their backend exists.
 */
export function AdminAuthPage() {
  const { t } = useTranslation()
  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.adminAuth.title')}
        description={t('pages.adminAuth.description')}
      />
      <div className="max-w-4xl">
        <UsersAdminCard />
      </div>
    </div>
  )
}

export default AdminAuthPage
