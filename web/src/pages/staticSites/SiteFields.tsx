import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { ErrorState } from '@/components/ErrorState'
import { SiteIngressFields } from '@/pages/sites/SiteIngressFields'
import { ingressPortError } from '@/pages/sites/ingressForm'
import { useIngress, type SiteForm } from './siteForm'
import { sslApi } from '@/api/ssl'

export function SiteFields({
  form,
  change,
  siteId,
  archive = true,
}: {
  form: SiteForm
  change: (value: SiteForm) => void
  siteId?: string
  archive?: boolean
}) {
  const { t } = useTranslation()
  const options = useIngress(siteId)
  const tls = [form.ingress.listener, ...(form.ingress.additional ?? [])].some((value) =>
    value.startsWith('https:'),
  )
  const certificates = useQuery({
    queryKey: ['certificates', 'site-creation'],
    queryFn: () => sslApi.inventory(),
    enabled: !siteId && tls,
  })
  const error = ingressPortError(
    form.ingress,
    options.data?.admin_port,
    options.data?.port_protocols,
    options.data?.reserved_ports,
  )
  return (
    <div className="space-y-3">
      <Input
        required
        label={t('staticSites.name')}
        value={form.name}
        maxLength={100}
        onChange={(e) => change({ ...form, name: e.target.value })}
      />
      <Input
        required
        label={t('staticSites.domain')}
        value={form.domain}
        onChange={(e) => change({ ...form, domain: e.target.value })}
      />
      <Input
        label={t('staticSites.aliases')}
        value={form.aliases.replace(/\n/g, ', ')}
        onChange={(e) => change({ ...form, aliases: e.target.value })}
      />
      <SiteIngressFields
        terminal
        archive={archive}
        canPause={!siteId}
        value={form.ingress}
        onChange={(ingress) => change({ ...form, ingress })}
        inventory={options.data}
        loadError={options.isError}
      />
      {error && <p role="alert">{t(error)}</p>}
      {options.error && (
        <ErrorState error={options.error} variant="inline" onRetry={() => void options.refetch()} />
      )}
      {tls && !siteId && (
        <Select
          label={t('pages.sites.ingressCertificate')}
          value={form.certificate}
          onChange={(e) => change({ ...form, certificate: e.target.value })}
        >
          <option value="">{t('pages.sites.ingressCertificateLater')}</option>
          {certificates.data?.items
            .filter((c) => c.has_certificate && c.has_private_key)
            .map((c) => (
              <option value={c.id} key={c.id}>
                {c.domain}
              </option>
            ))}
        </Select>
      )}
      {certificates.error && <ErrorState variant="inline" error={certificates.error} />}
      {tls && siteId && (
        <Link className="text-link underline" to={'/sites/' + siteId + '/ssl'}>
          {t('nav.ssl')}
        </Link>
      )}
    </div>
  )
}
