import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { IngressOptions } from '@/api/sites'
import { changeIngressRows, claimedProtocol, ingressRowErrors, ingressRows, type IngressDraft } from './ingressForm'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Plus, Trash } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { Link } from 'react-router-dom'
import { useAuthStore } from '@/stores/authStore'

interface Props {
  value: IngressDraft
  onChange: (value: IngressDraft) => void
  inventory?: IngressOptions
  loadError: boolean
  clone?: boolean
  autoAssign?: boolean
  canPause: boolean
  archive?: boolean
  terminal?: boolean
}

export function SiteIngressFields({ value, onChange, inventory, loadError, clone, canPause, terminal = false, archive, autoAssign }: Props) {
  const { t } = useTranslation()
  const admin = useAuthStore(s => s.user?.role === 'admin')
  const id = useId()
  const rows = ingressRows(value)
  const errors = ingressRowErrors(value, inventory?.admin_port, inventory?.port_protocols, inventory?.reserved_ports, terminal)
  const supports = (node: NonNullable<Props['inventory']>['agents'][number]) => (!terminal || node.supports_site_handlers) && (!archive || node.supports_site_archives)
  const candidates = (rows: string[]) => (inventory?.agents ?? []).filter(agent => {
    if (!supports(agent)) return false
    const newPorts = new Set<number>()
    for (const listener of rows) {
      const [scheme, rawPort] = listener.split(':')
      const port = Number(rawPort)
      if (!port || port === inventory?.admin_port || inventory?.reserved_ports?.includes(port) || agent.unavailable_ports?.includes(port)) return false
      const bound = agent.listeners.find(([number]) => number === port)
      if (bound && bound[1] !== scheme) return false
      if (!bound) newPorts.add(port)
    }
    return newPorts.size === 0 || (agent.dynamic_bind && newPorts.size <= (agent.available_slots ?? 0))
  })
  const selected = value.agents ?? inventory?.assigned_agent_ids ?? []
  const eligible = candidates(rows)
  function changeRows(next: string[]) {
    const draft = changeIngressRows(value, next, terminal)
    if (autoAssign && draft.listener && draft.agents === null && !selected.length) {
      const agents = candidates(next)
      if (agents.length === 1 && !agents[0].automatic) return onChange({ ...draft, agents: [agents[0].id] })
    }
    onChange(draft)
  }
  const unavailable = selected.filter(id => !eligible.some(agent => agent.id === id))
  const toggle = (id: string) => onChange({
    ...value, agents: selected.includes(id) ? selected.filter(item => item !== id) : [...selected, id],
  })

  return <div className="space-y-2">
    {rows.map((row, index) => {
      const [scheme, port] = row.split(':')
      const claimed = claimedProtocol(port, inventory?.port_protocols)
      const error = errors[index]
      const hintId = `${id}-port-${index}`
      const edit = (entry: string) => changeRows(rows.map((old, i) => i === index ? entry : old))
      return <div key={index} role="group" aria-label={t('pages.sites.ingressRow', { number: index + 1 })}><div className="flex items-end gap-2">
        <Input containerClassName="min-w-0 flex-1" label={t('pages.sites.ingressPort')} type="number" min={1} max={65535} inputMode="numeric" value={port}
          aria-invalid={!!error || undefined} aria-describedby={error || claimed ? hintId : undefined}
          className={error ? 'border-danger' : undefined}
          disabled={!inventory?.writes_enabled} onChange={event => edit(`${scheme}:${event.target.value}`)} required />
        <Select label={t('pages.sites.ingressLabel')} value={scheme}
          aria-invalid={error === 'pages.sites.protocolConflict' || undefined} aria-describedby={error || claimed ? hintId : undefined}
          disabled={!inventory?.writes_enabled} onChange={event => edit(`${event.target.value}:${port}`)}>
          <option value="http" disabled={claimed === 'https'}>HTTP</option><option value="https" disabled={claimed === 'http'}>HTTPS</option>
        </Select>
        <Button size="icon" variant="ghost" className="pw-touch-target" disabled={rows.length === 1 || !inventory?.writes_enabled}
          aria-label={t('common.delete')} onClick={() => changeRows(rows.filter((_, i) => i !== index))}><Trash /></Button>
      </div>
        {(error || claimed) && <p id={hintId} role={error ? 'alert' : undefined} className={error ? 'mt-1 text-xs text-fg-danger' : 'mt-1 text-xs text-fg-subtle'}>
          {claimed && (!error || error === 'pages.sites.protocolConflict')
            ? t('pages.sites.portProtocolTaken', { port, protocol: claimed.toUpperCase() })
            : error && t(error)}
        </p>}
      </div>
    })}
    <div className="flex flex-wrap gap-2">
      <Button variant="secondary" icon={<Plus />} disabled={!inventory?.writes_enabled || rows.length >= 32}
        onClick={() => changeRows([...rows, 'http:'])}>{t('pages.sites.ingressAddPort')}</Button>
      {!terminal && value.listener && <Button variant="ghost" disabled={!inventory?.writes_enabled}
        onClick={() => changeRows(['http:80', 'https:443'])}>{t('pages.sites.restoreStandardPair')}</Button>}
    </div>
    {loadError && <p role="alert">{t('pages.sites.ingressLoadError')}</p>}
    {inventory && !inventory.writes_enabled && <p role="status">{t('pages.sites.ingressGated')}</p>}
    {value.listener && rows.some(row => row.startsWith('http:')) && <p className="text-xs text-fg-subtle">{t('pages.sites.ingressHsts')}</p>}
    {value.listener && !clone && <fieldset className="space-y-1.5 text-sm">
      <legend className="mb-1 text-fg-subtle">{t('pages.sites.ingressAgents')}</legend>
      {terminal && inventory?.agents.filter(agent => !supports(agent)).map(agent =>
        <p key={agent.id} className="text-xs text-fg-subtle">{agent.name} · {t('pages.sites.handlerUpgrade')}</p>)}
      {eligible.map(agent => <label key={agent.id} className="pw-touch-check flex items-center gap-2">
        <input type="checkbox" disabled={agent.automatic} checked={agent.automatic || selected.includes(agent.id)} onChange={() => toggle(agent.id)} />{agent.name}{eligible.some(other => other.id !== agent.id && other.name === agent.name) && ' · ' + agent.id}{agent.automatic && " · " + t("pages.agents.siteScopeAll")}
      </label>)}
      {unavailable.map(id => <label key={id} className="pw-touch-check flex items-center gap-2 break-all">
        <input type="checkbox" checked onChange={() => toggle(id)} />{inventory?.agents.find(node => node.id === id)?.name ?? id} · {t('pages.sites.ingressUnavailable')}
      </label>)}
      {admin && [...new Set([...selected, ...eligible.filter(agent => agent.automatic).map(agent => agent.id)])].map(id => <Link key={id} to={'/agents?listeners=' + encodeURIComponent(id)} target="_blank" rel="noopener noreferrer"
        className="block break-all text-sm underline">{inventory?.agents.find(a => a.id === id)?.name ?? id} · {t('pages.sites.manageListeners')}</Link>)}
    </fieldset>}
    {canPause && !clone && <label className="pw-touch-check flex items-center gap-2">
      <input type="checkbox" checked={value.paused} onChange={event => onChange({ ...value, paused: event.target.checked })} />
      {t('pages.sites.ingressStage')}
    </label>}
  </div>
}
