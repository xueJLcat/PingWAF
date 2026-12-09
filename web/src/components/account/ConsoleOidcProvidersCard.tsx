import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, PencilSimple, Plus, Trash } from '@phosphor-icons/react'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Switch } from '@/components/ui/Switch'
import { Select } from '@/components/ui/Select'
import { Badge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { EmptyState } from '@/components/ui/EmptyState'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { ErrorState } from '@/components/ErrorState'
import { useToast } from '@/components/ui/Toast'
import { consoleAuthApi } from '@/api/consoleAuth'
import type {
  ConsoleOidcProvider,
  ConsoleOidcProviderInput,
  ConsoleRoleMapping,
  ConsoleRoleMappingInput,
  UserRole,
} from '@/api/types'

const MASK = '***'

interface ProviderForm {
  name: string
  issuer: string
  client_id: string
  client_secret: string
  scopes: string
  enabled: boolean
  auto_provision: boolean
  allow_private_network: boolean
  allow_insecure_http: boolean
  clear_secret: boolean
}

const EMPTY_FORM: ProviderForm = {
  name: '',
  issuer: '',
  client_id: '',
  client_secret: '',
  scopes: 'openid email profile',
  enabled: true,
  auto_provision: false,
  allow_private_network: false,
  allow_insecure_http: false,
  clear_secret: false,
}

function formFrom(provider: ConsoleOidcProvider): ProviderForm {
  return {
    name: provider.name,
    issuer: provider.issuer,
    client_id: provider.client_id,
    client_secret: '',
    scopes: provider.scopes.join(' '),
    enabled: provider.enabled,
    auto_provision: provider.auto_provision,
    allow_private_network: provider.allow_private_network,
    allow_insecure_http: provider.allow_insecure_http,
    clear_secret: false,
  }
}

const EMPTY_MAPPING: ConsoleRoleMappingInput = {
  claim: 'groups',
  operator: 'contains',
  value: '',
  role: 'viewer',
  priority: 100,
  enabled: true,
}

export function ConsoleOidcProvidersCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<ConsoleOidcProvider | null>(null)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState<ProviderForm>(EMPTY_FORM)
  const [confirming, setConfirming] = useState<ConsoleOidcProvider | null>(null)
  const [mapping, setMapping] = useState<ConsoleRoleMappingInput>(EMPTY_MAPPING)
  const [editingMapping, setEditingMapping] = useState<ConsoleRoleMapping | null>(null)

  const list = useQuery({
    queryKey: ['console-auth', 'providers'],
    queryFn: consoleAuthApi.providers,
    retry: false,
  })
  const mappings = useQuery({
    queryKey: ['console-auth', 'mappings', editing?.id],
    queryFn: () => consoleAuthApi.roleMappings(editing!.id),
    enabled: Boolean(editing),
  })

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['console-auth'] })
    void queryClient.invalidateQueries({ queryKey: ['auth', 'status'] })
  }

  const save = useMutation({
    mutationFn: async () => {
      const scopes = form.scopes
        .split(/[\s,]+/)
        .map((value) => value.trim())
        .filter(Boolean)
      const secret = form.clear_secret
        ? ''
        : form.client_secret.trim() === ''
          ? undefined
          : form.client_secret.trim()
      const body: ConsoleOidcProviderInput = {
        name: form.name.trim(),
        issuer: form.issuer.trim(),
        client_id: form.client_id.trim(),
        scopes,
        enabled: form.enabled,
        auto_provision: form.auto_provision,
        allow_private_network: form.allow_private_network,
        allow_insecure_http: form.allow_insecure_http,
      }
      if (secret !== undefined) body.client_secret = secret
      if (editing) return consoleAuthApi.updateProvider(editing.id, body)
      return consoleAuthApi.createProvider(body)
    },
    onSuccess: () => {
      toast.success(
        editing
          ? t('pages.consoleAuth.providerSaved')
          : t('pages.consoleAuth.providerCreated'),
      )
      setEditing(null)
      setCreating(false)
      invalidate()
    },
    onError: (error: unknown) =>
      toast.error(error instanceof Error ? error.message : String(error)),
  })

  const remove = useMutation({
    mutationFn: (provider: ConsoleOidcProvider) =>
      consoleAuthApi.deleteProvider(provider.id),
    onSuccess: () => {
      toast.success(t('pages.consoleAuth.providerDeleted'))
      setConfirming(null)
      invalidate()
    },
    onError: (error: unknown) =>
      toast.error(error instanceof Error ? error.message : String(error)),
  })

  const saveMapping = useMutation({
    mutationFn: () =>
      editingMapping
        ? consoleAuthApi.updateRoleMapping(
            editing!.id,
            editingMapping.id,
            mapping,
          )
        : consoleAuthApi.createRoleMapping(editing!.id, mapping),
    onSuccess: () => {
      toast.success(t('pages.consoleAuth.mappingSaved'))
      setMapping(EMPTY_MAPPING)
      setEditingMapping(null)
      void mappings.refetch()
      invalidate()
    },
    onError: (error: unknown) =>
      toast.error(error instanceof Error ? error.message : String(error)),
  })

  const deleteMapping = useMutation({
    mutationFn: (row: ConsoleRoleMapping) =>
      consoleAuthApi.deleteRoleMapping(editing!.id, row.id),
    onSuccess: () => {
      toast.success(t('pages.consoleAuth.mappingDeleted'))
      setEditingMapping(null)
      void mappings.refetch()
      invalidate()
    },
    onError: (error: unknown) =>
      toast.error(error instanceof Error ? error.message : String(error)),
  })

  const openCreate = () => {
    setForm(EMPTY_FORM)
    setMapping(EMPTY_MAPPING)
    setEditingMapping(null)
    setEditing(null)
    setCreating(true)
  }
  const openEdit = (provider: ConsoleOidcProvider) => {
    setForm(formFrom(provider))
    setMapping(EMPTY_MAPPING)
    setEditingMapping(null)
    setCreating(false)
    setEditing(provider)
  }
  const close = () => {
    setCreating(false)
    setEditing(null)
    setEditingMapping(null)
    setMapping(EMPTY_MAPPING)
  }
  const open = creating || editing !== null
  const required =
    form.name.trim() === '' || form.issuer.trim() === '' || form.client_id.trim() === ''

  return (
    <Card>
      <CardHeader
        title={t('pages.consoleAuth.providersTitle')}
        description={t('pages.consoleAuth.providersHint')}
        action={
          canWrite ? (
            <Button
              size="sm"
              variant="secondary"
              icon={<Plus weight="bold" className="h-4 w-4" />}
              onClick={openCreate}
            >
              {t('pages.consoleAuth.addProvider')}
            </Button>
          ) : undefined
        }
      />
      <CardBody>
        {list.isLoading ? (
          <SkeletonRows rows={3} columns={3} />
        ) : list.isError ? (
          <ErrorState
            error={list.error}
            onRetry={() => void list.refetch()}
            retrying={list.isFetching}
          />
        ) : (list.data?.length ?? 0) === 0 ? (
          <EmptyState
            title={t('pages.consoleAuth.noProviders')}
            description={t('pages.consoleAuth.noProvidersHint')}
          />
        ) : (
          <ul className="flex flex-col">
            {list.data!.map((provider) => (
              <li
                key={provider.id}
                className="flex flex-wrap items-center justify-between gap-3 border-b border-line py-3 last:border-b-0"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-fg-strong">
                      {provider.name}
                    </span>
                    <Badge tone={provider.enabled ? 'success' : 'neutral'}>
                      {provider.enabled ? t('common.enabled') : t('common.disabled')}
                    </Badge>
                    {provider.auto_provision && (
                      <Badge tone="warning">{t('pages.consoleAuth.autoProvision')}</Badge>
                    )}
                  </div>
                  <div className="mt-0.5 truncate text-xs text-fg-subtle">
                    {provider.issuer}
                  </div>
                </div>
                {canWrite && (
                  <div className="flex items-center gap-2">
                    <Button size="sm" variant="ghost" onClick={() => openEdit(provider)}>
                      {t('common.edit')}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setConfirming(provider)}
                    >
                      {t('common.delete')}
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </CardBody>

      <Dialog
        open={open}
        onClose={close}
        title={
          editing
            ? t('pages.consoleAuth.editProvider')
            : t('pages.consoleAuth.addProvider')
        }
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={save.isPending}
              disabled={required}
              onClick={() => save.mutate()}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Input
            label={t('pages.consoleAuth.name')}
            value={form.name}
            onChange={(event) => setForm({ ...form, name: event.target.value })}
          />
          <Input
            label={t('pages.consoleAuth.issuer')}
            value={form.issuer}
            placeholder="https://idp.example.com"
            onChange={(event) => setForm({ ...form, issuer: event.target.value })}
          />
          <Input
            label={t('pages.consoleAuth.clientId')}
            value={form.client_id}
            onChange={(event) => setForm({ ...form, client_id: event.target.value })}
          />
          <Input
            label={t('pages.consoleAuth.secret')}
            type="password"
            value={form.client_secret}
            placeholder={editing?.client_secret === MASK ? MASK : undefined}
            hint={editing?.client_secret === MASK ? t('pages.consoleAuth.secretStored') : undefined}
            onChange={(event) =>
              setForm({ ...form, client_secret: event.target.value, clear_secret: false })
            }
          />
          {editing?.client_secret === MASK && (
            <Switch
              checked={form.clear_secret}
              onCheckedChange={(value) => setForm({ ...form, clear_secret: value })}
              label={t('pages.consoleAuth.secret')}
              description={t('pages.consoleAuth.secretStored')}
            />
          )}
          <Input
            label={t('pages.consoleAuth.scopes')}
            value={form.scopes}
            onChange={(event) => setForm({ ...form, scopes: event.target.value })}
          />
          {editing?.callback_url && (
            <div className="rounded-md border border-line bg-recessed p-3 text-xs">
              <div className="text-fg-subtle">{t('pages.consoleAuth.callback')}</div>
              <div className="mt-1 flex items-center gap-2">
                <code className="min-w-0 flex-1 break-all text-fg">{editing.callback_url}</code>
                <Button
                  size="sm"
                  variant="ghost"
                  icon={<Copy className="h-4 w-4" />}
                  onClick={() => void navigator.clipboard?.writeText(editing.callback_url ?? '')}
                >
                  {t('common.copy')}
                </Button>
              </div>
            </div>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <Switch
              checked={form.enabled}
              onCheckedChange={(value) => setForm({ ...form, enabled: value })}
              label={t('pages.consoleAuth.enabled')}
            />
            <Switch
              checked={form.auto_provision}
              onCheckedChange={(value) => setForm({ ...form, auto_provision: value })}
              disabled={creating}
              label={t('pages.consoleAuth.autoProvision')}
              description={
                creating
                  ? t('pages.consoleAuth.autoProvisionCreateHint')
                  : t('pages.consoleAuth.autoProvisionHint')
              }
            />
            <Switch
              checked={form.allow_private_network}
              onCheckedChange={(value) =>
                setForm({
                  ...form,
                  allow_private_network: value,
                  allow_insecure_http: value ? form.allow_insecure_http : false,
                })
              }
              label={t('pages.consoleAuth.allowPrivate')}
              description={t('pages.consoleAuth.allowPrivateHint')}
            />
            <Switch
              checked={form.allow_insecure_http}
              onCheckedChange={(value) =>
                setForm({ ...form, allow_insecure_http: value })
              }
              disabled={!form.allow_private_network}
              label={t('pages.consoleAuth.allowInsecure')}
              description={t('pages.consoleAuth.allowInsecureHint')}
            />
          </div>

          {editing && (
            <div className="border-t border-line pt-4">
              <div className="flex items-center justify-between gap-3">
                <h3 className="text-sm font-semibold text-fg-strong">
                  {t('pages.consoleAuth.roleMappings')}
                </h3>
                <Badge tone="neutral">{mappings.data?.length ?? 0}</Badge>
              </div>
              {mappings.isLoading ? (
                <SkeletonRows rows={2} columns={4} />
              ) : (mappings.data?.length ?? 0) === 0 ? (
                <p className="mt-2 text-xs text-fg-subtle">
                  {t('pages.consoleAuth.noMappingsHint')}
                </p>
              ) : (
                <ul className="mt-2 flex flex-col gap-1">
                  {mappings.data!.map((row) => (
                    <li
                      key={row.id}
                      className="flex items-center justify-between gap-2 rounded-md border border-line px-2 py-1.5 text-xs"
                    >
                      <span className="min-w-0 truncate">
                        {row.claim} {row.operator} {row.value || '—'} → {row.role} (p{row.priority})
                      </span>
                      <div className="flex items-center gap-1">
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={t('common.edit')}
                          icon={<PencilSimple className="h-4 w-4" />}
                          onClick={() => {
                            setEditingMapping(row)
                            setMapping({
                              claim: row.claim,
                              operator: row.operator,
                              value: row.value,
                              role: row.role,
                              priority: row.priority,
                              enabled: row.enabled,
                            })
                          }}
                        />
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={t('common.delete')}
                          icon={<Trash className="h-4 w-4" />}
                          onClick={() => deleteMapping.mutate(row)}
                        />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              <div className="mt-3 flex flex-wrap items-start justify-between gap-2">
                <p className="max-w-xl text-xs text-fg-subtle">
                  {t('pages.consoleAuth.mappingHint')}
                </p>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    setMapping({
                      ...EMPTY_MAPPING,
                      claim: 'email',
                      operator: 'eq',
                    })
                  }
                >
                  {t('pages.consoleAuth.useEmailMapping')}
                </Button>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                <Input
                  label={t('pages.consoleAuth.claim')}
                  value={mapping.claim}
                  onChange={(event) => setMapping({ ...mapping, claim: event.target.value })}
                />
                <Select
                  label={t('pages.consoleAuth.operator')}
                  value={mapping.operator}
                  onChange={(event) =>
                    setMapping({
                      ...mapping,
                      operator: event.target.value as ConsoleRoleMappingInput['operator'],
                    })
                  }
                  options={[
                    { value: 'contains', label: 'contains' },
                    { value: 'eq', label: 'eq' },
                    { value: 'in', label: 'in' },
                    { value: 'exists', label: 'exists' },
                  ]}
                />
                <Input
                  label={t('pages.consoleAuth.value')}
                  value={mapping.value}
                  disabled={mapping.operator === 'exists'}
                  onChange={(event) => setMapping({ ...mapping, value: event.target.value })}
                />
                <Select
                  label={t('pages.consoleAuth.role')}
                  value={mapping.role}
                  onChange={(event) =>
                    setMapping({ ...mapping, role: event.target.value as UserRole })
                  }
                  options={[
                    { value: 'viewer', label: 'viewer' },
                    { value: 'auditor', label: 'auditor' },
                    { value: 'admin', label: 'admin' },
                  ]}
                />
                <Input
                  label={t('pages.consoleAuth.priority')}
                  type="number"
                  value={String(mapping.priority)}
                  onChange={(event) =>
                    setMapping({ ...mapping, priority: Number(event.target.value) || 100 })
                  }
                />
                <div className="flex items-end">
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Plus className="h-4 w-4" />}
                    loading={saveMapping.isPending}
                    onClick={() => saveMapping.mutate()}
                  >
                    {editingMapping
                      ? t('common.save')
                      : t('pages.consoleAuth.addMapping')}
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>
      </Dialog>

      <ConfirmDialog
        open={confirming !== null}
        title={t('pages.consoleAuth.deleteProvider')}
        description={t('pages.consoleAuth.deleteProviderConfirm')}
        confirmLabel={t('common.delete')}
        tone="danger"
        loading={remove.isPending}
        onClose={() => setConfirming(null)}
        onConfirm={() => confirming && remove.mutate(confirming)}
      />
    </Card>
  )
}
