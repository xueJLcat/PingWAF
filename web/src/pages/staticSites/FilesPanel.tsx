import { memo, useCallback, useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { staticApi, type Contents, type Entry, type Workspace } from '@/api/staticSites'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Textarea } from '@/components/ui/Textarea'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { ErrorState } from '@/components/ErrorState'
import { decodeText, encodeText, download, type TextFile } from './fileText'

type Task = 'file' | 'directory' | 'move' | 'upload' | 'replace' | 'delete'
const unavailable: Contents = { entries: [], changes: [], revision: -1 }
interface Edit {
  value: string
  original: TextFile
  revision: number
}
// ZIPs can omit directory entries. Index implicit parents once per listing so typing
// doesn't rebuild and sort the tree, or count every descendant of the open folder.
function fileTree(entries: Entry[]) {
  const byPath = new Map(entries.map((entry) => [entry.path, entry]))
  for (const entry of entries) {
    for (let i = entry.path.indexOf('/'); i !== -1; i = entry.path.indexOf('/', i + 1)) {
      const path = entry.path.slice(0, i)
      if (!byPath.has(path)) byPath.set(path, { path, kind: 'directory', size: 0 })
    }
  }
  const rows = [...byPath.values()].sort((a, b) => a.path.localeCompare(b.path))
  return { byPath, rows }
}

export function FilesPanel({
  base,
  contents = unavailable,
  workspace,
  onSaved,
  busy = false,
  onDirty,
}: {
  base: string
  contents?: Contents
  workspace?: Workspace
  onSaved?: (next: Workspace) => void
  busy?: boolean
  onDirty?: (dirty: boolean) => void
}) {
  const { t } = useTranslation()
  const msg = (key: string) => t('staticSites.' + key)
  const [path, setPath] = useState('')
  const [edit, setEdit] = useState<Edit>()
  const [operation, setOperation] = useState<{ task: Task; revision: number }>()
  const task = operation?.task
  const [name, setName] = useState('')
  const [file, setFile] = useState<File>()
  const [nested, setNested] = useState(false)
  const [discard, setDiscard] = useState<() => void>()
  const [message, setMessage] = useState('')
  const client = useQueryClient()
  const dirty = !!edit && edit.value !== edit.original.value
  const pendingInput = dirty || (!!task && (!!name || !!file || nested))
  const { byPath, rows } = useMemo(() => fileTree(contents.entries), [contents.entries])
  const row = byPath.get(path)
  const revision = workspace ? contents.revision : undefined
  const source = useQuery({
    queryKey: ['static-file', base, contents.revision, path],
    queryFn: async () => decodeText(await staticApi.read(base, path, revision)),
    enabled: row?.kind === 'file' && row.size <= 512 * 1024,
    retry: false,
  })
  const childCount = task === 'delete' ? rows.filter((e) => e.path.startsWith(path + '/')).length : 0
  const write = useMutation({
    mutationFn: (job: () => Promise<Workspace>) => job(),
    onSuccess: (next) => {
      setEdit(undefined)
      onDirty?.(false)
      setOperation(undefined)
      setFile(undefined)
      setMessage(msg('draftSaved'))
      onSaved?.(next)
    },
  })
  useEffect(() => {
    onDirty?.(pendingInput || write.isPending)
  }, [pendingInput, write.isPending, onDirty])
  const getFile = useMutation({ mutationFn: async () => download(await staticApi.read(base, path, revision), path) })
  function refreshWorkspace() {
    void client.invalidateQueries({ queryKey: ['workspace', workspace?.id] })
    void client.invalidateQueries({ queryKey: ['entries', base] })
  }
  const leave = useCallback((fn: () => void) => {
    if (pendingInput) setDiscard(() => fn)
    else fn()
  }, [pendingInput])
  const { reset: resetDownload } = getFile
  const { reset: resetWrite } = write
  const reset = useCallback(() => {
    setEdit(undefined)
    onDirty?.(false)
    setMessage('')
    setOperation(undefined)
    setFile(undefined)
    resetDownload()
    resetWrite()
  }, [onDirty, resetDownload, resetWrite])
  const select = useCallback((next: string) => {
    leave(() => {
      reset()
      setPath(next)
    })
  }, [leave, reset])
  function start(action: Task) {
    leave(() => {
      reset()
      setOperation({ task: action, revision: contents.revision })
      const directory = row?.kind === 'directory'
      setName(action === 'move' || action === 'replace' ? path : directory ? path + '/' : '')
      setNested(false)
    })
  }
  const locked = busy || write.isPending || (!!workspace && workspace.revision !== contents.revision)
  const staleTask = operation && operation.revision !== contents.revision
  const staleEdit = edit && edit.revision !== contents.revision
  function perform() {
    if (!workspace || locked || staleTask) return
    // Whitespace is significant in ZIP entries. Never redirect a replacement to a sibling.
    const target = task === 'replace' ? path : name
    switch (task) {
      case 'directory':
        write.mutate(() => staticApi.mkdir(workspace, target))
        break
      case 'move':
        write.mutate(async () => {
          const next = await staticApi.move(workspace, path, target)
          setPath(target)
          return next
        })
        break
      case 'delete':
        write.mutate(async () => {
          const next = await staticApi.remove(workspace, path, nested)
          setPath('')
          return next
        })
        break
      case 'file':
      case 'upload':
      case 'replace': {
        const mode = task === 'replace' ? 'replace' : 'create'
        const data = task === 'file' ? new Blob([]) : file
        if (!data) return
        write.mutate(async () => {
          const next = await staticApi.write(workspace, target, mode, data)
          setPath(target)
          return next
        })
        break
      }
    }
  }
  const original = edit?.original ?? source.data
  if (contents === unavailable && !edit && !task) return null
  return (
    <section aria-label={msg('files')} className="space-y-3">
      <ConfirmDialog
        open={!!discard}
        title={t('common.unsavedGuard.title')}
        description={t('common.unsavedGuard.description')}
        confirmLabel={t('common.unsavedGuard.leave')}
        cancelLabel={t('common.unsavedGuard.stay')}
        onClose={() => setDiscard(undefined)}
        onConfirm={() => {
          discard?.()
          setDiscard(undefined)
        }}
      />
      {workspace && contents !== unavailable && (
        <div className="flex flex-wrap gap-2">
          {!byPath.has('index.html') && (
            <Button
              disabled={locked}
              onClick={() =>
                leave(() => {
                  reset()
                  write.mutate(async () => {
                    const next = await staticApi.write(
                      workspace,
                      'index.html',
                      'create',
                      encodeText(
                        '<!doctype html>\n<html><head><meta charset="utf-8"><title></title></head><body></body></html>\n',
                      ),
                    )
                    setPath('index.html')
                    return next
                  })
                })
              }
            >
              {msg('addIndex')}
            </Button>
          )}
          {(['file', 'directory', 'upload'] as const).map((action) => (
            <Button key={action} disabled={locked} onClick={() => start(action)}>
              {msg(action === 'file' ? 'newFile' : action === 'directory' ? 'newFolder' : 'uploadFile')}
            </Button>
          ))}
        </div>
      )}
      <div className="grid min-w-0 gap-4 md:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)]">
        <div
          className="max-h-96 overflow-auto rounded-md border border-line p-2"
          aria-label={msg('fileList')}
        >
          {contents !== unavailable && rows.length === 0 && <p>{msg('emptyFiles')}</p>}
          <FileList rows={rows} path={path} select={select} locked={locked} />
        </div>
        <div className="min-w-0 space-y-3">
          {row || edit ? (
            <>
              <h3 className="whitespace-pre-wrap break-all font-mono">{path}</h3>
              {row?.kind === 'file' && <p className="text-xs">{source.data ? 'UTF-8' : msg('file')} · {row.size} B</p>}
              {row?.sha256 && <p className="break-all text-xs">SHA-256 · {row.sha256}</p>}
              {source.isFetching && !source.data && <p role="status">{t('common.loading')}</p>}
              {source.error && (
                <ErrorState error={source.error} variant="inline" onRetry={() => {
                  if (workspace) refreshWorkspace()
                  void source.refetch()
                }} />
              )}
              {staleEdit && workspace && (
                <section className="space-y-2 rounded border border-line p-2">
                  <h4>{msg('useLatest')}</h4>
                  {row?.kind === 'file' && source.data && (
                    <>
                      <Textarea mono rows={6} readOnly label={msg('remoteText')} value={source.data.value} />
                      <Button
                        disabled={locked || source.isFetching || source.isError}
                        onClick={() => {
                          if (source.data) {
                            write.reset()
                            setEdit({ ...edit, original: source.data, revision: contents.revision })
                          }
                        }}
                      >
                        {msg('confirmLatest')}
                      </Button>
                    </>
                  )}
                  {contents !== unavailable && (!row || row.kind !== 'file') && (
                    <p role="alert">{msg('fileGone')}</p>
                  )}
                  <Button onClick={() => download(encodeText(edit.value, edit.original), path)}>
                    {msg('downloadChanges')}
                  </Button>
                </section>
              )}
              {(row?.kind === 'file' || edit) && original && (
                <Textarea
                  mono
                  rows={12}
                  label={msg('fileText')}
                  value={edit?.value ?? original.value}
                  readOnly={!workspace || locked || !!task}
                  onChange={(e) => {
                    const value = e.target.value
                    setEdit(value === original.value && !staleEdit ? undefined : {
                      value,
                      original,
                      revision: edit?.revision ?? contents.revision,
                    })
                    onDirty?.(value !== original.value)
                  }}
                />
              )}
              {row?.kind === 'file' && (source.data === null || row.size > 512 * 1024) && (
                <p>{msg('binaryHint')}</p>
              )}
              <div className="flex flex-wrap gap-2">
                {workspace && dirty && edit && (
                  <Button
                    variant="primary"
                    disabled={locked || staleEdit}
                    onClick={() =>
                      write.mutate(() =>
                        staticApi.write(
                          { ...workspace, revision: edit.revision },
                          path,
                          'replace',
                          encodeText(edit.value, edit.original),
                        ),
                      )
                    }
                  >
                    {msg('saveFile')}
                  </Button>
                )}
                {row?.kind === 'file' && (
                  <Button disabled={getFile.isPending || locked} onClick={() => getFile.mutate()}>
                    {t('staticSites.downloadFile')}
                  </Button>
                )}
                {workspace && row && (
                  <>
                    <Button disabled={locked} onClick={() => start('move')}>
                      {msg('move')}
                    </Button>
                    {row?.kind === 'file' && (
                      <Button disabled={locked} onClick={() => start('replace')}>
                        {msg('replaceFile')}
                      </Button>
                    )}
                    <Button disabled={locked} variant="danger" onClick={() => start('delete')}>
                      {t('common.delete')}
                    </Button>
                  </>
                )}
              </div>
            </>
          ) : null}
          {task && (
            <form
              key={task}
              className="space-y-2 rounded border border-line p-3"
              onSubmit={(e) => {
                e.preventDefault()
                perform()
              }}
            >
              {staleTask && contents !== unavailable && <p role="alert">{msg('revisionChanged')}</p>}
              {task !== 'delete' && (
                <Input
                  autoFocus
                  disabled={locked || staleTask}
                  readOnly={task === 'replace'}
                  label={msg('path')}
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              )}
              {(task === 'upload' || task === 'replace') && (
                <Input
                  type="file"
                  disabled={locked || staleTask}
                  required
                  label={msg('chooseFile')}
                  onChange={(e) => {
                    const f = e.target.files?.[0]
                    setFile(f)
                    if (task !== 'upload') return
                    // Only replace an automatically suggested basename. Keep a custom target.
                    const prefix = name.slice(0, name.lastIndexOf('/') + 1)
                    if (name === prefix || (file && name === prefix + file.name)) setName(prefix + (f?.name ?? ''))
                  }}
                />
              )}
              {task === 'delete' && <p className="whitespace-pre-wrap break-all">{t('staticSites.deletePath', { path, count: childCount })}</p>}
              {task === 'delete' && childCount > 0 && (
                <label className="pw-touch-check flex items-center gap-2">
                  <input type="checkbox" disabled={locked || staleTask} checked={nested} onChange={(e) => setNested(e.target.checked)} />{' '}
                  {msg('recursive')}
                </label>
              )}
              <div className="flex gap-2">
                <Button
                  type="submit"
                  loading={write.isPending}
                  variant={task === 'delete' ? 'danger' : 'primary'}
                  disabled={
                    locked || staleTask ||
                    (task === 'delete' ? childCount > 0 && !nested : !name) ||
                    ((task === 'upload' || task === 'replace') && !file)
                  }
                >
                  {t('common.confirm')}
                </Button>
                <Button type="button" disabled={write.isPending} onClick={reset}>
                  {t('common.cancel')}
                </Button>
              </div>
            </form>
          )}
        </div>
      </div>
      {message && <p role="status">{message}</p>}
      {write.error && (
        <ErrorState
          variant="inline"
          error={write.error}
          onRetry={refreshWorkspace}
        />
      )}
      {getFile.error && <ErrorState variant="inline" error={getFile.error} onRetry={workspace ? refreshWorkspace : undefined} />}
    </section>
  )
}

const FileList = memo(function FileList({ rows, path, select, locked }: {
  rows: Entry[]
  path: string
  select: (path: string) => void
  locked: boolean
}) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  function hidden(name: string) {
    for (let i = name.indexOf('/'); i !== -1; i = name.indexOf('/', i + 1)) {
      if (collapsed.has(name.slice(0, i))) return true
    }
    return false
  }
  return (
    <ul>
      {rows
        .filter((entry) => !hidden(entry.path))
        .map((entry) => (
          <li
            key={entry.path}
            className="flex items-center"
            style={{ paddingInlineStart: Math.min(entry.path.split('/').length - 1, 6) * 12 }}
          >
            {entry.kind === 'directory' && (
              <button
                type="button"
                aria-label={entry.path}
                aria-expanded={!collapsed.has(entry.path)}
                onClick={() =>
                  setCollapsed((prev) => {
                    const next = new Set(prev)
                    if (next.has(entry.path)) next.delete(entry.path)
                    else next.add(entry.path)
                    return next
                  })
                }
                className="flex size-11 shrink-0 items-center justify-center rounded hover:bg-recessed md:size-8"
              >
                {collapsed.has(entry.path) ? '▸' : '▾'}
              </button>
            )}
            <button
              type="button"
              disabled={locked}
              aria-pressed={path === entry.path}
              className="block min-h-11 min-w-0 flex-1 whitespace-pre-wrap break-all rounded px-2 py-1.5 text-left text-sm hover:bg-recessed aria-pressed:bg-brand-soft md:min-h-8"
              onClick={() => select(entry.path)}
            >
              {entry.path}
              {entry.kind === 'directory' ? '/' : ' · ' + entry.size + ' B'}
            </button>
          </li>
        ))}
    </ul>
  )
})
