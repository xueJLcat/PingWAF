import { useEffect, useState } from 'react'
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
interface Edit {
  value: string
  original: TextFile
  revision: number
}
export function FilesPanel({
  base,
  contents,
  workspace,
  onSaved,
  busy = false,
  onDirty,
}: {
  base: string
  contents: Contents
  workspace?: Workspace
  onSaved?: (next: Workspace) => void
  busy?: boolean
  onDirty?: (dirty: boolean) => void
}) {
  const { t } = useTranslation()
  const msg = (key: string) => t('staticSites.' + key)
  const [path, setPath] = useState('')
  const [edit, setEdit] = useState<Edit>()
  const [task, setTask] = useState<Task>()
  const [name, setName] = useState('')
  const [file, setFile] = useState<File>()
  const [nested, setNested] = useState(false)
  const [discard, setDiscard] = useState<() => void>()
  const [message, setMessage] = useState('')
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const client = useQueryClient()
  const dirty = !!edit && edit.value !== edit.original.value
  const pendingInput = dirty || (!!task && (!!name || !!file || nested))
  useEffect(() => {
    onDirty?.(pendingInput)
  }, [pendingInput, onDirty])
  const byPath = new Map(contents.entries.map((entry) => [entry.path, entry]))
  const row = byPath.get(path)
  const source = useQuery({
    queryKey: ['static-file', base, contents.revision, path],
    queryFn: async () => decodeText(await staticApi.read(base, path)),
    enabled: row?.kind === 'file' && row.size <= 512 * 1024,
    retry: false,
  })
  const parents = new Set<string>()
  for (const entry of contents.entries) {
    const parts = entry.path.split('/')
    for (let i = 1; i < parts.length; i++) parents.add(parts.slice(0, i).join('/'))
  }
  const rows: Entry[] = [
    ...contents.entries,
    ...[...parents]
      .filter((dir) => !byPath.has(dir))
      .map((dir) => ({ path: dir, kind: 'directory' as const, size: 0 })),
  ]
  rows.sort((a, b) => a.path.localeCompare(b.path))
  const childCount = rows.filter((e) => e.path.startsWith(path + '/')).length
  const write = useMutation({
    mutationFn: (job: () => Promise<Workspace>) => job(),
    onSuccess: (next) => {
      setEdit(undefined)
      onDirty?.(false)
      setTask(undefined)
      setFile(undefined)
      setMessage(msg('draftSaved'))
      onSaved?.(next)
    },
  })
  const getFile = useMutation({ mutationFn: async () => download(await staticApi.read(base, path), path) })
  function leave(fn: () => void) {
    if (pendingInput) setDiscard(() => fn)
    else fn()
  }
  function reset() {
    setEdit(undefined)
    onDirty?.(false)
    setMessage('')
    setTask(undefined)
    write.reset()
  }
  function select(next: string) {
    leave(() => {
      reset()
      setPath(next)
    })
  }
  function start(action: Task) {
    leave(() => {
      reset()
      setTask(action)
      setName(action === 'move' ? path : row?.kind === 'directory' ? path + '/' : '')
      setFile(undefined)
      setNested(false)
    })
  }
  const locked = busy || write.isPending
  function perform() {
    if (!workspace || locked) return
    const target = name.trim()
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
        write.mutate(async () => {
          const next = await staticApi.write(workspace, target, mode, file ?? new Blob([]))
          setPath(target)
          return next
        })
        break
      }
    }
  }
  const original = edit?.original ?? source.data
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
      {workspace && (
        <div className="flex flex-wrap gap-2">
          {!contents.entries.some((e) => e.path === 'index.html') && (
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
          {rows.length === 0 && <p>{msg('emptyFiles')}</p>}
          <ul>
            {rows
              .filter((entry) => ![...collapsed].some((dir) => entry.path.startsWith(dir + '/')))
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
                      className="p-1"
                    >
                      {collapsed.has(entry.path) ? '▸' : '▾'}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={locked}
                    aria-pressed={path === entry.path}
                    className="block w-full break-all rounded px-2 py-1.5 text-left text-sm aria-pressed:bg-brand-soft"
                    onClick={() => select(entry.path)}
                  >
                    {entry.path}
                    {entry.kind === 'directory' ? '/' : ' · ' + entry.size + ' B'}
                  </button>
                </li>
              ))}
          </ul>
        </div>
        <div className="min-w-0 space-y-3">
          {row || parents.has(path) ? (
            <>
              <h3 className="break-all font-mono">{path}</h3>
              {row?.kind === 'file' && <p className="text-xs">{source.data ? 'UTF-8' : msg('file')} · {row.size} B</p>}
              {row?.sha256 && <p className="break-all text-xs">SHA-256 · {row.sha256}</p>}
              {source.isFetching && !source.data && <p role="status">{t('common.loading')}</p>}
              {source.error && (
                <ErrorState error={source.error} variant="inline" onRetry={() => void source.refetch()} />
              )}
              {edit && workspace && contents.revision !== edit.revision && (
                <section className="space-y-2 rounded border border-line p-2">
                  <h4>{msg('useLatest')}</h4>
                  {source.data && (
                    <>
                      <Textarea mono rows={6} readOnly label={msg('remoteText')} value={source.data.value} />
                      <Button
                        onClick={() => {
                          if (source.data)
                            setEdit({ ...edit, original: source.data, revision: contents.revision })
                        }}
                      >
                        {msg('confirmLatest')}
                      </Button>
                    </>
                  )}
                </section>
              )}
              {row?.kind === 'file' && original && (
                <Textarea
                  mono
                  rows={12}
                  label={msg('fileText')}
                  value={edit?.value ?? original.value}
                  readOnly={!workspace || locked || !!task}
                  onChange={(e) => {
                    const value = e.target.value
                    setEdit((prev) => ({
                      value,
                      original: prev?.original ?? original,
                      revision: prev?.revision ?? contents.revision,
                    }))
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
                    disabled={locked}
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
                  <Button disabled={getFile.isPending} onClick={() => getFile.mutate()}>
                    {t('staticSites.downloadFile')}
                  </Button>
                )}
                {workspace && (
                  <>
                    <Button disabled={locked} onClick={() => start('move')}>
                      {msg('move')}
                    </Button>
                    {row?.kind === 'file' && (
                      <Button
                        disabled={locked}
                        onClick={() =>
                          leave(() => {
                            reset()
                            setTask('replace')
                            setName(path)
                            setFile(undefined)
                          })
                        }
                      >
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
              className="space-y-2 rounded border border-line p-3"
              onSubmit={(e) => {
                e.preventDefault()
                perform()
              }}
            >
              {task !== 'delete' && (
                <Input
                  autoFocus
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
                  required
                  label={msg('chooseFile')}
                  onChange={(e) => {
                    const f = e.target.files?.[0]
                    setFile(f)
                    if (f && (!name || name.endsWith('/'))) setName(name + f.name)
                  }}
                />
              )}
              {task === 'delete' && <p>{t('staticSites.deletePath', { path, count: childCount })}</p>}
              {task === 'delete' && childCount > 0 && (
                <label>
                  <input type="checkbox" checked={nested} onChange={(e) => setNested(e.target.checked)} />{' '}
                  {msg('recursive')}
                </label>
              )}
              <div className="flex gap-2">
                <Button
                  type="submit"
                  variant={task === 'delete' ? 'danger' : 'primary'}
                  disabled={
                    locked ||
                    (task === 'delete' ? childCount > 0 && !nested : !name.trim()) ||
                    ((task === 'upload' || task === 'replace') && !file)
                  }
                >
                  {t('common.confirm')}
                </Button>
                <Button type="button" disabled={locked} onClick={() => setTask(undefined)}>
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
          onRetry={() => {
            void client.invalidateQueries({ queryKey: ['workspace', workspace?.id] })
            void client.invalidateQueries({ queryKey: ['entries', base] })
          }}
        />
      )}
      {getFile.error && <ErrorState variant="inline" error={getFile.error} />}
    </section>
  )
}
