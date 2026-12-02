export interface TextFile {
  value: string
  bom: boolean
  eol: string
}
export async function decodeText(blob: Blob): Promise<TextFile | null> {
  if (blob.size > 512 * 1024) return null
  const bytes = new Uint8Array(await blob.arrayBuffer())
  try {
    const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    if (bytes.some((byte) => byte < 32 && byte !== 9 && byte !== 10 && byte !== 13)) return null
    const endings = new Set(raw.match(/\r\n|\r|\n/g))
    if (endings.size > 1) return null
    const bom = raw.startsWith('\uFEFF')
    return { value: (bom ? raw.slice(1) : raw).replace(/\r\n|\r/g, '\n'), eol: [...endings][0] || '\n', bom }
  } catch {
    return null
  }
}
export function encodeText(text: string, source?: TextFile): Blob {
  return new Blob([(source?.bom ? '\uFEFF' : '') + text.replace(/\n/g, source?.eol ?? '\n')], {
    type: 'application/octet-stream',
  })
}
export function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name.split('/').pop() || name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
