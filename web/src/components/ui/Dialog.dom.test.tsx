// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Dialog } from './Dialog'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

let root: ReturnType<typeof createRoot>
let trigger: HTMLButtonElement

beforeEach(() => {
  // jsdom has no layout. Let the dialog apply its own tabindex, inert and disabled checks.
  vi.spyOn(HTMLElement.prototype, 'offsetParent', 'get').mockReturnValue(document.body)
  document.body.style.overflow = 'auto'
  trigger = document.body.appendChild(document.createElement('button'))
  trigger.focus()
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  act(() => root.unmount())
  document.body.replaceChildren()
  document.body.style.overflow = ''
  vi.restoreAllMocks()
})

function press(key: string, options: KeyboardEventInit = {}) {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...options })
  act(() => { document.activeElement!.dispatchEvent(event) })
  return event.defaultPrevented
}

it('keeps nested focus and scrolling locked until each dialog closes, even when callbacks change', async () => {
  const closeParent = vi.fn()
  const closeChild = vi.fn()
  const latest = vi.fn()
  async function show(depth: number, onClose = closeChild, dismissible = true) {
    act(() => root.render(
      <Dialog open={depth > 0} onClose={() => closeParent()}>
        <button id="open-child">Open</button>
        <Dialog open={depth > 1} onClose={onClose} dismissible={dismissible}>
          <fieldset disabled><input /></fieldset>
          <button id="cancel">Cancel</button>
          <button id="confirm">Confirm</button>
          <button tabIndex={-1}>Skip</button>
        </Dialog>
      </Dialog>,
    ))
    await new Promise(requestAnimationFrame)
  }
  await show(1)
  const parent = document.querySelector<HTMLElement>('[role=dialog]')!
  const opener = document.getElementById('open-child')!
  expect(document.activeElement).toBe(opener)
  await show(2)
  expect(parent.inert).toBe(true)
  expect(document.activeElement?.id).toBe('cancel')
  expect(press('Tab', { shiftKey: true })).toBe(true)
  expect(document.activeElement?.id).toBe('confirm')

  await show(2, latest, false)
  expect(document.activeElement?.id).toBe('confirm')
  press('Escape')
  expect(latest).not.toHaveBeenCalled()
  await show(2, latest)
  press('Tab')
  expect(document.activeElement?.id).toBe('cancel')
  press('Escape', { isComposing: true })
  expect(latest).not.toHaveBeenCalled()
  expect(press('Escape')).toBe(true)
  expect(latest).toHaveBeenCalledTimes(1)
  expect(closeChild).not.toHaveBeenCalled()
  expect(closeParent).not.toHaveBeenCalled()

  await show(1)
  expect(parent.inert).toBe(false)
  expect(document.activeElement).toBe(opener)
  expect(document.body.style.overflow).toBe('hidden')
  press('Escape')
  expect(closeParent).toHaveBeenCalledTimes(1)
  await show(0)
  expect(document.activeElement).toBe(trigger)
  expect(document.body.style.overflow).toBe('auto')
})

it('honors explicit focus and returns escaped focus to the active panel', async () => {
  const close = vi.fn()
  act(() => root.render(
    <Dialog open onClose={close}>
      <button id="first">First</button>
      <button id="last" onKeyDown={(event) => event.preventDefault()}>Last</button>
    </Dialog>,
  ))
  document.getElementById('last')!.focus()
  await new Promise(requestAnimationFrame)
  expect(document.activeElement?.id).toBe('last')
  press('Escape')
  expect(close).not.toHaveBeenCalled()
  trigger.focus()
  expect(press('Tab')).toBe(true)
  expect(document.activeElement?.id).toBe('first')
})
