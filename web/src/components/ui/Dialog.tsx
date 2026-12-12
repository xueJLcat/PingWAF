import { useEffect, useId, useLayoutEffect, useRef, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from '@phosphor-icons/react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Button } from './Button'

export interface DialogProps {
  open: boolean
  onClose: () => void
  title?: ReactNode
  description?: ReactNode
  children?: ReactNode
  footer?: ReactNode
  size?: 'sm' | 'md' | 'lg' | 'xl' | 'wide'
  className?: string
  /**
   * When false, the dialog can only be closed through its own controls: the
   * overlay, Escape and the close button are inert. Used for a dialog that
   * carries a secret shown exactly once, where a stray click would destroy it.
   */
  dismissible?: boolean
}

const sizeClasses = {
  sm: 'max-w-sm',
  md: 'max-w-lg',
  lg: 'max-w-2xl',
  xl: 'max-w-5xl',
  // 20% wider than lg (2xl = 42rem → 50.4rem), for the agent detail panel.
  wide: 'max-w-[50.4rem]',
} as const

const FOCUSABLE_SELECTOR =
  'a[href], button, textarea, input, select, [tabindex]'

// Portals share the same document. Only the top panel owns focus and Escape.
const panels: HTMLElement[] = []
let previousOverflow = ''

/** Visible, focusable elements inside a container, in DOM order. */
function getFocusable(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.tabIndex >= 0 && !el.matches(':disabled') && !el.closest('[inert]') &&
      (el.offsetParent !== null || el === document.activeElement),
  )
}

export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = 'md',
  className,
  dismissible = true,
}: DialogProps) {
  const { t } = useTranslation()
  const panelRef = useRef<HTMLDivElement>(null)
  const titleId = useId()

  useLayoutEffect(() => {
    const panel = panelRef.current
    if (!open || !panel) return
    const trigger = document.activeElement
    const parent = panels.at(-1)
    if (parent) parent.inert = true
    else {
      previousOverflow = document.body.style.overflow
      document.body.style.overflow = 'hidden'
    }
    panels.push(panel)
    const frame = window.requestAnimationFrame(() => {
      // Keep explicit autofocus, including the cancel button on confirmations.
      if (panels.at(-1) === panel && !panel.contains(document.activeElement)) {
        ;(getFocusable(panel)[0] ?? panel).focus()
      }
    })
    return () => {
      window.cancelAnimationFrame(frame)
      const wasTop = panels.at(-1) === panel
      panels.splice(panels.indexOf(panel), 1)
      if (!wasTop) return
      const next = panels.at(-1)
      if (next) next.inert = false
      else document.body.style.overflow = previousOverflow
      if (trigger instanceof HTMLElement && trigger.isConnected && !panel.contains(trigger) &&
        (!next || next.contains(trigger))) trigger.focus()
      else next?.focus()
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || panels.at(-1) !== panelRef.current) return
      if (e.key === 'Escape' && dismissible) {
        e.preventDefault()
        onClose()
      }
      if (e.key === 'Tab' && panelRef.current) {
        // Simple focus trap: cycle Tab/Shift+Tab between the first and last
        // focusable elements so keyboard focus cannot escape the dialog.
        const focusables = getFocusable(panelRef.current)
        if (focusables.length === 0) {
          e.preventDefault()
          panelRef.current.focus()
          return
        }
        const first = focusables[0]
        const last = focusables[focusables.length - 1]
        const active = document.activeElement
        if (!panelRef.current.contains(active) || active === panelRef.current) {
          e.preventDefault()
          ;(e.shiftKey ? last : first).focus()
        } else if (e.shiftKey && active === first) {
          e.preventDefault()
          last.focus()
        } else if (!e.shiftKey && active === last) {
          e.preventDefault()
          first.focus()
        }
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, onClose, dismissible])

  if (!open) return null

  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div
        className="absolute inset-0 animate-fade-in bg-overlay"
        onClick={dismissible ? onClose : undefined}
        aria-hidden
      />
      <div
        ref={panelRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={title ? titleId : undefined}
        className={cn(
          'relative z-10 flex max-h-[calc(100dvh-2rem)] min-w-0 w-full animate-scale-in flex-col rounded-xl border border-line bg-elevated shadow-lg outline-none',
          sizeClasses[size],
          className,
        )}
      >
        {(title || description) && (
          <div className="flex shrink-0 items-start justify-between gap-3 border-b border-line px-4 py-3 sm:px-5 sm:py-4">
            <div className="min-w-0 [overflow-wrap:anywhere]">
              {title && (
                <h2 id={titleId} className="text-base font-semibold text-fg-strong">{title}</h2>
              )}
              {description && (
                <p className="mt-0.5 text-[13px] text-fg-subtle">{description}</p>
              )}
            </div>
            {dismissible && (
              <Button
                size="icon"
                variant="ghost"
                className="pw-touch-target shrink-0"
                aria-label={t('common.close')}
                onClick={onClose}
                icon={<X weight="bold" className="h-4 w-4" />}
              />
            )}
          </div>
        )}
        {children && (
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 py-4 sm:px-5">
            {children}
          </div>
        )}
        {footer && (
          <div className="flex max-h-[35dvh] shrink-0 flex-wrap items-center justify-end gap-2 overflow-y-auto border-t border-line px-4 py-3 sm:px-5">
            {footer}
          </div>
        )}
      </div>
    </div>,
    document.body,
  )
}
