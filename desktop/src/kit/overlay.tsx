import { type KeyboardEvent, type ReactNode, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from './visual';

export type Anchor = HTMLElement | { x: number; y: number; focusTarget?: HTMLElement };

interface Placement {
  align?: 'start' | 'end';
  side?: 'bottom' | 'top' | 'right';
  gap?: number;
}

export interface MenuEntry {
  label?: string;
  icon?: string;
  tile?: ReactNode;
  hint?: string;
  count?: number;
  kbd?: string;
  checked?: boolean;
  danger?: boolean;
  disabled?: boolean;
  sep?: boolean;
  heading?: string;
  onSelect?: () => void;
}

interface Overlay {
  id: number;
  render: (close: () => void) => ReactNode;
}

const FOCUSABLE =
  'button:not([disabled]):not([tabindex="-1"]), [href], input:not([disabled]), select, textarea, [tabindex="0"]';
let seq = 0;
let closings = 0;
let host: { push: (overlay: Overlay) => void; drop: (id: number) => void; dropWaiting: () => void } | null = null;

function open(render: Overlay['render']) {
  host?.push({ id: ++seq, render });
}

export function OverlayHost() {
  const [list, setList] = useState<Overlay[]>([]);
  host = {
    push: overlay => setList(current => [...current, overlay]),
    drop: id => setList(current => current.filter(overlay => overlay.id !== id)),
    dropWaiting: () => setList(current => current.filter(overlay => list.includes(overlay)))
  };
  return list.map(overlay => <div key={overlay.id}>{overlay.render(() => host?.drop(overlay.id))}</div>);
}

export function watchClosing() {
  const before = closings;
  return () => closings !== before;
}

export function closeOverlays() {
  closings += 1;
  host?.dropWaiting();
  for (const el of document.querySelectorAll<HTMLElement>('.menu, .popover')) el.hidePopover();
  for (const el of document.querySelectorAll<HTMLDialogElement>('dialog[open]')) el.close();
}

function trigger(anchor: Anchor) {
  return anchor instanceof HTMLElement ? anchor : (anchor.focusTarget ?? null);
}

function place(el: HTMLElement, anchor: Anchor, { align = 'start', side = 'bottom', gap = 4 }: Placement) {
  const rect =
    anchor instanceof HTMLElement
      ? anchor.getBoundingClientRect()
      : { left: anchor.x, right: anchor.x, top: anchor.y, bottom: anchor.y };
  const width = el.offsetWidth;
  const height = el.offsetHeight;
  const pad = 8;
  let left = side === 'right' ? rect.right + gap : align === 'end' ? rect.right - width : rect.left;
  let top = side === 'right' ? rect.top : side === 'top' ? rect.top - gap - height : rect.bottom + gap;
  if (side === 'bottom' && top + height > innerHeight - pad && rect.top - gap - height >= pad) {
    top = rect.top - gap - height;
  }
  if (side === 'right' && left + width > innerWidth - pad) left = rect.left - gap - width;
  el.style.left = `${Math.max(pad, Math.min(left, innerWidth - width - pad))}px`;
  el.style.top = `${Math.max(pad, Math.min(top, innerHeight - height - pad))}px`;
}

interface Holder<T> {
  el: T | null;
}

function Floating({
  holder,
  anchor,
  placement,
  className,
  role,
  label,
  onClosed,
  onKeyDown,
  initialFocus,
  children
}: {
  holder: Holder<HTMLElement>;
  anchor: Anchor;
  placement: Placement;
  className: string;
  role: string;
  label?: string;
  onClosed: () => void;
  onKeyDown?: (event: KeyboardEvent<HTMLDivElement>) => void;
  initialFocus: (el: HTMLElement) => HTMLElement | null | undefined;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const source = trigger(anchor);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    holder.el = el;
    const expandable = source?.hasAttribute('aria-haspopup') ? source : null;
    el.showPopover();
    place(el, anchor, placement);
    expandable?.setAttribute('aria-expanded', 'true');
    initialFocus(el)?.focus();
    const toggled = (event: Event) => {
      if ((event as ToggleEvent).newState === 'closed') onClosed();
    };
    el.addEventListener('toggle', toggled);
    const wheeled = (event: Event) => {
      if (role === 'menu' && !el.contains(event.target as Node)) el.hidePopover();
    };
    addEventListener('wheel', wheeled, { passive: true });
    const press = new AbortController();
    const pressing = { capture: true, signal: press.signal };
    addEventListener('pointerdown', () => press.abort(), pressing);
    addEventListener('keydown', () => press.abort(), pressing);
    addEventListener(
      'pointerup',
      () => {
        press.abort();
        if (el.matches(':popover-open')) return;
        el.showPopover();
        initialFocus(el)?.focus();
      },
      pressing
    );
    return () => {
      press.abort();
      removeEventListener('wheel', wheeled);
      el.removeEventListener('toggle', toggled);
      expandable?.setAttribute('aria-expanded', 'false');
      const active = document.activeElement;
      if (!active || active === document.body || el.contains(active)) source?.focus();
    };
  }, []);
  const container = source?.closest('dialog') ?? document.body;
  return createPortal(
    <div ref={ref} className={className} role={role} popover="auto" aria-label={label} onKeyDown={onKeyDown}>
      {children}
    </div>,
    container
  );
}

export function openMenu(
  anchor: Anchor,
  entries: (MenuEntry | false | null | undefined)[],
  options: Placement & { label?: string; className?: string; onClose?: () => void } = {}
) {
  const holder: Holder<HTMLElement> = { el: null };
  const hide = () => holder.el?.hidePopover();
  const items = entries.filter((entry): entry is MenuEntry => Boolean(entry));
  const keys = (event: KeyboardEvent<HTMLDivElement>) => {
    const list = [...event.currentTarget.querySelectorAll<HTMLElement>('.menu__item')];
    const index = list.indexOf(document.activeElement as HTMLElement);
    const move = (
      { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: list.length - 1 } as Record<string, number>
    )[event.key];
    if (move !== undefined) {
      event.preventDefault();
      list[(move + list.length) % list.length]?.focus();
    } else if (event.key === 'Tab') {
      event.preventDefault();
      hide();
    } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey) {
      const starts = (el: HTMLElement) => el.textContent?.toLowerCase().startsWith(event.key.toLowerCase());
      (list.find((el, i) => i > index && starts(el)) ?? list.find(starts))?.focus();
    }
  };
  open(dispose => (
    <Floating
      holder={holder}
      anchor={anchor}
      placement={options}
      className={`menu ${options.className ?? ''}`}
      role="menu"
      label={options.label ?? 'Menu'}
      onKeyDown={keys}
      onClosed={() => {
        dispose();
        options.onClose?.();
      }}
      initialFocus={el =>
        el.querySelector<HTMLElement>('.menu__item[aria-checked="true"]') ??
        el.querySelector<HTMLElement>('.menu__item')
      }
    >
      {items.map((item, index) =>
        item.sep ? (
          <div key={index} className="menu__sep" role="separator" />
        ) : item.heading ? (
          <div key={index} className="menu__label" role="presentation">
            {item.heading}
          </div>
        ) : (
          <button
            key={index}
            type="button"
            tabIndex={-1}
            className={`menu__item${item.danger ? ' menu__item--danger' : ''}`}
            role={item.checked === undefined ? 'menuitem' : 'menuitemradio'}
            aria-checked={item.checked === undefined ? undefined : item.checked}
            aria-disabled={item.disabled ? true : undefined}
            onClick={() => {
              if (item.disabled) return;
              hide();
              item.onSelect?.();
            }}
          >
            {item.tile ?? (item.icon && <Icon name={item.icon} />)}
            <span className="menu__text">
              <span className="truncate">{item.label}</span>
              {item.hint && <span className="menu__hint">{item.hint}</span>}
            </span>
            {item.count != null && <span className="count">{item.count}</span>}
            {item.kbd && <span className="menu__kbd">{item.kbd}</span>}
            {item.checked !== undefined && (
              <span className="menu__check">
                <Icon name="action.confirm" />
              </span>
            )}
          </button>
        )
      )}
    </Floating>
  ));
  return hide;
}

export function openPopover(
  anchor: Anchor,
  content: (close: () => void) => ReactNode,
  options: Placement & { label: string; className?: string; onClose?: () => void }
) {
  const holder: Holder<HTMLElement> = { el: null };
  const hide = () => holder.el?.hidePopover();
  open(dispose => (
    <Floating
      holder={holder}
      anchor={anchor}
      placement={options}
      className={`popover ${options.className ?? ''}`}
      role="dialog"
      label={options.label}
      onClosed={() => {
        dispose();
        options.onClose?.();
      }}
      initialFocus={el => el.querySelector<HTMLElement>('[autofocus]') ?? el.querySelector<HTMLElement>(FOCUSABLE)}
    >
      {content(hide)}
    </Floating>
  ));
  return hide;
}

export function DialogBody({ title, className, children }: { title: string; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [overflows, setOverflows] = useState(false);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setOverflows(el.scrollHeight - el.clientHeight > 1);
    measure();
    const sizes = new ResizeObserver(measure);
    sizes.observe(el);
    for (const child of el.children) sizes.observe(child);
    return () => sizes.disconnect();
  }, [children]);
  const scrollKeys = (event: KeyboardEvent<HTMLDivElement>) => {
    const el = event.currentTarget;
    if (event.target !== el || event.ctrlKey || event.metaKey || event.altKey) return;
    const page = Math.max(el.clientHeight - 40, 40);
    const step = (
      {
        ArrowDown: 40,
        ArrowUp: -40,
        PageDown: page,
        PageUp: -page,
        Home: -el.scrollHeight,
        End: el.scrollHeight
      } as Record<string, number>
    )[event.key];
    if (step === undefined) return;
    event.preventDefault();
    el.scrollBy({ top: step });
  };
  return (
    <div
      ref={ref}
      className={className ? `dialog__body ${className}` : 'dialog__body'}
      role={overflows ? 'region' : undefined}
      aria-label={overflows ? `${title}, scrollable content` : undefined}
      tabIndex={overflows ? 0 : undefined}
      onKeyDown={overflows ? scrollKeys : undefined}
    >
      {children}
    </div>
  );
}

let dialogSeq = 0;

export function DialogView({
  holder,
  title,
  describedBy,
  wide,
  body,
  actions,
  content,
  onClosed,
  onDismiss
}: {
  holder?: Holder<HTMLDialogElement>;
  title: string;
  describedBy?: string;
  wide?: boolean;
  body?: ReactNode;
  actions?: ReactNode;
  content?: ReactNode;
  onClosed: () => void;
  onDismiss?: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [id] = useState(() => `dialog-${++dialogSeq}`);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (holder) holder.el = el;
    el.showModal();
    (
      el.querySelector<HTMLElement>('[autofocus], [data-autofocus]') ??
      el.querySelector<HTMLElement>(`.dialog__body :is(${FOCUSABLE})`) ??
      el.querySelector<HTMLElement>('.dialog__foot .btn--primary')
    )?.focus();
    return () => {
      if (holder) holder.el = null;
    };
  }, []);
  return createPortal(
    <dialog
      ref={ref}
      className={wide ? 'dialog dialog--wide' : 'dialog'}
      aria-labelledby={id}
      aria-describedby={describedBy}
      onClose={onClosed}
      onCancel={event => {
        if (!onDismiss) return;
        event.preventDefault();
        onDismiss();
      }}
    >
      <div className="dialog__head">
        <h2 id={id} className="t-title">
          {title}
        </h2>
        <button
          type="button"
          className="icon-btn"
          aria-label="Close"
          data-tip="end"
          onClick={onDismiss ?? (() => ref.current?.close())}
        >
          <Icon name="action.close" />
        </button>
      </div>
      {content ?? (
        <>
          <DialogBody title={title}>{body}</DialogBody>
          {actions && <div className="dialog__foot">{actions}</div>}
        </>
      )}
    </dialog>,
    document.body
  );
}

type DialogPart = (close: () => void) => ReactNode;

export function openDialog(
  spec: { title: string; wide?: boolean; onClose?: () => void } & (
    | { body: DialogPart; actions?: DialogPart }
    | { content: DialogPart }
  )
) {
  const holder: Holder<HTMLDialogElement> = { el: null };
  const hide = () => holder.el?.close();
  open(dispose => (
    <DialogView
      holder={holder}
      title={spec.title}
      wide={spec.wide}
      body={'body' in spec ? spec.body(hide) : undefined}
      actions={'body' in spec ? spec.actions?.(hide) : undefined}
      content={'content' in spec ? spec.content(hide) : undefined}
      onClosed={() => {
        dispose();
        spec.onClose?.();
      }}
    />
  ));
  return hide;
}

export function announce(text: string, target?: HTMLElement) {
  let region = target ?? document.getElementById('kit-live');
  if (!region) {
    region = document.createElement('div');
    region.id = 'kit-live';
    region.className = 'sr-only';
    region.setAttribute('role', 'status');
    region.setAttribute('aria-live', 'polite');
    document.body.append(region);
  }
  const live = region;
  live.textContent = '';
  requestAnimationFrame(() => {
    live.textContent = text;
  });
}
