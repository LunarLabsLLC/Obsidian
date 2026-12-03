import { type RefObject, useEffect } from 'react';

export function useSplitter(
  ref: RefObject<HTMLElement | null>,
  options: {
    min: number;
    max: number;
    reset: number;
    get: () => number;
    set: (value: number) => void;
    collapse?: (force?: boolean) => void;
    step?: number;
  }
) {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { min, max, reset, get, set, collapse, step = 16 } = options;
    const sync = () => el.setAttribute('aria-valuenow', String(Math.round(get())));
    const apply = (value: number) => {
      set(Math.max(min, Math.min(max, value)));
      sync();
    };
    for (const [key, value] of Object.entries({
      role: 'separator',
      tabindex: '0',
      'aria-orientation': 'vertical',
      'aria-valuemin': String(min),
      'aria-valuemax': String(max)
    })) {
      el.setAttribute(key, value);
    }
    const down = (event: PointerEvent) => {
      const startX = event.clientX;
      const start = get();
      el.setPointerCapture(event.pointerId);
      el.dataset.dragging = '1';
      const move = (next: PointerEvent) => {
        const width = start + next.clientX - startX;
        if (collapse && width < min - 64) collapse(true);
        else {
          collapse?.(false);
          apply(width);
        }
      };
      const up = () => {
        delete el.dataset.dragging;
        el.removeEventListener('pointermove', move);
        el.removeEventListener('pointerup', up);
      };
      el.addEventListener('pointermove', move);
      el.addEventListener('pointerup', up);
    };
    const double = () => apply(reset);
    const keys = (event: KeyboardEvent) => {
      const next = (
        { ArrowLeft: get() - step, ArrowRight: get() + step, Home: min, End: max } as Record<string, number>
      )[event.key];
      if (next !== undefined) {
        event.preventDefault();
        collapse?.(false);
        apply(next);
      } else if (event.key === 'Enter' && collapse) {
        event.preventDefault();
        collapse();
      }
    };
    el.addEventListener('pointerdown', down);
    el.addEventListener('dblclick', double);
    el.addEventListener('keydown', keys);
    sync();
    return () => {
      el.removeEventListener('pointerdown', down);
      el.removeEventListener('dblclick', double);
      el.removeEventListener('keydown', keys);
    };
  });
}
