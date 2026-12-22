import type { ButtonHTMLAttributes } from 'react';
import { Icon } from '../kit/visual';

export function StageLogo({ open }: { open?: boolean }) {
  return (
    <div className="stage__mark" data-open={open || undefined}>
      <svg viewBox="0 0 512 512" aria-hidden="true">
        <path
          d="M76 312.08V196A165 165 0 0 1 406 196V230.18A307 307 0 0 1 296 269.35V196A55 55 0 0 0 186 196V281.12L166.62 283.14A233 233 0 0 0 76 312.08Z"
          fill="currentColor"
        />
        <path
          d="M46 376.1A200.5 200.5 0 0 1 169.98 315.46L284.98 303.51A339.5 339.5 0 0 0 466 227.66V406A75 75 0 0 1 391 481H121A75 75 0 0 1 46 406Z"
          fill="currentColor"
        />
      </svg>
    </div>
  );
}

export function StageKey({ children, ...button }: ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" className="btn btn--primary btn--block stage__key" {...button}>
      <span className="btn__label">{children}</span>
      <span className="stage__cap">
        <Icon name="key.enter" size={20} />
      </span>
    </button>
  );
}
