import '../../../design/prototypes/shared/icons-open.js';
import { createElement, type ReactNode } from 'react';

type IconNode = [string, Record<string, string>];

const registry = window as unknown as {
  OBSIDIAN_ICON_SET: { id: string; strokeWidth?: number; minSize?: number };
  OBSIDIAN_ICONS: Record<string, IconNode[]>;
  OBSIDIAN_MARKS: Record<'standard' | 'micro', { viewBox: string; d: string }>;
};

export const ICON_SET = registry.OBSIDIAN_ICON_SET;
export const MASK = '•'.repeat(12);

const camel = (key: string) => key.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());

export function hasIcon(name: string) {
  return name in registry.OBSIDIAN_ICONS;
}

export function Icon({
  name,
  size = 16,
  className,
  filled
}: {
  name: string;
  size?: number;
  className?: string;
  filled?: boolean;
}) {
  const nodes = registry.OBSIDIAN_ICONS[name];
  if (!nodes) throw new Error(`unknown icon ${name}`);
  const box = Math.max(size, ICON_SET.minSize ?? 0);
  const stroke = ICON_SET.strokeWidth ?? (box >= 24 ? 1.5 : box >= 20 ? 1.75 : 2);
  return (
    <svg
      className={className ? `icon ${className}` : 'icon'}
      viewBox="0 0 24 24"
      width={box}
      height={box}
      fill="none"
      stroke="currentColor"
      strokeWidth={stroke}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ width: box, height: box, fill: filled ? 'currentColor' : undefined }}
    >
      {nodes.map(([tag, attrs], index) =>
        createElement(tag, {
          key: index,
          ...Object.fromEntries(Object.entries(attrs).map(([key, value]) => [camel(key), value]))
        })
      )}
    </svg>
  );
}

export function Mark({ size = 64 }: { size?: number }) {
  const cut = registry.OBSIDIAN_MARKS[size < 32 ? 'micro' : 'standard'];
  return (
    <svg className="mark" viewBox={cut.viewBox} width={size} height={size} aria-hidden="true">
      <path d={cut.d} fill="currentColor" fillRule="evenodd" />
    </svg>
  );
}

export function Tile({
  glyph,
  text,
  color,
  children,
  size = 28
}: {
  glyph?: string;
  text?: string;
  color?: string;
  children?: ReactNode;
  size?: number;
}) {
  const iconSize = size >= 76 ? 36 : size >= 56 ? 24 : size >= 40 ? 20 : size >= 28 ? 16 : 12;
  return (
    <span className={size === 28 ? 'tile' : `tile tile--${size}`} data-color={color} aria-hidden="true">
      {children ?? (glyph ? <Icon name={glyph} size={iconSize} /> : text)}
    </span>
  );
}

export type StatusKind = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export function Status({
  kind,
  label,
  badge,
  icon = `status.${kind}`
}: {
  kind: StatusKind;
  label: string;
  badge?: boolean;
  icon?: string;
}) {
  return (
    <span className={`status status--${kind}${badge ? ' status--badge' : ''}`}>
      <Icon name={icon} size={14} />
      <span>{label}</span>
    </span>
  );
}

const STRENGTH: [string, StatusKind][] = [
  ['Weak', 'warning'],
  ['Fair', 'warning'],
  ['Good', 'success'],
  ['Strong', 'success']
];

export function strengthWord(score: number) {
  return STRENGTH[Math.min(4, Math.max(1, score)) - 1][0];
}

export function Strength({ score }: { score: number }) {
  const level = Math.min(4, Math.max(1, score));
  const [word, kind] = STRENGTH[level - 1];
  return (
    <span className={`strength status--${kind}`}>
      <span className="strength__bar" aria-hidden="true">
        {[1, 2, 3, 4].map(n => (
          <i key={n} className={n <= level ? 'is-on' : undefined} />
        ))}
      </span>
      <span>{word}</span>
    </span>
  );
}

export function secretRuns(value: string): ReactNode[] {
  const kind = (ch: string) => (/\d/.test(ch) ? 'secret__digit' : /[A-Za-z\s]/.test(ch) ? '' : 'secret__symbol');
  const runs: { kind: string; text: string }[] = [];
  for (const ch of value) {
    const last = runs[runs.length - 1];
    if (last && last.kind === kind(ch)) last.text += ch;
    else runs.push({ kind: kind(ch), text: ch });
  }
  return runs.map((run, index) => (
    <span key={index} className={run.kind || undefined}>
      {run.text}
    </span>
  ));
}

export function Secret({ value, id }: { value: string | null; id?: string }) {
  if (value === null) {
    return (
      <span id={id} className="secret secret--masked">
        <span aria-hidden="true">{MASK}</span>
        <span className="sr-only">Hidden</span>
      </span>
    );
  }
  return (
    <span id={id} className="secret">
      {secretRuns(value)}
    </span>
  );
}

export function Spinner() {
  return <span className="spinner" />;
}
