import { useEffect, useState, useSyncExternalStore } from 'react';
import { announce } from './overlay';
import { Icon } from './visual';

type Polarity = 'light' | 'dark';
type Mode = 'system' | 'light' | 'dark' | 'schedule';

export const THEMES: [string, string, Polarity, string][] = [
  ['obsidian', 'Obsidian', 'dark', 'Cool charcoal, bone actions'],
  ['midnight', 'Midnight', 'dark', 'Deep navy, muted blue'],
  ['ebony', 'Ebony', 'dark', 'True black for OLED screens'],
  ['graphite', 'Graphite', 'dark', 'Dim neutral grey, softer contrast'],
  ['carbon', 'Carbon', 'dark', 'Warm dark grey'],
  ['glacier', 'Glacier', 'dark', 'Dim blue-grey, ice blue'],
  ['forest', 'Forest', 'dark', 'Green-black, pale sage'],
  ['high-contrast', 'High contrast', 'dark', 'Black and white, strongest contrast'],
  ['snow', 'Snow', 'light', 'Cool white, ink actions'],
  ['ivory', 'Ivory', 'light', 'Warm paper white'],
  ['slate', 'Slate', 'light', 'Blue-grey, reduced glare'],
  ['lavender', 'Lavender', 'light', 'White with soft violet'],
  ['rose', 'Rose', 'light', 'White with muted pink']
];

const MODES: [Mode, string, string][] = [
  ['system', 'Match system', 'theme.system'],
  ['light', 'Light', 'theme.light'],
  ['dark', 'Dark', 'theme.dark'],
  ['schedule', 'Scheduled', 'state.pending']
];

const KEY = 'obsidian-appearance';

export interface Appearance {
  mode: Mode;
  light: string;
  dark: string;
  lightFrom: string;
  darkFrom: string;
}

const polarityOf = (id: string) => THEMES.find(theme => theme[0] === id)?.[2];
const nameOf = (id: string) => THEMES.find(theme => theme[0] === id)?.[1] ?? id;
const minutes = (text: string) => {
  const [hours, mins] = text.split(':').map(Number);
  return hours * 60 + mins;
};

function stored(): Appearance {
  const base: Appearance = { mode: 'system', light: 'snow', dark: 'obsidian', lightFrom: '07:00', darkFrom: '19:00' };
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Partial<Appearance>;
    return sanitize({ ...base, ...saved }, base);
  } catch {
    return base;
  }
}

function sanitize(next: Appearance, previous: Appearance): Appearance {
  const valid =
    MODES.some(mode => mode[0] === next.mode) &&
    polarityOf(next.light) === 'light' &&
    polarityOf(next.dark) === 'dark' &&
    /^\d\d:\d\d$/.test(next.lightFrom) &&
    /^\d\d:\d\d$/.test(next.darkFrom);
  return valid ? next : previous;
}

let appearance = stored();
const listeners = new Set<() => void>();
const lightScheme = matchMedia('(prefers-color-scheme: light)');
const moreContrast = matchMedia('(prefers-contrast: more)');

function polarityNow(current = appearance): Polarity {
  if (current.mode === 'light' || current.mode === 'dark') return current.mode;
  if (current.mode === 'system') return lightScheme.matches ? 'light' : 'dark';
  const date = new Date();
  const now = date.getHours() * 60 + date.getMinutes();
  const from = minutes(current.lightFrom);
  const until = minutes(current.darkFrom);
  return (from <= until ? now >= from && now < until : now >= from || now < until) ? 'light' : 'dark';
}

function resolvedTheme() {
  const follows = appearance.mode === 'system' || appearance.mode === 'schedule';
  return follows && moreContrast.matches ? 'high-contrast' : appearance[polarityNow()];
}

export function applyAppearance() {
  const theme = resolvedTheme();
  if (document.documentElement.dataset.theme !== theme) document.documentElement.dataset.theme = theme;
  for (const listener of listeners) listener();
}

export function setAppearance(patch: Partial<Appearance>) {
  appearance = sanitize({ ...appearance, ...patch }, appearance);
  try {
    localStorage.setItem(KEY, JSON.stringify(appearance));
  } catch {}
  applyAppearance();
}

export function startAppearance() {
  lightScheme.addEventListener('change', applyAppearance);
  moreContrast.addEventListener('change', applyAppearance);
  setInterval(() => {
    if (resolvedTheme() !== document.documentElement.dataset.theme) applyAppearance();
  }, 30000);
  applyAppearance();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function useAppearance() {
  const theme = useSyncExternalStore(subscribe, () => document.documentElement.dataset.theme ?? '');
  const current = useSyncExternalStore(subscribe, () => appearance);
  return { theme, current };
}

export function ThemePicker() {
  const { theme: shown, current } = useAppearance();
  const [, tick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => tick(n => n + 1), 30000);
    return () => clearInterval(timer);
  }, []);
  const active = polarityNow(current);
  const clock = (key: 'lightFrom' | 'darkFrom') =>
    new Date(2000, 0, 1, 0, minutes(current[key])).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const now =
    shown === 'high-contrast' && current[active] !== shown
      ? 'Showing High contrast because your system asks for more contrast.'
      : current.mode === 'system'
        ? `Showing ${nameOf(shown)} because your system is set to ${active}.`
        : current.mode === 'schedule'
          ? `Showing ${nameOf(shown)} until ${clock(active === 'dark' ? 'lightFrom' : 'darkFrom')}.`
          : `Showing ${nameOf(shown)}.`;
  const time = (key: 'lightFrom' | 'darkFrom', label: string) => (
    <label className="appearance__time">
      <span>{label}</span>
      <input
        type="time"
        className="input"
        value={current[key]}
        onChange={event => setAppearance({ [key]: event.target.value })}
      />
    </label>
  );
  return (
    <div className="appearance">
      <div className="appearance__mode">
        <div className="segmented" role="radiogroup" aria-label="When to use light and dark">
          {MODES.map(([id, label, glyph]) => (
            <label key={id}>
              <input
                type="radio"
                name="appearance-mode"
                value={id}
                checked={current.mode === id}
                onChange={() => setAppearance({ mode: id })}
              />
              <Icon name={glyph} size={14} />
              {label}
            </label>
          ))}
        </div>
        <p className="appearance__now" role="status">
          {now}
        </p>
      </div>
      <div className="appearance__schedule" hidden={current.mode !== 'schedule'}>
        {time('lightFrom', 'Light from')}
        {time('darkFrom', 'Dark from')}
        <span className="c-secondary t-body-sm">Uses this device's clock. No location is read.</span>
      </div>
      {(['light', 'dark'] as const).map(side => {
        const id = `appearance-${side}`;
        const used = side === active;
        return (
          <section key={side} className="appearance__group">
            <div className="appearance__head">
              <h2 id={id}>{side === 'light' ? 'Light theme' : 'Dark theme'}</h2>
              <span className="appearance__use">
                {used ? (
                  <>
                    <Icon name="action.confirm" size={12} />
                    In use now
                  </>
                ) : current.mode === 'system' ? (
                  `Used when your system is ${side}`
                ) : current.mode === 'schedule' ? (
                  `Used from ${clock(side === 'light' ? 'lightFrom' : 'darkFrom')}`
                ) : (
                  `Not in use while the mode is ${active === 'dark' ? 'Dark' : 'Light'}`
                )}
              </span>
            </div>
            <div className="theme-grid" role="radiogroup" aria-labelledby={id}>
              {THEMES.filter(theme => theme[2] === side).map(([theme, label]) => (
                <label key={theme} className="theme-card">
                  <input
                    type="radio"
                    name={`theme-${side}`}
                    value={theme}
                    checked={current[side] === theme}
                    onChange={() => {
                      const fixed = current.mode === 'light' || current.mode === 'dark';
                      setAppearance(fixed ? { mode: side, [side]: theme } : { [side]: theme });
                      if (!fixed && polarityNow() !== side) {
                        announce(`${label} is used when the ${side} side is showing`);
                      }
                    }}
                  />
                  <span className="theme-card__frame" aria-hidden="true">
                    <span className="theme-preview" data-theme={theme}>
                      <span className="theme-preview__side">
                        <i />
                        <i />
                        <i />
                      </span>
                      <span className="theme-preview__main">
                        <i />
                        <i />
                        <i />
                        <i />
                        <span className="theme-preview__foot">
                          {['success', 'warning', 'danger', 'info'].map(kind => (
                            <Icon key={kind} name={`status.${kind}`} size={10} />
                          ))}
                          <b />
                        </span>
                      </span>
                    </span>
                  </span>
                  <span className="theme-card__name">
                    {label}
                    <Icon name="action.confirm" size={14} />
                  </span>
                </label>
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
