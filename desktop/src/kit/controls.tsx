import { type InputHTMLAttributes, type ReactNode, type Ref, useEffect, useId, useRef, useState } from 'react';
import { api, type Code, type GeneratorOptions } from '../api';
import { announce } from './overlay';
import { Icon, Strength, secretRuns } from './visual';

export function Field({
  label,
  id,
  hint,
  error,
  children
}: {
  label: string;
  id?: string;
  hint?: ReactNode;
  error?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="field">
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
      {children}
      {hint && <p className="field__hint">{hint}</p>}
      {error && <FieldError>{error}</FieldError>}
    </div>
  );
}

export function regroup(
  event: {
    target: Pick<HTMLInputElement, 'value' | 'selectionStart' | 'setSelectionRange'>;
    nativeEvent: Event;
  },
  previous: string,
  format: (value: string) => string
) {
  const input = event.target;
  const type = (event.nativeEvent as InputEvent).inputType;
  let raw = input.value;
  let at = input.selectionStart ?? raw.length;
  if (format(raw) === previous && type === 'deleteContentBackward') raw = raw.slice(0, --at) + raw.slice(at + 1);
  if (format(raw) === previous && type === 'deleteContentForward') raw = raw.slice(0, at) + raw.slice(at + 1);
  const kept = format(raw.slice(0, at)).replace(/[ -]/g, '').length;
  const value = format(raw);
  let caret = 0;
  for (let seen = 0; seen < kept && caret < value.length; caret++) if (!/[ -]/.test(value[caret])) seen++;
  input.value = value;
  input.setSelectionRange(caret, caret);
  return value;
}

export function FieldError({ id, textId, children }: { id?: string; textId?: string; children: ReactNode }) {
  return (
    <p className={textId && !children ? 'sr-only' : 'field__error'} id={id} role="alert">
      <Icon name="status.danger" size={14} />
      <span id={textId}>{children}</span>
    </p>
  );
}

export function RevealInput({
  noun,
  inputRef,
  onReveal,
  children,
  ...input
}: InputHTMLAttributes<HTMLInputElement> & {
  noun: string;
  inputRef?: Ref<HTMLInputElement>;
  onReveal?: () => Promise<boolean>;
  children?: ReactNode;
}) {
  const [shown, setShown] = useState(false);
  const fallback = useId();
  const id = input.id ?? fallback;
  return (
    <div className="input-box">
      <input
        {...input}
        ref={inputRef}
        id={id}
        type={shown ? 'text' : 'password'}
        className="t-secret"
        autoComplete={input.autoComplete ?? 'off'}
        spellCheck={false}
      />
      <button
        type="button"
        className="icon-btn"
        aria-label={`${shown ? 'Hide' : 'Show'} ${noun}`}
        aria-pressed={shown}
        aria-controls={id}
        onClick={async () => {
          if (!shown && onReveal && !(await onReveal())) return;
          setShown(!shown);
        }}
      >
        <Icon name={shown ? 'action.conceal' : 'action.reveal'} size={20} />
      </button>
      {children}
    </div>
  );
}

export function useConfirm(duration = 1500) {
  const [done, setDone] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return [
    done,
    () => {
      setDone(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setDone(false), duration);
    }
  ] as const;
}

export function CopyButton({
  label,
  what,
  copy,
  size = 16,
  className = 'icon-btn',
  tip = 'top',
  children,
  copied = 'Copied',
  ref
}: {
  label: string;
  what: string;
  copy: () => Promise<unknown>;
  size?: number;
  className?: string;
  tip?: string;
  children?: ReactNode;
  copied?: string;
  ref?: Ref<HTMLButtonElement>;
}) {
  const [done, confirm] = useConfirm();
  return (
    <button
      ref={ref}
      type="button"
      className={className}
      aria-label={children ? undefined : done ? 'Copied' : label}
      data-tip={children ? undefined : tip}
      data-copied={done || undefined}
      onClick={async () => {
        if (done) return;
        try {
          await copy();
          confirm();
          announce(`${what} copied`);
        } catch {
          announce(`${what} was not copied`);
        }
      }}
    >
      <Icon name={done ? 'action.confirm' : 'action.copy'} size={size} />
      {children && <span className="btn__label">{done ? copied : children}</span>}
    </button>
  );
}

export function Totp({ handle }: { handle: number }) {
  const [code, setCode] = useState<Code | null>(null);
  const [left, setLeft] = useState(0);
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    let deadline = 0;
    const fetch = async () => {
      try {
        const next = await api.totp(handle);
        if (!alive) return;
        setCode(next);
        deadline = Date.now() + next.remaining * 1000;
        tick();
      } catch {
        if (alive) setCode(null);
      }
    };
    const tick = () => {
      const remaining = Math.ceil((deadline - Date.now()) / 1000);
      if (remaining <= 0) return void fetch();
      setLeft(remaining);
      timer = setTimeout(tick, 500);
    };
    void fetch();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [handle]);
  const circumference = 2 * Math.PI * 8;
  const period = code?.period ?? 30;
  const shown = code ? code.code.replace(/^(\d{3})(\d{3})$/, '$1 $2').replace(/^(\d{4})(\d{4})$/, '$1 $2') : '';
  return (
    <span className={left <= 5 ? 'totp is-ending' : 'totp'}>
      <span className="totp__code">{shown}</span>
      <span className="totp__timer">
        <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true">
          <circle className="totp__track" cx="10" cy="10" r="8" />
          <circle
            className="totp__arc"
            cx="10"
            cy="10"
            r="8"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - left / period)}
          />
        </svg>
        <span role="timer" aria-label="Seconds until the code changes">
          {left}
        </span>
      </span>
    </span>
  );
}

type Options = {
  kind: 'password' | 'passphrase';
  length: number;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  words: number;
  capitalise: boolean;
  number: boolean;
};

const DEFAULTS: Options = {
  kind: 'password',
  length: 20,
  upper: true,
  digits: true,
  symbols: true,
  words: 5,
  capitalise: false,
  number: true
};

function request(options: Options): GeneratorOptions {
  return options.kind === 'password'
    ? {
        kind: 'password',
        length: options.length,
        upper: options.upper,
        digits: options.digits,
        symbols: options.symbols
      }
    : { kind: 'passphrase', words: options.words, capitalise: options.capitalise, number: options.number };
}

export function Generator({
  onUse,
  useLabel = 'Use password'
}: {
  onUse?: (value: string) => void;
  useLabel?: string;
}) {
  const [options, setOptions] = useState(DEFAULTS);
  const [value, setValue] = useState('');
  const [score, setScore] = useState(0);
  const [round, setRound] = useState(0);
  const name = useId();
  useEffect(() => {
    let alive = true;
    void round;
    api
      .generate(request(options))
      .then(result => {
        if (!alive) return;
        setValue(result.value);
        setScore(result.score);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [options, round]);
  const update = (patch: Partial<Options>) => setOptions(current => ({ ...current, ...patch }));
  const range = (label: string, key: 'length' | 'words', min: number, max: number) => (
    <div className="stack stack--4">
      <div className="cluster cluster--between t-body-sm">
        <label htmlFor={name + key}>{label}</label>
        <span className="tnum">{options[key]}</span>
      </div>
      <input
        id={name + key}
        className="slider"
        type="range"
        min={min}
        max={max}
        value={options[key]}
        onChange={event => update({ [key]: Number(event.target.value) })}
      />
    </div>
  );
  const toggle = (label: string, key: 'upper' | 'digits' | 'symbols' | 'capitalise' | 'number') => (
    <div className="option option--between t-body-sm">
      <label htmlFor={name + key}>{label}</label>
      <input
        id={name + key}
        className="switch"
        type="checkbox"
        role="switch"
        checked={options[key]}
        onChange={event => update({ [key]: event.target.checked })}
      />
    </div>
  );
  return (
    <div className="generator stack">
      <div className="well generator__well">
        <output className="secret generator__value" aria-label="Generated password">
          {secretRuns(value)}
        </output>
        <div className="cluster cluster--between">
          <span>{score > 0 && <Strength score={score} />}</span>
          <div className="cluster cluster--4">
            <button
              type="button"
              className="icon-btn icon-btn--sm"
              aria-label="Generate another"
              data-tip="top"
              onClick={() => setRound(n => n + 1)}
            >
              <Icon name="action.regenerate" size={14} />
            </button>
            <CopyButton
              className="icon-btn icon-btn--sm"
              label="Copy password"
              what="Generated password"
              tip="top-end"
              size={14}
              copy={() => api.copyText(value)}
            />
          </div>
        </div>
      </div>
      <div className="segmented" role="radiogroup" aria-label="Generator type">
        {(
          [
            ['password', 'Random characters'],
            ['passphrase', 'Passphrase']
          ] as const
        ).map(([id, label]) => (
          <label key={id}>
            <input
              type="radio"
              name={name}
              value={id}
              checked={options.kind === id}
              onChange={() => update({ kind: id })}
            />
            {label}
          </label>
        ))}
      </div>
      <div className="stack stack--8">
        {options.kind === 'password' ? (
          <>
            {range('Length', 'length', 8, 64)}
            {toggle('Uppercase letters', 'upper')}
            {toggle('Digits', 'digits')}
            {toggle('Symbols', 'symbols')}
          </>
        ) : (
          <>
            {range('Words', 'words', 3, 10)}
            {toggle('Capitalise words', 'capitalise')}
            {toggle('Include a number', 'number')}
          </>
        )}
      </div>
      {onUse && (
        <button type="button" className="btn btn--primary btn--block" onClick={() => onUse(value)}>
          {useLabel}
        </button>
      )}
    </div>
  );
}
