import type { Ref } from 'react';
import { FieldError, regroup } from '../kit/controls';

export const RECOVERY_KEY_LENGTH = 56;

const symbols = (value: string) =>
  value
    .toUpperCase()
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1')
    .replace(/[^0-9A-HJKMNP-TV-Z]/g, '');

const grouped = (value: string, length: number) => value.slice(0, length).replace(/(.{4})(?=.)/g, '$1-');

export function formatSecretKey(value: string) {
  let clean = symbols(value.toUpperCase().replace(/^\s*S1-/, ''));
  if (clean.length > 32 && clean.startsWith('S1')) clean = clean.slice(2);
  return grouped(clean, 32);
}

export const formatRecoveryKey = (value: string) => grouped(symbols(value), RECOVERY_KEY_LENGTH);

const MISMATCH =
  'This key does not pass its check for this account. A character is mistyped, or the key belongs to a different account. Compare each group with your kit.';

export function SecretKeyField({
  value,
  onChange,
  invalid,
  autoFocus,
  error = MISMATCH,
  inputRef
}: {
  value: string;
  onChange: (value: string) => void;
  invalid: boolean;
  autoFocus?: boolean;
  error?: string;
  inputRef?: Ref<HTMLInputElement>;
}) {
  return (
    <div className="field">
      <label className="field__label" htmlFor="secret-key">
        Secret Key
      </label>
      <div className="input-box key-box">
        <span className="key-box__prefix" aria-hidden="true">
          S1-
        </span>
        <input
          ref={inputRef}
          className="key-input"
          id="secret-key"
          type="text"
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="characters"
          placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
          aria-describedby={invalid ? 'key-hint key-error' : 'key-hint'}
          aria-invalid={invalid || undefined}
          autoFocus={autoFocus}
          value={value}
          onChange={event => onChange(regroup(event, value, formatSecretKey))}
        />
      </div>
      <div className="cluster cluster--between">
        <p className="field__hint" id="key-hint">
          Starts with S1, then 32 characters in 8 groups. Hyphens are added for you, and O is read as zero.
        </p>
        <span className="count">{value.replace(/-/g, '').length} / 32</span>
      </div>
      {invalid && <FieldError id="key-error">{error}</FieldError>}
    </div>
  );
}
