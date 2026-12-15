import { type FormEvent, useRef, useState } from 'react';
import { api, errorCode, errorText, type Status } from '../api';
import { Field, FieldError, RevealInput } from '../kit/controls';
import { announce, DialogView } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';

type Action = 'Turn on' | 'Set up again' | 'Turn off';

function failureText(error: unknown, removing: boolean) {
  const retry = removing
    ? 'The key may already be gone. Use your master password and try turning it off again when you can sync.'
    : 'Use your master password and try again when sync is available.';
  switch (errorCode(error)) {
    case 'wrong-password':
      return 'That master password did not match. Try again.';
    case 'needs-secret-key':
    case 'bad-secret-key':
      return 'Lock the vault and unlock with your master password and the Secret Key from your recovery kit.';
    case 'device-unlock-unavailable':
      return 'The system keyring is unavailable. Check that it’s unlocked and try again.';
    case 'unreachable':
      return `Couldn’t reach the server. ${retry}`;
    case 'sync-unavailable':
      return `Sync is temporarily unavailable. ${retry}`;
    case 'invalid':
      return errorText(error);
    default:
      return 'Couldn’t change device unlock. Use your master password and try again.';
  }
}

export function DeviceUnlock({
  status,
  onStatus,
  onLock
}: {
  status: Status;
  onStatus: () => void;
  onLock: () => void;
}) {
  const [action, setAction] = useState<Action | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const holder = useRef<{ el: HTMLDialogElement | null }>({ el: null });
  const enabled = status.deviceUnlock === 'on';
  const removing = action === 'Turn off';
  const missing = status.protection === 'none';
  const close = () => holder.current.el?.close();

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || !action || !password || missing) return;
    setBusy(true);
    setFailure('');
    try {
      if (removing) await api.disableDeviceUnlock(password);
      else await api.enableDeviceUnlock(password);
      if (!holder.current.el?.open) return;
      onStatus();
      close();
      announce(removing ? 'Device unlock turned off' : 'Device unlock set up');
    } catch (error) {
      if (!holder.current.el?.open) return;
      if (errorCode(error) === 'locked') return onLock();
      onStatus();
      if (errorCode(error) === 'device-unlock-unsupported') return close();
      setFailure(failureText(error, removing));
      input.current?.focus();
    } finally {
      setBusy(false);
      setPassword('');
    }
  };

  return (
    <div className="setting device-setting">
      <Icon name="device.laptop" size={20} />
      <div className="setting__body">
        <span className="setting__title">Device unlock · {enabled ? 'On' : 'Off'}</span>
        <span className="setting__desc" id="device-hint">
          {missing
            ? 'To change this setting, lock the vault and unlock with your master password and Secret Key.'
            : enabled
              ? 'If the key is missing from your system keyring, set up device unlock again.'
              : 'Use a key in your system keyring instead of typing your master password.'}
        </span>
      </div>
      {!missing && (
        <div className="cluster">
          {enabled && (
            <button
              type="button"
              className="link-btn"
              aria-describedby="device-hint"
              onClick={() => setAction('Set up again')}
            >
              Set up again
            </button>
          )}
          <button
            type="button"
            className="btn"
            aria-label={enabled ? 'Turn off device unlock' : 'Turn on device unlock'}
            onClick={() => setAction(enabled ? 'Turn off' : 'Turn on')}
          >
            {enabled ? 'Turn off' : 'Turn on'}
          </button>
        </div>
      )}
      {action && (
        <DialogView
          holder={holder.current}
          title={action === 'Set up again' ? 'Set up device unlock again?' : `${action} device unlock?`}
          describedBy="device-description"
          onDismiss={() => {
            if (!busy) close();
          }}
          onClosed={() => {
            setAction(null);
            setPassword('');
            setFailure('');
          }}
          body={
            <form className="stack stack--16" id="device-unlock" onSubmit={submit}>
              <p id="device-description" className="c-secondary">
                {removing
                  ? 'Obsidian will remove the unlock key from your system keyring. Use your master password next time.'
                  : 'Obsidian saves an unlock key in your system keyring. Anyone using your session may be able to open the vault without another prompt.'}
              </p>
              <Field label="Master password" id="device-password">
                <RevealInput
                  id="device-password"
                  noun="master password"
                  inputRef={input}
                  autoComplete="current-password"
                  readOnly={busy}
                  value={password}
                  aria-describedby={failure ? 'device-error' : undefined}
                  onChange={event => {
                    setPassword(event.target.value);
                    setFailure('');
                  }}
                />
                {failure && <FieldError id="device-error">{failure}</FieldError>}
              </Field>
            </form>
          }
          actions={
            <>
              <button type="button" className="btn" disabled={busy} onClick={close}>
                Cancel
              </button>
              <button
                type="submit"
                form="device-unlock"
                className="btn btn--primary"
                disabled={busy || !password}
                aria-busy={busy}
              >
                {busy && <Spinner />}
                {action}
              </button>
            </>
          }
        />
      )}
    </div>
  );
}
