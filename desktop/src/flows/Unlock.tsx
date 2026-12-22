import { type FormEvent, useEffect, useRef, useState } from 'react';
import { accountName, api, errorCode, errorText, serverHost, type Status as VaultStatus } from '../api';
import { FieldError, RevealInput } from '../kit/controls';
import { announce } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';
import { SecretKeyField } from './SecretKeyField';
import { confirmSignOut } from './SignOut';
import { StageKey, StageLogo } from './Stage';

type State = 'locked' | 'unlocking' | 'device' | 'wrong' | 'limited' | 'key' | 'bad-key' | 'failed';

const PAUSE = 30;
const LOCKED_OUT = `Five passwords in a row did not match. You can try again in ${PAUSE} seconds. Check Caps Lock and your keyboard layout while you wait.`;
const WAIT_OVER = 'The wait is over. The master password field is ready.';

export function Unlock({
  status,
  onUnlocked,
  onSignedOut
}: {
  status: VaultStatus;
  onUnlocked: () => void;
  onSignedOut: () => void;
}) {
  const [state, setState] = useState<State>('locked');
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [failure, setFailure] = useState('');
  const [wait, setWait] = useState(PAUSE);
  const [misses, setMisses] = useState(0);
  const [deviceFailures, setDeviceFailures] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const busy = state === 'unlocking' || state === 'device';
  const askKey = state === 'key' || state === 'bad-key';

  useEffect(() => {
    if (state !== 'limited') return;
    setWait(PAUSE);
    announce(LOCKED_OUT);
    const timer = setInterval(() => setWait(left => Math.max(0, left - 1)), 1000);
    return () => clearInterval(timer);
  }, [state]);

  useEffect(() => {
    if (state !== 'limited' || wait > 0) return;
    setWait(PAUSE);
    setState('locked');
    announce(WAIT_OVER);
  }, [state, wait]);

  useEffect(() => {
    if (state === 'wrong') input.current?.select();
    if (state === 'locked' || state === 'failed') input.current?.focus();
  }, [state]);

  const unlockWithDevice = async () => {
    if (busy || !document.hasFocus()) return;
    setState('device');
    let cancelled = false;
    const cancel = () => {
      if (cancelled) return;
      cancelled = true;
      void api.lock();
    };
    const visibility = () => {
      if (document.hidden) cancel();
    };
    window.addEventListener('blur', cancel);
    document.addEventListener('visibilitychange', visibility);
    const stop = api.onWindowBlur(cancel);
    try {
      await api.unlockWithDevice();
      if (cancelled || !document.hasFocus()) {
        await api.lock();
        setState('locked');
        return;
      }
      setPassword('');
      onUnlocked();
    } catch (error) {
      if (cancelled || errorCode(error) === 'locked') return setState('locked');
      setDeviceFailures(count => count + 1);
      setFailure('Device unlock is unavailable. Use your master password, then check device unlock in Settings.');
      setState('failed');
    } finally {
      window.removeEventListener('blur', cancel);
      document.removeEventListener('visibilitychange', visibility);
      void stop.then(unlisten => unlisten());
    }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (state === 'limited' || busy || !password) return;
    const typed = askKey ? `S1-${secretKey}` : null;
    setState('unlocking');
    try {
      await api.unlock(password, typed);
      setMisses(0);
      setPassword('');
      onUnlocked();
    } catch (error) {
      const code = errorCode(error);
      if (code === 'wrong-password') {
        if (misses + 1 >= 5) {
          setMisses(0);
          setState('limited');
        } else {
          setMisses(misses + 1);
          setState(askKey ? 'key' : 'wrong');
          if (askKey) setFailure('wrong');
        }
      } else if (code === 'needs-secret-key') {
        setState('key');
      } else if (code === 'bad-secret-key') {
        setState('bad-key');
      } else {
        setFailure(errorText(error));
        setState('failed');
      }
    }
  };

  const wrongPassword = state === 'wrong' || (askKey && failure === 'wrong');
  const limited = state === 'limited';
  const who = accountName(status);
  const host = status.server && serverHost(status.server);

  return (
    <main className="flow stage">
      <div className="flow__main flow__main--center">
        <form className={askKey ? 'flow__col flow__col--wide' : 'flow__col'} onSubmit={submit} noValidate>
          <div className="stage__who">
            <StageLogo open={busy} />
            <h1 className="stage__word">
              <span className="sr-only">Unlock Obsidian</span>
            </h1>
            <p className="stage__account ident">{who ?? 'This device only'}</p>
            {host && host !== who && <p className="stage__host ident">{host}</p>}
          </div>

          {limited && (
            <div className="banner status--neutral">
              <Icon name="state.pending" />
              <span>
                <strong>Five passwords in a row did not match.</strong> You can try again in{' '}
                <span className="tnum">0:{String(wait).padStart(2, '0')}</span>. Check Caps Lock and your keyboard
                layout while you wait.
              </span>
            </div>
          )}

          {askKey && (
            <div className="banner status--neutral" role="status">
              <Icon name="key.keyboard" />
              <span>
                <strong>Enter the Secret Key from your recovery kit.</strong> You may need it again after restarting
                Obsidian.
              </span>
            </div>
          )}

          <div className="field">
            <label className="sr-only" htmlFor="password">
              Master password
            </label>
            <RevealInput
              key={`${misses}-${deviceFailures}`}
              id="password"
              noun="master password"
              placeholder="Master password"
              inputRef={input}
              autoComplete="current-password"
              autoFocus
              onFocus={event => {
                if (state === 'failed') event.currentTarget.closest('.field')?.scrollIntoView({ block: 'nearest' });
              }}
              aria-describedby={wrongPassword || state === 'failed' ? 'password-error' : undefined}
              aria-invalid={wrongPassword || undefined}
              disabled={busy || limited}
              value={password}
              onChange={event => {
                setPassword(event.target.value);
                if (state === 'wrong' || state === 'failed') setState('locked');
                if (askKey && failure === 'wrong') setFailure('');
              }}
            />
            <FieldError textId="password-error">
              {state === 'failed'
                ? failure
                : wrongPassword && 'That password did not unlock this vault. Check Caps Lock and your keyboard layout.'}
            </FieldError>
          </div>

          {askKey && (
            <SecretKeyField
              value={secretKey}
              invalid={state === 'bad-key'}
              onChange={value => {
                setSecretKey(value);
                setFailure('');
                if (state === 'bad-key') setState('key');
              }}
            />
          )}

          <div className="flow__actions">
            <StageKey type="submit" disabled={limited || busy} aria-busy={state === 'unlocking'}>
              {state === 'unlocking' ? (
                <>
                  <Spinner />
                  Unlocking
                </>
              ) : (
                'Unlock'
              )}
            </StageKey>
            {status.deviceUnlock === 'on' && !askKey && !limited && (
              <button
                type="button"
                className="btn btn--ghost stage__link"
                disabled={busy}
                aria-busy={state === 'device'}
                onClick={unlockWithDevice}
              >
                {state === 'device' ? <Spinner /> : <Icon name="device.laptop" size={20} />}
                Unlock with device
              </button>
            )}
          </div>

          {busy && (
            <p className="c-secondary t-body-sm" role="status">
              {state === 'device' ? 'Checking the system keyring…' : 'Decrypting your vault on this device.'}
            </p>
          )}

          {status.server && (
            <div className="flow__links stage__foot">
              <button
                type="button"
                className="link-btn"
                disabled={busy}
                onClick={() => void confirmSignOut(onSignedOut)}
              >
                Sign out
              </button>
            </div>
          )}
        </form>
      </div>
    </main>
  );
}
