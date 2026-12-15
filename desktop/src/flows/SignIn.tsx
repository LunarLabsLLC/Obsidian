import { type FormEvent, useEffect, useRef, useState } from 'react';
import { type api, errorCode, errorText, formatAccountId } from '../api';
import { FieldError, RevealInput, regroup } from '../kit/controls';
import { Icon, Spinner, Status } from '../kit/visual';
import { formatDate, onWindows } from '../vault/model';
import { FlowBar } from './Onboarding';
import { SecretKeyField } from './SecretKeyField';

type Step = 'signin' | 'secret-key' | 'registered';

export function deviceName() {
  return onWindows() ? 'Laptop (Windows)' : 'Laptop (Linux)';
}

export function SignIn({
  onRegister,
  onCreate,
  onDone
}: {
  onRegister: (...args: Parameters<typeof api.signIn>) => Promise<boolean>;
  onCreate: () => void;
  onDone: () => void;
}) {
  const [step, setStep] = useState<Step>('signin');
  const [server, setServer] = useState('');
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [refused, setRefused] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [failure, setFailure] = useState('');
  const [missing, setMissing] = useState({ server: false, account: false, password: false });
  const [busy, setBusy] = useState(false);
  const main = useRef<HTMLElement>(null);
  const serverRef = useRef<HTMLInputElement>(null);
  const accountRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const typedId = account.replace(/ /g, '');

  useEffect(() => {
    main.current?.querySelector<HTMLElement>('h1')?.focus();
  }, [step]);

  const toKey = (event: FormEvent) => {
    event.preventDefault();
    const next = { server: !server.trim(), account: typedId.length !== 32, password: !password };
    setMissing(next);
    const first = next.server ? serverRef : next.account ? accountRef : next.password ? passwordRef : null;
    if (first) return first.current?.focus();
    setStep('secret-key');
  };

  const register = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (secretKey.replace(/-/g, '').length !== 32) return setInvalid(true);
    setBusy(true);
    setFailure('');
    try {
      const registered = await onRegister(server.trim(), typedId, password, `S1-${secretKey}`);
      if (!registered) return;
      setPassword('');
      setSecretKey('');
      setStep('registered');
    } catch (error) {
      const code = errorCode(error);
      if (code === 'bad-secret-key') setInvalid(true);
      else if (code === 'refused') {
        setRefused(true);
        setStep('signin');
      } else {
        setFailure(errorText(error));
        setStep('signin');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flow">
      <FlowBar label="Sign in" />
      <main className="flow__main" ref={main}>
        {step === 'signin' && (
          <form className="flow__col" onSubmit={toKey} noValidate>
            <div className="flow__head">
              <h1 className="t-display" tabIndex={-1}>
                Sign in
              </h1>
              <p>Use the account you created on another device.</p>
            </div>
            {refused && (
              <div className="banner status--danger" role="alert">
                <Icon name="status.danger" />
                <span>
                  <strong>Sign-in was refused.</strong> The Account ID, master password or Secret Key is incorrect.
                  Obsidian does not say which one.
                </span>
              </div>
            )}
            {failure && (
              <div className="banner status--danger" role="alert">
                <Icon name="status.danger" />
                <span>{failure}</span>
              </div>
            )}
            <div className="field">
              <label className="field__label" htmlFor="server">
                Server address
              </label>
              <input
                ref={serverRef}
                className="input ident"
                id="server"
                type="url"
                placeholder="https://"
                autoComplete="off"
                spellCheck={false}
                aria-describedby={missing.server ? 'server-error' : undefined}
                aria-invalid={missing.server || undefined}
                value={server}
                onChange={event => {
                  setServer(event.target.value);
                  setMissing(current => ({ ...current, server: false }));
                }}
              />
              {missing.server && <FieldError id="server-error">Enter the server address.</FieldError>}
            </div>
            <div className="field">
              <label className="field__label" htmlFor="account">
                Account ID
              </label>
              <input
                ref={accountRef}
                className="input key-input key-input--id"
                id="account"
                type="text"
                autoComplete="off"
                spellCheck={false}
                autoCapitalize="none"
                aria-describedby={missing.account ? 'account-hint account-error' : 'account-hint'}
                aria-invalid={missing.account || undefined}
                value={account}
                onChange={event => {
                  setAccount(regroup(event, account, formatAccountId));
                  setMissing(current => ({ ...current, account: false }));
                }}
              />
              <div className="cluster cluster--between">
                <p className="field__hint" id="account-hint">
                  On the Account ID line of your recovery kit.
                </p>
                <span className="count">{typedId.length} / 32</span>
              </div>
              {missing.account && (
                <FieldError id="account-error">
                  An Account ID has 32 characters. Copy it from the Account ID line of your recovery kit.
                </FieldError>
              )}
            </div>
            <div className="field">
              <label className="field__label" htmlFor="password">
                Master password
              </label>
              <RevealInput
                id="password"
                noun="master password"
                inputRef={passwordRef}
                autoComplete="current-password"
                aria-describedby={missing.password ? 'password-error' : undefined}
                aria-invalid={missing.password || undefined}
                value={password}
                onChange={event => {
                  setPassword(event.target.value);
                  setMissing(current => ({ ...current, password: false }));
                }}
              />
              {missing.password && <FieldError id="password-error">Enter your master password.</FieldError>}
            </div>
            <div className="flow__actions">
              <button type="submit" className="btn btn--primary btn--block">
                Continue
              </button>
              <button type="button" className="btn btn--ghost btn--block" onClick={onCreate}>
                Create an account
              </button>
            </div>
          </form>
        )}
        {step === 'secret-key' && (
          <form className="flow__col flow__col--wide" onSubmit={register} noValidate>
            <div className="flow__head">
              <h1 className="t-display" tabIndex={-1}>
                Enter your Secret Key
              </h1>
              <p>This device has not signed in to this account before. The Secret Key is in your recovery kit.</p>
              <p className="c-secondary t-body-sm">
                Account ID <span className="t-code">{account}</span>
              </p>
            </div>
            <SecretKeyField
              value={secretKey}
              invalid={invalid}
              error="This Account ID and Secret Key do not belong together. A character is mistyped in one of them. Compare both with your kit."
              autoFocus
              onChange={value => {
                setSecretKey(value);
                setInvalid(false);
              }}
            />
            <div className="cluster">
              <button type="button" className="btn" disabled={busy} onClick={() => setStep('signin')}>
                Back
              </button>
              <button type="submit" className="btn btn--primary" disabled={busy} aria-busy={busy}>
                {busy && <Spinner />}
                Register this device
              </button>
            </div>
          </form>
        )}
        {step === 'registered' && (
          <div className="flow__col">
            <div className="flow__head">
              <span>
                <Status kind="success" label="Signed in" />
              </span>
              <h1 className="t-display" tabIndex={-1}>
                This device is registered
              </h1>
              <p>
                It now keeps your Secret Key and can unlock your vault without a connection. You will not be asked for
                the key here again.
              </p>
            </div>
            <hr className="divider" />
            <div className="cluster cluster--12">
              <Icon name="device.laptop" size={20} />
              <div className="stack stack--4">
                <span className="t-title-sm">{deviceName()}</span>
                <span className="c-secondary t-body-sm">Registered {formatDate(Date.now() / 1000, false)}</span>
              </div>
            </div>
            <button type="button" className="btn btn--primary btn--block" onClick={onDone}>
              Open vault
            </button>
          </div>
        )}
      </main>
    </div>
  );
}
