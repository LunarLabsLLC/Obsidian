import { type FormEvent, useEffect, useRef, useState } from 'react';
import { api, errorCode, errorText } from '../api';
import { RevealInput } from '../kit/controls';
import { Icon, Spinner, Status } from '../kit/visual';
import { formatDate } from '../vault/model';
import { FlowBar } from './Onboarding';
import { SecretKeyField } from './SecretKeyField';

type Step = 'signin' | 'secret-key' | 'registered';

export function deviceName() {
  return /Win/.test(navigator.userAgent) ? 'Laptop (Windows)' : 'Laptop (Linux)';
}

export function SignIn({ onCreate, onDone }: { onCreate: () => void; onDone: () => void }) {
  const [step, setStep] = useState<Step>('signin');
  const [server, setServer] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [refused, setRefused] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    main.current?.querySelector<HTMLElement>('h1')?.focus();
  }, [step]);

  const toKey = (event: FormEvent) => {
    event.preventDefault();
    if (!server.trim() || !email.trim() || !password) return;
    setStep('secret-key');
  };

  const register = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (secretKey.replace(/-/g, '').length !== 32) return setInvalid(true);
    setBusy(true);
    setFailure('');
    try {
      await api.signIn(server.trim(), email.trim(), password, `S1-${secretKey}`);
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
                  <strong>Sign-in was refused.</strong> The email, master password or Secret Key is incorrect. Obsidian
                  does not say which one.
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
                className="input ident"
                id="server"
                type="url"
                placeholder="https://"
                autoComplete="off"
                spellCheck={false}
                value={server}
                onChange={event => setServer(event.target.value)}
              />
            </div>
            <div className="field">
              <label className="field__label" htmlFor="email">
                Email
              </label>
              <input
                className="input"
                id="email"
                type="email"
                autoComplete="off"
                spellCheck={false}
                value={email}
                onChange={event => setEmail(event.target.value)}
              />
            </div>
            <div className="field">
              <label className="field__label" htmlFor="password">
                Master password
              </label>
              <RevealInput
                id="password"
                noun="master password"
                autoComplete="current-password"
                value={password}
                onChange={event => setPassword(event.target.value)}
              />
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
              <p>
                This device has not signed in to this account before. The Secret Key is in your recovery kit, and under
                Settings › Devices on any device where you are signed in.
              </p>
            </div>
            <SecretKeyField
              value={secretKey}
              invalid={invalid}
              autoFocus
              onChange={value => {
                setSecretKey(value);
                setInvalid(false);
              }}
            />
            <div className="cluster">
              <button type="button" className="btn" onClick={() => setStep('signin')}>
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
                <span className="c-secondary t-body-sm">
                  Registered {formatDate(Date.now() / 1000, false)} · listed under Settings › Devices on every device
                </span>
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
