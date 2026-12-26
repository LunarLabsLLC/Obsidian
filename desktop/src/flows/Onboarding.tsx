import { type FormEvent, useEffect, useRef, useState } from 'react';
import { api, errorCode, errorText, groupAccountId, type Kit } from '../api';
import { FieldError, RevealInput } from '../kit/controls';
import { openDialog } from '../kit/overlay';
import { ThemePicker } from '../kit/theme';
import { Icon, Mark, Spinner, Status, Strength, strengthWord } from '../kit/visual';
import { ImportFlow } from './Import';
import { RestoreBackup } from './RestoreBackup';
import { formatRecoveryKey } from './SecretKeyField';
import { StageKey, StageLogo } from './Stage';

type Step = 'account' | 'kit' | 'confirm' | 'theme' | 'import';

const ORDER: Step[] = ['account', 'kit', 'confirm', 'theme', 'import'];
const NAMES: Record<Step, string> = {
  account: 'Account',
  kit: 'Recovery kit',
  confirm: 'Confirm kit',
  theme: 'Theme',
  import: 'Import'
};

export function FlowBar({ label, children }: { label: string; children?: React.ReactNode }) {
  return (
    <header className="flow__bar">
      <Mark size={20} />
      <span>{label}</span>
      {children}
    </header>
  );
}

function Steps({ step }: { step: Step }) {
  const at = ORDER.indexOf(step);
  return (
    <div className="steps">
      <span>
        Step {at + 1} of {ORDER.length} · {NAMES[step]}
      </span>
      <span className="steps__bar" aria-hidden="true">
        {ORDER.map((name, index) => (
          <i key={name} className={index < at ? 'is-done' : index === at ? 'is-current' : undefined} />
        ))}
      </span>
    </div>
  );
}

function Account({ onCreated, onSignIn }: { onCreated: (kit: Kit) => void; onSignIn: () => void }) {
  const [server, setServer] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [score, setScore] = useState(0);
  const [policy, setPolicy] = useState('');
  const [differ, setDiffer] = useState(false);
  const [pair, setPair] = useState(false);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const serverRef = useRef<HTMLInputElement>(null);
  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const repeatRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let alive = true;
    if (!password) {
      setScore(0);
      return;
    }
    api
      .strength(password)
      .then(result => {
        if (!alive) return;
        setScore(result.score);
        if (result.meetsPolicy) setPolicy('');
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [password]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const rated = await api.strength(password);
    const weak = rated.tooShort
      ? 'Use at least 12 characters.'
      : rated.meetsPolicy
        ? ''
        : `This password is rated ${strengthWord(rated.score)}. Make it longer or add another unrelated word until it is rated Good.`;
    const mismatch = password !== repeat;
    const half = Boolean(email.trim()) && !server.trim();
    setPolicy(weak);
    setDiffer(mismatch);
    setPair(half);
    const first = half ? serverRef : weak ? passwordRef : mismatch ? repeatRef : null;
    if (first) return first.current?.focus();
    setBusy(true);
    setFailure('');
    try {
      const kit = await api.createAccount(password, server.trim() || null, email.trim() || null);
      setPassword('');
      setRepeat('');
      onCreated(kit);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="flow__col" onSubmit={submit} noValidate>
      <div className="flow__head">
        <h1 className="t-display" tabIndex={-1}>
          Create your account
        </h1>
        <p>Your vault is encrypted on this device before anything is sent to the server.</p>
      </div>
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
          value={server}
          onChange={event => setServer(event.target.value)}
        />
        <p className="field__hint">
          The Obsidian server that stores your encrypted vault. Leave it empty to keep the vault on this device only.
        </p>
      </div>
      <div className="field">
        <label className="field__label" htmlFor="email">
          Contact email (optional)
        </label>
        <input
          ref={emailRef}
          className="input"
          id="email"
          aria-invalid={pair || undefined}
          type="email"
          autoComplete="off"
          spellCheck={false}
          aria-describedby={pair ? 'email-hint email-error' : 'email-hint'}
          value={email}
          onChange={event => setEmail(event.target.value)}
        />
        <p className="field__hint" id="email-hint">
          Used only to warn you if someone starts recovering your account. It is not verified, and you do not sign in
          with it.
        </p>
        {pair && (
          <FieldError id="email-error">A contact email needs a server address. Add one, or clear the email.</FieldError>
        )}
      </div>
      <div className="field">
        <label className="field__label" htmlFor="new-password">
          Master password
        </label>
        <RevealInput
          id="new-password"
          noun="master password"
          inputRef={passwordRef}
          autoComplete="new-password"
          aria-describedby={policy ? 'password-hint password-error' : 'password-hint'}
          aria-invalid={Boolean(policy) || undefined}
          value={password}
          onChange={event => setPassword(event.target.value)}
        />
        {score > 0 && (
          <span>
            <Strength score={score} />
          </span>
        )}
        <p className="field__hint" id="password-hint">
          At least 12 characters, rated Good or Strong. Several unrelated words work well; digits and symbols are not
          required.
        </p>
        {policy && <FieldError id="password-error">{policy}</FieldError>}
      </div>
      <div className="field">
        <label className="field__label" htmlFor="repeat-password">
          Repeat master password
        </label>
        <input
          ref={repeatRef}
          className="input t-secret"
          id="repeat-password"
          type="password"
          autoComplete="new-password"
          spellCheck={false}
          aria-invalid={differ || undefined}
          value={repeat}
          onChange={event => setRepeat(event.target.value)}
        />
        {differ && <FieldError>The two passwords are different.</FieldError>}
      </div>
      <div className="banner status--info">
        <Icon name="status.info" />
        <span>
          Your master password is never sent to the server. If you forget it, you need the recovery kit from the next
          step.
        </span>
      </div>
      {failure && <FieldError>{failure}</FieldError>}
      <div className="flow__actions">
        <button type="submit" className="btn btn--primary btn--block" disabled={busy} aria-busy={busy}>
          {busy && <Spinner />}
          Continue
        </button>
        <button type="button" className="btn btn--ghost btn--block" onClick={onSignIn}>
          I already have an account
        </button>
      </div>
    </form>
  );
}

function KitSheet({ kit, print }: { kit: Kit; print?: boolean }) {
  const groups = kit.secretKey.split('-');
  return (
    <figure
      className={print ? 'kit-sheet kit-print' : 'kit-sheet'}
      data-theme={print ? 'snow' : undefined}
      aria-label={print ? undefined : 'Recovery kit preview'}
      aria-hidden={print || undefined}
    >
      <div className="kit-sheet__head">
        <Mark size={20} />
        Obsidian recovery kit
      </div>
      <dl>
        <div>
          <dt>Account ID</dt>
          <dd className="key key--id">
            {groupAccountId(kit.account).map((group, index) => (
              <span key={`a${index}`}>{group}</span>
            ))}
          </dd>
        </div>
        {kit.server && (
          <div>
            <dt>Server</dt>
            <dd className="ident">{kit.server}</dd>
          </div>
        )}
        {kit.email && (
          <div>
            <dt>Contact email</dt>
            <dd className="ident">{kit.email}</dd>
          </div>
        )}
        <div>
          <dt>Secret Key</dt>
          <dd className="key key--secret">
            {groups.flatMap((group, index) => {
              const part = <span key={`g${index}`}>{index < groups.length - 1 ? `${group}-` : group}</span>;
              return index === 5 ? [<span key="break" />, part] : [part];
            })}
          </dd>
        </div>
        <div>
          <dt>Recovery Key</dt>
          <dd className="key">
            {kit.recoveryKey.split('-').map((group, index) => (
              <span key={`r${index}`}>{group}</span>
            ))}
          </dd>
        </div>
      </dl>
    </figure>
  );
}

export function resumeLine(created: number | null) {
  const made = created
    ? ` on ${new Date(created * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}`
    : '';
  return `These are the same keys that were made when you created the account${made}.`;
}

type DiscardState = 'idle' | 'busy' | 'failed';

function KitStep({
  kit,
  saved,
  discard,
  onSaved,
  onBack,
  onNext
}: {
  kit: Kit;
  saved: string;
  discard: DiscardState;
  onSaved: (how: string) => void;
  onBack: (() => void) | null;
  onNext: () => void;
}) {
  const [missing, setMissing] = useState(false);
  const [failure, setFailure] = useState('');
  const busy = discard === 'busy';
  const done = (how: string) => {
    onSaved(how);
    setMissing(false);
  };
  return (
    <div className="flow__col flow__col--split">
      <div className="stack stack--24">
        {!onBack && (
          <div className="banner status--neutral" role="note">
            <Icon name="state.pending" />
            <span>
              <strong>Obsidian locked before this kit was saved.</strong> {resumeLine(kit.created)}
            </span>
          </div>
        )}
        <div className="flow__head">
          <h1 className="t-display" tabIndex={-1}>
            Save your recovery kit
          </h1>
          <p>The kit holds your Account ID and two keys made on this device. The server never receives either key.</p>
        </div>
        <ul className="def-list">
          <li>
            <Icon name="field.username" />
            <div>
              <strong>Account ID</strong>
              <span>Names your account when you sign in on a new device. There is no sign-in by email.</span>
            </div>
          </li>
          <li>
            <Icon name="item.passkey" />
            <div>
              <strong>Secret Key</strong>
              <span>Needed once, together with your master password, when you sign in on a new device.</span>
            </div>
          </li>
          <li>
            <Icon name="item.recovery-codes" />
            <div>
              <strong>Recovery Key</strong>
              <span>
                Recovers your account by itself if you forget your master password. Keep it where only you can reach it.
              </span>
            </div>
          </li>
        </ul>
        <div className="banner status--warning">
          <Icon name="status.warning" />
          <span>
            If you forget your password and have neither this kit nor a signed-in device, nobody can restore your
            account: not Scala Studios, and not the person who runs your server. Obsidian staff will never ask for your
            Recovery Key.
          </span>
        </div>
        <div className="stack stack--8">
          <div className="cluster">
            <button
              type="button"
              className={saved ? 'btn' : 'btn btn--primary'}
              disabled={busy}
              onClick={async () => {
                setFailure('');
                try {
                  if (await api.saveKit()) done('Saved as a text file');
                } catch (error) {
                  setFailure(errorText(error));
                }
              }}
            >
              <Icon name="action.download" />
              Save kit
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => {
                window.print();
                done('Sent to the printer');
              }}
            >
              <Icon name="action.print" />
              Print
            </button>
          </div>
          <p role="status">{saved && <Status kind="success" label={saved} />}</p>
          {missing && <FieldError>Save or print the kit before you continue.</FieldError>}
          {failure && <FieldError>{failure}</FieldError>}
          {discard === 'failed' && (
            <FieldError id="discard-error">Couldn’t discard this account. Select Back to try again.</FieldError>
          )}
        </div>
        <div className="cluster">
          {onBack && (
            <button
              type="button"
              className="btn"
              aria-busy={busy}
              aria-disabled={busy}
              aria-describedby={discard === 'failed' ? 'discard-error' : undefined}
              onClick={onBack}
            >
              {busy && <Spinner />}
              Back
            </button>
          )}
          <button
            type="button"
            className={saved ? 'btn btn--primary' : 'btn'}
            disabled={busy}
            onClick={() => (saved ? onNext() : setMissing(true))}
          >
            I saved it, continue
          </button>
        </div>
        {!onBack && (
          <p className="c-secondary">
            These keys stay on this device until you confirm you saved them. This screen comes back each time you
            unlock.
          </p>
        )}
      </div>
      <KitSheet kit={kit} />
      <KitSheet kit={kit} print />
    </div>
  );
}

function host(server: string | null) {
  try {
    return server ? new URL(server).host : '';
  } catch {
    return server ?? '';
  }
}

function Confirm({ kit, onBack, onConfirmed }: { kit: Kit; onBack: () => void; onConfirmed: () => void }) {
  const [tail, setTail] = useState('');
  const [wrong, setWrong] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const keepLocal = async () => {
    setBusy(true);
    try {
      await api.confirmKit(true);
      onConfirmed();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  };
  const input = useRef<HTMLInputElement>(null);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const expected = formatRecoveryKey(kit.recoveryKey).slice(-4);
    const ok = formatRecoveryKey(tail) === expected;
    setWrong(!ok);
    if (!ok) return input.current?.select();
    setBusy(true);
    setFailure('');
    try {
      await api.confirmKit();
      onConfirmed();
    } catch (error) {
      setFailure(errorCode(error) === 'unreachable' ? `${host(kit.server)} could not be reached.` : errorText(error));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="flow__col" onSubmit={submit} noValidate>
      <div className="flow__head">
        <h1 className="t-display" tabIndex={-1}>
          Check your kit
        </h1>
        <p>
          Open the kit you saved and enter the last four characters of the Recovery Key. This confirms the copy is
          readable.
        </p>
      </div>
      <div className="field">
        <label className="field__label" htmlFor="tail">
          Last four characters of the Recovery Key
        </label>
        <input
          ref={input}
          className="input key-input"
          id="tail"
          type="text"
          maxLength={4}
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="characters"
          aria-describedby={wrong ? 'tail-error' : undefined}
          aria-invalid={wrong || undefined}
          style={{ maxWidth: 120 }}
          value={tail}
          onChange={event => setTail(event.target.value)}
        />
        {wrong && (
          <FieldError id="tail-error">
            That does not match your Recovery Key. Check the last group in your kit.
          </FieldError>
        )}
      </div>
      {failure && (
        <div className="banner status--danger" role="alert">
          <Icon name="status.danger" />
          <span>
            <strong>The server did not register your account.</strong> {failure} Your vault is ready on this device. Try
            again, or continue on this device and connect to the server later in Settings › Security.
          </span>
        </div>
      )}
      <div className="cluster">
        {failure ? (
          <button type="button" className="btn" disabled={busy} onClick={keepLocal}>
            Continue on this device
          </button>
        ) : (
          <button type="button" className="btn" onClick={onBack}>
            Show the kit again
          </button>
        )}
        <button type="submit" className="btn btn--primary" disabled={busy} aria-busy={busy}>
          {busy && <Spinner />}
          {failure ? 'Try again' : 'Confirm'}
        </button>
      </div>
    </form>
  );
}

function Welcome({ onCreate, onSignIn }: { onCreate: () => void; onSignIn: () => void }) {
  return (
    <main className="flow stage stage--welcome">
      <div className="flow__main flow__main--center">
        <div className="flow__col">
          <div className="stage__who">
            <StageLogo />
            <h1 className="stage__word">
              <span className="sr-only">Obsidian</span>
            </h1>
            <p className="stage__account">Your secrets. Your control.</p>
          </div>
          <div className="flow__actions">
            <StageKey autoFocus onClick={onCreate}>
              Create a vault
            </StageKey>
            <button type="button" className="btn btn--ghost stage__link" onClick={onSignIn}>
              I already have an account
            </button>
          </div>
        </div>
      </div>
    </main>
  );
}

export function Onboarding({
  resume,
  welcome,
  onSignIn,
  onLock,
  onDone
}: {
  resume?: Kit | null;
  welcome: boolean;
  onSignIn: () => void;
  onLock: () => void;
  onDone: () => void;
}) {
  const [greeting, setGreeting] = useState(welcome);
  const [step, setStep] = useState<Step>(resume ? 'kit' : 'account');
  const [kit, setKit] = useState<Kit | null>(resume ?? null);
  const [saved, setSaved] = useState('');
  const [discard, setDiscard] = useState<DiscardState>('idle');
  const [restoring, setRestoring] = useState(false);
  const main = useRef<HTMLElement>(null);
  const startOver = async () => {
    setDiscard('busy');
    try {
      await api.discardAccount();
      setDiscard('idle');
      setKit(null);
      setSaved('');
      setStep('account');
    } catch {
      setDiscard('failed');
    }
  };
  const leaveKit = () => {
    if (discard === 'busy') return;
    if (!saved) return void startOver();
    openDialog({
      title: 'Go back and start over?',
      body: () => (
        <div className="stack stack--8">
          <p>Going back makes new keys, so the kit you saved will not open the new account.</p>
          <p className="c-secondary">Delete the saved kit after you go back, then save the new one.</p>
        </div>
      ),
      actions: close => (
        <>
          <button type="button" className="btn" data-autofocus onClick={close}>
            Stay here
          </button>
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => {
              close();
              void startOver();
            }}
          >
            Go back
          </button>
        </>
      )
    });
  };
  useEffect(() => {
    main.current?.querySelector<HTMLElement>('h1')?.focus();
  }, [step, greeting]);
  if (greeting) return <Welcome onCreate={() => setGreeting(false)} onSignIn={onSignIn} />;
  return (
    <div className="flow">
      <FlowBar label="New account">
        <Steps step={step} />
      </FlowBar>
      <main className="flow__main" ref={main}>
        {step === 'account' && (
          <Account
            onSignIn={onSignIn}
            onCreated={created => {
              setKit(created);
              setStep('kit');
            }}
          />
        )}
        {step === 'kit' && kit && (
          <KitStep
            kit={kit}
            saved={saved}
            discard={discard}
            onSaved={setSaved}
            onBack={resume ? null : leaveKit}
            onNext={() => {
              setDiscard('idle');
              setStep('confirm');
            }}
          />
        )}
        {step === 'confirm' && kit && (
          <Confirm
            kit={kit}
            onBack={() => setStep('kit')}
            onConfirmed={() => {
              setKit(null);
              setStep('theme');
            }}
          />
        )}
        {step === 'theme' && (
          <div className="flow__col flow__col--picker">
            <div className="flow__head">
              <h1 className="t-display" tabIndex={-1}>
                Choose a theme
              </h1>
              <p>Pick one for light and one for dark. You can change them later in Settings › Appearance.</p>
            </div>
            <ThemePicker />
            <div className="cluster">
              <button type="button" className="btn btn--primary" onClick={() => setStep('import')}>
                Continue
              </button>
            </div>
          </div>
        )}
        {step === 'import' &&
          (restoring ? (
            <RestoreBackup onLock={onLock} onCancel={() => setRestoring(false)} onDone={onDone} />
          ) : (
            <ImportFlow onDone={onDone} onBackup={() => setRestoring(true)} skip={{ label: 'Skip for now' }} />
          ))}
      </main>
    </div>
  );
}
