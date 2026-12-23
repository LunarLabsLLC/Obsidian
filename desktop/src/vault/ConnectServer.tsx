import { type FormEvent, useState } from 'react';
import { api, errorCode, errorText } from '../api';
import { Field, FieldError, RevealInput } from '../kit/controls';
import { announce, openDialog } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';

function ConnectForm({ close, onConnected }: { close: () => void; onConnected: () => void }) {
  const [server, setServer] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [warned, setWarned] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (!server.trim() || !password) {
      return setFailure('Enter the server address and your master password.');
    }
    setBusy(true);
    setFailure('');
    try {
      await api.connectServer(server.trim(), email.trim() || null, warned, password);
      setPassword('');
      close();
      announce('Connected to the server');
      onConnected();
    } catch (error) {
      const code = errorCode(error);
      if (code === 'restored-vaults-need-updates') {
        setWarned(true);
        return setFailure(
          'A backup added vaults here, and Obsidian 1.0.0 can’t sign in to such an account. Update Obsidian on all your devices, then select Connect again.'
        );
      }
      setFailure(
        code === 'wrong-password'
          ? 'That password did not unlock this vault. Check Caps Lock and your keyboard layout.'
          : errorText(error)
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="stack stack--16" id="connect" onSubmit={submit} noValidate>
      <p className="c-secondary">
        Your vault is encrypted on this device before anything is sent to the server. Once connected, it syncs and you
        can sign in on other devices.
      </p>
      <Field label="Server address" id="connect-server">
        <input
          className="input ident"
          id="connect-server"
          type="url"
          placeholder="https://"
          autoComplete="off"
          spellCheck={false}
          autoFocus
          disabled={busy}
          value={server}
          onChange={event => setServer(event.target.value)}
        />
      </Field>
      <Field
        label="Contact email (optional)"
        id="connect-email"
        hint="Used only to warn you if someone starts recovering your account. It is not verified, and you do not sign in with it."
      >
        <input
          className="input"
          id="connect-email"
          type="email"
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
          value={email}
          onChange={event => setEmail(event.target.value)}
        />
      </Field>
      <Field label="Master password" id="connect-password">
        <RevealInput
          id="connect-password"
          noun="master password"
          autoComplete="current-password"
          disabled={busy}
          value={password}
          onChange={event => setPassword(event.target.value)}
        />
      </Field>
      {busy && (
        <p className="cluster c-secondary t-body-sm" role="status">
          <Spinner />
          Connecting to the server
        </p>
      )}
      {failure && <FieldError>{failure}</FieldError>}
      <div className="banner status--neutral" role="note">
        <Icon name="key.keyboard" />
        <span>
          Signing in on another device asks for your Account ID and Secret Key. Both are in the recovery kit you saved
          for this vault, and the Account ID is under Settings › Security.
        </span>
      </div>
    </form>
  );
}

export function connectServer(onConnected: () => void) {
  openDialog({
    title: 'Connect to a server',
    body: close => <ConnectForm close={close} onConnected={onConnected} />,
    actions: close => (
      <>
        <button type="button" className="btn" onClick={close}>
          Cancel
        </button>
        <button type="submit" form="connect" className="btn btn--primary">
          Connect
        </button>
      </>
    )
  });
}
