import { useEffect, useRef, useState } from 'react';
import { api, isAppError, type OpenObsidianStatus } from '../api';
import { Icon, Spinner } from '../kit/visual';

function shortcutError(error: unknown) {
  const reason = isAppError(error) && (error.code === 'failed' ? error.message : error.code);
  switch (reason) {
    case 'cancelled':
      return 'Shortcut setup was cancelled.';
    case 'refused':
      return 'Permission to set up the shortcut was denied.';
    case 'unsupported':
      return 'Your desktop doesn’t support global shortcuts.';
    case 'ended':
      return 'The shortcut session ended.';
    case 'bind-already-attempted':
      return 'Setup already ran in this session.';
    case 'busy':
      return 'Your desktop is busy. Try again in a moment.';
    case 'timed-out':
      return 'Your desktop took too long to respond.';
    case 'missing-parent':
    case 'wayland-parent-failed':
      return 'Couldn’t open shortcut setup for this window.';
    case 'invalid-reply':
    case 'portal-failure':
      return 'Your desktop couldn’t complete shortcut setup.';
    default:
      return 'Couldn’t reach your desktop’s shortcut service.';
  }
}

const commands = {
  check: api.admitShortcutSettings,
  setup: api.setupOpenObsidian,
  resume: api.resumeShortcutSession
};

type Action = keyof typeof commands;

const progress = {
  check: 'Checking shortcut…',
  setup: 'Choose a shortcut in the system dialog…',
  resume: 'Starting shortcut session…'
};

function shortcutAction(
  status: OpenObsidianStatus | undefined,
  failure: string
): { action: Action; label: string; message: string } | undefined {
  if (!status?.settingsFlow || status.parent === 'missingWindow' || status.actionId !== 'open-obsidian') {
    return { action: 'check', label: 'Try again', message: failure || 'Shortcut settings are unavailable.' };
  }
  if (status.session === 'ended') {
    return { action: 'resume', label: 'Resume session', message: failure || 'The shortcut session ended.' };
  }
  if (status.session === 'starting') {
    return {
      action: 'resume',
      label: 'Restart session',
      message: failure || 'The shortcut service hasn’t responded yet.'
    };
  }
  if (status.savedTrigger?.trim() && !failure) return;
  if (status.bindAttempted) {
    return {
      action: 'resume',
      label: 'Restart session',
      message: failure || 'Your desktop didn’t report a shortcut. Restart the session to try again.'
    };
  }
  return { action: 'setup', label: 'Set up shortcut', message: failure };
}

export function OpenObsidianShortcut() {
  const [status, setStatus] = useState<OpenObsidianStatus>();
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(progress.check);
  const generation = useRef(0);

  async function run(action: Action) {
    const request = ++generation.current;
    setBusy(progress[action]);
    const error = await commands[action]().then(
      () => '',
      cause => (action === 'check' ? 'Couldn’t open shortcut settings.' : shortcutError(cause))
    );
    let next: OpenObsidianStatus | undefined;
    if (action !== 'check' || !error) {
      for (let attempt = 0; request === generation.current; attempt++) {
        next = await api.shortcutStatus().catch(() => undefined);
        if (next?.session !== 'starting' || error || attempt === 10) break;
        if (request !== generation.current) return;
        setBusy(progress.resume);
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    }
    if (request !== generation.current) return;
    setStatus(next);
    setFailure(error || (next ? '' : 'Couldn’t check the shortcut.'));
    setBusy('');
  }

  useEffect(() => {
    void run('check');
    return () => {
      generation.current++;
      void api.releaseShortcutSettings().catch(() => {});
    };
  }, []);

  const saved = status?.actionId === 'open-obsidian' && status.savedTrigger?.trim();
  const next = shortcutAction(status, failure);
  return (
    <div className="setting">
      <Icon name="action.open-app" size={20} />
      <div className="setting__body">
        <span className="setting__title">Open Obsidian</span>
        <span className="setting__desc" id="shortcut-description">
          Show the window from any app without unlocking your vault.
        </span>
        <span className="t-body-sm" id="shortcut-status" aria-live="polite" aria-atomic="true">
          {busy || next?.message}
          {saved && (
            <>
              {' '}
              Saved shortcut:{' '}
              <kbd className="t-code" dir="auto">
                {saved}
              </kbd>
            </>
          )}
        </span>
      </div>
      {next && (
        <button
          type="button"
          className="btn"
          aria-describedby="shortcut-description shortcut-status"
          disabled={!!busy}
          aria-busy={!!busy}
          onClick={() => run(next.action)}
        >
          {busy && <Spinner />}
          {busy && !status ? 'Checking…' : next.label}
        </button>
      )}
    </div>
  );
}
