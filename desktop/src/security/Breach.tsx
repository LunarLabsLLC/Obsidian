import type { BreachPlan } from '../api';
import { openDialog } from '../kit/overlay';
import { Icon, Status } from '../kit/visual';
import { plural } from './model';

export const HIBP = 'https://api.pwnedpasswords.com';

export type Answer = 'pending' | 'on' | 'off';

export type Run = { state: 'running' } | { state: 'done' | 'failed'; answered: number; lookups: number } | null;

export function sourceName(plan: BreachPlan | null) {
  if (!plan || plan.source === HIBP) return 'Have I Been Pwned';
  try {
    return new URL(plan.source).host;
  } catch {
    return plan.source;
  }
}

export function explainBreach(plan: BreachPlan | null) {
  const service = sourceName(plan);
  const mirror = service !== 'Have I Been Pwned';
  const steps = [
    'On this device, Obsidian turns each password into a SHA-1 hash, a fixed-length fingerprint of 40 characters.',
    `It sends only the first 5 characters of that hash, for example 5BAA6, to ${service}.`,
    'The service answers with every leaked hash that starts with those 5 characters. Obsidian asks for a padded answer, so its size gives less away.',
    'Obsidian looks for the full hash in that answer, here on this device. The service never learns which one was yours, or whether any matched.'
  ];
  openDialog({
    title: 'How the breach check works',
    wide: true,
    body: () => (
      <div className="stack stack--16">
        <ol className="facts">
          {steps.map((text, index) => (
            <li key={text}>
              <span className="count" aria-hidden="true">
                {index + 1}
              </span>
              <span>{text}</span>
            </li>
          ))}
        </ol>
        <div className="banner status--neutral" role="note">
          <Icon name="status.info" />
          <span>
            <strong>What the service can see: </strong>
            for each lookup, those 5 characters, the time and this device's network address. It also sees how many
            lookups there are, about one for each different password, and could tell when the same set is checked again.
            It never gets a password, a full hash, a site, a username or your account.
          </span>
        </div>
        <p className="c-secondary t-body-sm">
          {mirror
            ? `This check is pointed at ${service}, a copy of the list. Have I Been Pwned is not contacted.`
            : 'On a self-hosted server, the admin can point this check at their own copy of the list or turn it off for everyone.'}
        </p>
        <p className="c-secondary t-body-sm">
          Each lookup is one GET request to {service}, with the header add-padding: true, sent by Obsidian on this
          device and named obsidian-desktop in its user agent.
        </p>
      </div>
    ),
    actions: close => (
      <button type="button" className="btn btn--primary" data-autofocus onClick={close}>
        Close
      </button>
    )
  });
}

export function FirstRunNotice({
  plan,
  onStart,
  onLeaveOff
}: {
  plan: BreachPlan | null;
  onStart: () => void;
  onLeaveOff: () => void;
}) {
  const service = sourceName(plan);
  return (
    <div className="banner status--info sc__hold" role="status">
      <Icon name="finding.breached" />
      <div className="stack stack--8">
        <span>
          <strong>The breach check has not run yet.</strong> It compares your passwords with the {service} list of
          leaked passwords. Only the first 5 characters of each password's SHA-1 hash leave this device, in{' '}
          {plan ? plural(plan.lookups, 'lookup') : 'one lookup for each different password'}. Nothing is sent until you
          choose here.
        </span>
        <span className="cluster cluster--wrap">
          <button type="button" className="btn btn--primary" onClick={onStart}>
            Start checking
          </button>
          <button type="button" className="btn" onClick={onLeaveOff}>
            Leave it off
          </button>
          <button type="button" className="btn btn--quiet" onClick={() => explainBreach(plan)}>
            How it works
          </button>
        </span>
      </div>
    </div>
  );
}

export function BreachNote({
  plan,
  answer,
  run,
  onRun,
  onTurnOff,
  onTurnOn
}: {
  plan: BreachPlan | null;
  answer: Answer;
  run: Run;
  onRun: () => void;
  onTurnOff: () => void;
  onTurnOn: () => void;
}) {
  const service = sourceName(plan);
  const on = answer === 'on';
  const running = on && run?.state === 'running';
  const failed = on && run?.state === 'failed';
  const badge = !on
    ? { kind: 'neutral' as const, label: 'Breach check off' }
    : running
      ? { kind: 'info' as const, label: 'Breach check running' }
      : failed
        ? { kind: 'warning' as const, label: 'Breach check did not finish' }
        : { kind: 'success' as const, label: 'Breach check on' };
  const text = !on
    ? 'No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
    : running
      ? `${service} is answering ${plural(plan?.lookups ?? 0, 'lookup')}. You can keep working. The check stops if Obsidian locks.`
      : run?.state === 'failed'
        ? `${service} stopped answering after ${run.answered} of ${plural(run.lookups, 'lookup')}. The passwords behind the other ${run.lookups - run.answered} were not checked. Nothing in your vault changed.`
        : run?.state === 'done'
          ? `This run sent ${plural(run.lookups, 'lookup')} to ${service}. Only the first 5 characters of each password's SHA-1 hash leave this device.`
          : `Checking against ${service}. Only the first 5 characters of each password's SHA-1 hash leave this device.`;
  return (
    <div className="sc__note">
      <Status kind={badge.kind} label={badge.label} />
      <span className="c-secondary">{text}</span>
      <span className="cluster">
        <button type="button" className="btn" onClick={() => explainBreach(plan)}>
          How it works
        </button>
        {on && !running && (
          <button type="button" className="btn" onClick={onRun}>
            {failed ? 'Try again' : 'Check now'}
          </button>
        )}
        {!running && (
          <button type="button" className="btn" onClick={on ? onTurnOff : onTurnOn}>
            {on ? 'Turn off' : 'Turn on'}
          </button>
        )}
      </span>
    </div>
  );
}
