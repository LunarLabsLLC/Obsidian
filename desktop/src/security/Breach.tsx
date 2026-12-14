import { type BreachPlan, type BreachProgress, type BreachRunStatus, serverHost } from '../api';
import { openDialog } from '../kit/overlay';
import { Icon, Status } from '../kit/visual';
import { plural } from './model';

type Answer = BreachPlan['consent'];

export type Run =
  | { state: 'running'; progress: BreachProgress | null }
  | { state: 'done' | 'failed'; answered: number; lookups: number }
  | { state: 'blocked'; here?: boolean }
  | null;

export function mirrorName(plan: BreachPlan | null) {
  const pinned = plan?.pinned;
  return pinned && pinned !== 'off' && pinned !== 'hibp' ? serverHost(pinned) : null;
}

export function serverOff(plan: BreachPlan | null) {
  return plan?.pinned === 'off';
}

export function sourceName(plan: BreachPlan | null) {
  return mirrorName(plan) ?? 'Have I Been Pwned';
}

export function refusedHere(plan: BreachPlan | null, run: Run, answer: Answer) {
  if (answer === 'off') return false;
  return Boolean(plan?.refused) || (run?.state === 'blocked' && Boolean(run.here));
}

export function refusedSaid(plan: BreachPlan | null) {
  return `Breach check stopped before connecting. ${
    mirrorName(plan) ? 'The list set by your server' : `The address for ${sourceName(plan)}`
  } leads to this device. No part of any password was sent.`;
}

export function explainBreach(plan: BreachPlan | null, server: string | null) {
  const service = plan?.unknown ? 'the list your server chooses' : sourceName(plan);
  const mirror = mirrorName(plan);
  const steps = [
    'On this device, Obsidian turns each password into a SHA-1 hash, a fixed-length fingerprint of 40 characters.',
    `It sends only the first 5 characters of that hash, for example 5BAA6, to ${service}.`,
    'The service answers with the remaining 35 characters of every leaked hash that starts with those 5 characters. Obsidian asks for a padded answer, so its size gives less away.',
    'Obsidian looks for the rest of your hash in that answer, here on this device. The service never learns which one was yours, or whether any matched.'
  ];
  openDialog({
    title: 'How the breach check works',
    wide: true,
    body: () => (
      <div className="stack stack--16">
        {(mirror || serverOff(plan)) && (
          <p className="c-secondary t-body-sm">
            {mirror && server
              ? `The admin of ${server} pointed this check at ${mirror}, their own copy of the list. Have I Been Pwned is not contacted. Whoever runs ${mirror} may also run ${server}, so unlike a lookup to a service that does not know you, these lookups can be tied to your account by their address and their time.`
              : mirror
                ? `This check is pointed at ${mirror}, a copy of the list. Have I Been Pwned is not contacted.`
                : `The admin of ${server ?? 'this server'} turned this check off for everyone on that server, so none of this happens.`}
          </p>
        )}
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
            It sees that the request comes from Obsidian: the user agent is the bare name obsidian-desktop, with no
            version and nothing about this computer. Obsidian never sends it a password, a full hash, a site, a username
            or your account.
          </span>
        </div>
        {!mirror && !serverOff(plan) && (
          <p className="c-secondary t-body-sm">
            On a self-hosted server, the admin can point this check at their own copy of the list or turn it off for
            everyone.
          </p>
        )}
        <p className="c-secondary t-body-sm">
          Each lookup is one GET request to {service}, with the header add-padding: true, sent by Obsidian on this
          device.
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
  server,
  busy,
  onStart,
  onLeaveOff
}: {
  plan: BreachPlan;
  server: string | null;
  busy: boolean;
  onStart: () => void;
  onLeaveOff: () => void;
}) {
  const mirror = mirrorName(plan);
  const list =
    mirror && server
      ? `a list of leaked passwords at ${plan.source}, chosen by the admin of ${server}`
      : mirror
        ? `a list of leaked passwords at ${plan.source}`
        : 'the Have I Been Pwned list of leaked passwords';
  return (
    <div className="banner status--info sc__hold" role="status">
      <Icon name="finding.breached" />
      <div className="stack stack--8">
        <span>
          <strong>
            {plan.consent === 'paused'
              ? 'The breach source changed.'
              : plan.consent === 'off'
                ? 'The breach check is off.'
                : 'The breach check has not run yet.'}
          </strong>{' '}
          It compares your passwords with {list}. Only the first 5 characters of each password's SHA-1 hash leave this
          device, in {plural(plan.lookups, 'lookup')}. Nothing about your passwords is sent until you choose here.
          Weekly checks are a separate choice.
        </span>
        <span className="cluster cluster--wrap">
          <button type="button" className="btn btn--primary" disabled={busy} onClick={onStart}>
            Start checking
          </button>
          <button type="button" className="btn" disabled={busy} onClick={onLeaveOff}>
            Leave it off
          </button>
          <button type="button" className="btn btn--quiet" onClick={() => explainBreach(plan, server)}>
            How it works
          </button>
        </span>
      </div>
    </div>
  );
}

export function BreachNote({
  plan,
  server,
  answer,
  run,
  covered,
  kept,
  busy,
  onRun,
  onTurnOff,
  onTurnOn,
  lastBreach,
  onWeekly
}: {
  plan: BreachPlan | null;
  server: string | null;
  answer: Answer;
  run: Run;
  covered: boolean;
  kept: boolean;
  busy: boolean;
  onRun: () => void;
  onTurnOff: () => void;
  onTurnOn: () => void;
  lastBreach: BreachRunStatus | null;
  onWeekly: (enabled: boolean) => void;
}) {
  const finished = lastBreach?.lastFinished == null ? null : new Date(lastBreach.lastFinished * 1000);
  const service = sourceName(plan);
  const mirror = mirrorName(plan);
  const off = serverOff(plan);
  const here = refusedHere(plan, run, answer);
  const on = (answer === 'on' || (answer !== 'off' && Boolean(plan?.unknown)) || here) && !off;
  const canSchedule = answer === 'on' && Boolean(plan?.source) && !off && !plan?.unknown && !here;
  const running = on && run?.state === 'running';
  const failed = on && run?.state === 'failed';
  const blocked = (on && run?.state === 'blocked') || (answer !== 'off' && Boolean(plan?.unknown)) || here;
  const where = mirror && server ? `${mirror}, set by the admin of ${server}` : service;
  const badge = !on
    ? { kind: 'neutral' as const, label: 'Breach check off' }
    : running
      ? { kind: 'info' as const, label: 'Breach check running' }
      : blocked
        ? { kind: 'warning' as const, label: 'Breach check did not run' }
        : failed
          ? { kind: 'warning' as const, label: 'Breach check did not finish' }
          : { kind: 'success' as const, label: 'Breach check on' };
  const text = off
    ? `Turned off for everyone on ${server ?? 'this server'} by its admin. No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.`
    : !on
      ? 'No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
      : running
        ? `Checking with ${service}. ${run.progress ? `${run.progress.answered} of ${plural(run.progress.lookups, 'lookup')} answered. ` : ''}You can keep working. The check stops if Obsidian locks.`
        : here
          ? mirror
            ? `${mirror}, set by the admin of ${server ?? 'your server'}, leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. Ask the admin to change that setting, then try again.`
            : `The address for ${service} leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. A network filter or DNS blocker can cause this. Allow ${serverHost(plan?.source ?? '')} there, then try again.`
          : blocked
            ? `Obsidian could not read the breach setting of ${server ?? 'your server'}, so it cannot tell which list to use. Nothing about your passwords has been sent.`
            : run?.state === 'failed' && run.answered === 0
              ? `${service} did not answer. 0 of ${plural(run.lookups, 'lookup')} answered. None of your passwords was checked${kept ? ' in this run' : ''}.`
              : run?.state === 'failed'
                ? `${service} stopped answering after ${run.answered} of ${plural(run.lookups, 'lookup')}. ${
                    run.lookups - run.answered === 1
                      ? 'The password behind the last lookup was not checked.'
                      : `The passwords behind the other ${run.lookups - run.answered} were not checked.`
                  } Nothing in your vault changed.`
                : run?.state === 'done' && !covered
                  ? 'Passwords changed since the last check. Check now to cover them.'
                  : run?.state === 'done'
                    ? `This run sent ${plural(run.lookups, 'lookup')} to ${where}. Only the first 5 characters of each password's SHA-1 hash leave this device.`
                    : `Checking against ${where}. Only the first 5 characters of each password's SHA-1 hash leave this device.`;
  return (
    <div className="sc__note">
      <Status kind={badge.kind} label={badge.label} />
      <span className="c-secondary">{text}</span>
      {(finished || (lastBreach?.incomplete && !failed && !running) || canSchedule) && (
        <div className="sc__schedule stack stack--8">
          {finished && (
            <span className="c-secondary">
              Last finished with {service}{' '}
              <time dateTime={finished.toISOString()}>
                {finished.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}
              </time>
            </span>
          )}
          {lastBreach?.incomplete && !failed && !running && (
            <span className="c-secondary">The most recent breach check did not finish.</span>
          )}
          {canSchedule && plan && (
            <>
              <span id="sc-weekly-disclosure" className="c-secondary">
                On this device, while Obsidian is unlocked, weekly checks send the first 5 characters of each password’s
                SHA-1 hash to {where}. The service can see your network address, lookup times and the number of lookups.
                It can recognize the same set of lookups across checks. The first automatic check is due seven days
                after you turn this on.
              </span>
              <div className="cluster t-body-sm">
                <label htmlFor="sc-weekly">Check weekly</label>
                <input
                  id="sc-weekly"
                  className="switch"
                  type="checkbox"
                  role="switch"
                  aria-describedby="sc-weekly-disclosure"
                  checked={plan.weekly}
                  disabled={busy || running}
                  onChange={event => onWeekly(event.currentTarget.checked)}
                />
              </div>
            </>
          )}
        </div>
      )}
      <span className="cluster cluster--wrap">
        <button type="button" className="btn" onClick={() => explainBreach(plan, server)}>
          How it works
        </button>
        {on && !running && (
          <button type="button" className="btn" disabled={busy} onClick={onRun}>
            {failed || blocked ? 'Try again' : 'Check now'}
          </button>
        )}
        {!off && !running && !plan?.unknown && (
          <button type="button" className="btn" disabled={busy} onClick={on ? onTurnOff : onTurnOn}>
            {on ? 'Turn off' : 'Turn on'}
          </button>
        )}
      </span>
    </div>
  );
}
