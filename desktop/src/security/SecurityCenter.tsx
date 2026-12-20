import { Fragment, type ReactNode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  api,
  type BreachPlan,
  type BreachProgress,
  errorCode,
  errorText,
  type SecurityCheck,
  type SecurityReport,
  type Snapshot
} from '../api';
import { announce, openDialog } from '../kit/overlay';
import { Icon, Status } from '../kit/visual';
import { formatDate } from '../vault/model';
import { ItemTile } from '../vault/Row';
import {
  BreachNote,
  FirstRunNotice,
  proxyNotice,
  type Run,
  refusedHere,
  refusedSaid,
  serverOff,
  usableAnswers
} from './Breach';
import {
  aside,
  byItem,
  CATEGORIES,
  type Category,
  type Finding,
  label,
  plural,
  reuseGroups,
  type Subject,
  sentence,
  severity,
  worstFirst
} from './model';

const SKELETONS: [number, number][] = [
  [40, 56],
  [56, 40],
  [36, 60],
  [48, 36],
  [44, 52]
];

function Empty({ title, text, action }: { title: string; text: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3 className="empty__title">{title}</h3>
      <p className="empty__text">{text}</p>
      {action}
    </div>
  );
}

function FindingRow({
  findings,
  detail,
  onOpen,
  onWebsite,
  onDismiss
}: {
  findings: Finding[];
  detail: string | null;
  onOpen: (handle: number) => void;
  onWebsite: (handle: number) => void;
  onDismiss: (finding: Finding) => void;
}) {
  const [first, ...rest] = findings;
  const { subject } = first;
  const dismissible = findings.filter(finding => finding.editable);
  const name = `More for ${subject.title}, ${label(first).toLowerCase()}`;
  const more = () =>
    openDialog({
      title: name,
      body: close => (
        <div className="stack stack--8 sc-actions">
          {subject.host && (
            <button
              type="button"
              className="btn btn--start"
              onClick={() => {
                close();
                onWebsite(subject.handle);
              }}
            >
              <Icon name="action.open" />
              Open website
              <span className="c-secondary">{subject.host}</span>
            </button>
          )}
          {dismissible.map(one => (
            <button
              key={one.check}
              type="button"
              className="btn btn--start"
              aria-describedby="sc-dismiss-hint"
              onClick={() => {
                close();
                onDismiss(one);
              }}
            >
              <Icon name="action.mute" />
              {findings.length > 1 ? `Dismiss “${label(one)}”` : 'Dismiss'}
            </button>
          ))}
          {dismissible.length > 0 && (
            <p id="sc-dismiss-hint" className="c-secondary t-body-sm">
              Hide until this password changes
            </p>
          )}
        </div>
      )
    });

  return (
    <li className="finding">
      <button type="button" className="finding__open" onClick={() => onOpen(subject.handle)}>
        <ItemTile item={subject} />
        <span className="finding__body">
          <span className="finding__title">
            <span>{subject.title}</span>
            <span className="finding__aside">{aside(first)}</span>
          </span>
          <span className="finding__line">
            <Status kind={severity(first.check)} label={label(first)} />
            {rest.map(extra => (
              <Status key={extra.check} kind={severity(extra.check)} label={label(extra)} />
            ))}
            {detail && <span className="c-secondary">{detail}</span>}
          </span>
        </span>
      </button>
      {(subject.host || dismissible.length > 0) && (
        <div className="finding__actions">
          <button type="button" className="icon-btn" aria-label={name} onClick={more}>
            <Icon name="action.more" />
          </button>
        </div>
      )}
    </li>
  );
}

export function SecurityCenter({
  snapshot,
  report,
  reportFailure,
  findings: all,
  found,
  refreshReport,
  server,
  visible,
  onOpenItem,
  onOpenWebsite,
  onLock
}: {
  snapshot: Snapshot;
  report: SecurityReport | null;
  reportFailure: string;
  findings: { active: Finding[]; dismissed: Finding[] };
  found: Map<number, Subject>;
  refreshReport: () => Promise<void>;
  server: string | null;
  visible: boolean;
  onOpenItem: (handle: number) => void;
  onOpenWebsite: (handle: number) => void;
  onLock: () => void;
}) {
  const [slow, setSlow] = useState(false);
  const [failure, setFailure] = useState('');
  const [cat, setCat] = useState<Category>('attention');
  const [plan, setPlan] = useState<BreachPlan | null>(null);
  const [disclose, setDisclose] = useState(false);
  const answer = plan?.consent ?? 'pending';
  const [run, setRun] = useState<Run>(null);
  const proxy = proxyNotice(plan, run, disclose);
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState<{ handle: number; check: SecurityCheck } | null>(null);
  const [feedback, setFeedback] = useState('');
  const pane = useRef<HTMLElement>(null);
  const undoButton = useRef<HTMLButtonElement>(null);
  const focusedDismissal = useRef<typeof last>(null);
  const ran = useRef(false);
  const weeklyChange = useRef(0);
  const mounted = useRef(false);
  const liveRegion = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const announceRun = (text: string) => {
    if (liveRegion.current) announce(text, liveRegion.current);
  };

  useEffect(() => {
    if (!visible || report || reportFailure) {
      setSlow(false);
      return;
    }
    const timer = setTimeout(() => setSlow(true), 200);
    return () => clearTimeout(timer);
  }, [visible, report, reportFailure]);

  useEffect(() => {
    if (!visible) return;
    const revision = weeklyChange.current;
    api
      .breachPlan()
      .then(fresh => {
        if (mounted.current && revision === weeklyChange.current) {
          setPlan(current => (fresh.unknown && ran.current && current ? current : fresh));
        }
      })
      .catch(error => {
        if (mounted.current && errorCode(error) === 'locked') onLock();
      });
  }, [visible, snapshot, onLock]);

  useEffect(() => {
    const region = liveRegion.current;
    if (!visible || !proxy || !region) return;
    announceRun(`Breach check did not run. ${proxy}`);
    return () => {
      region.textContent = '';
    };
  }, [visible, proxy]);

  const hasProgress = run?.state === 'running' && Boolean(run.progress);
  useEffect(() => {
    if (!hasProgress) return;
    const timer = setTimeout(() => announceRun('Breach check started.'), 200);
    return () => clearTimeout(timer);
  }, [hasProgress]);

  const focusPane = () => pane.current?.focus();

  const go = (next: Category) => {
    setCat(next);
    setLast(null);
    requestAnimationFrame(focusPane);
  };

  const check = async (approve = false) => {
    const source = plan?.source;
    if (busy || proxy || !plan || !source || (!approve && answer !== 'on')) return;
    setBusy(true);
    let fresh: BreachPlan;
    try {
      fresh = approve ? await api.setBreachConsent(source, plan.generation) : await api.breachPlan();
      if (!mounted.current) return;
      setPlan(fresh);
    } catch (error) {
      if (!mounted.current) return;
      setBusy(false);
      if (errorCode(error) === 'locked') return onLock();
      setRun({ state: 'blocked' });
      announce('Breach check stopped. Nothing was sent.');
      requestAnimationFrame(focusPane);
      return;
    }
    setBusy(false);
    if (fresh.unknown) {
      setRun({ state: 'blocked' });
      announce('Breach check stopped. Nothing was sent.');
      requestAnimationFrame(focusPane);
      return;
    }
    if (fresh.proxyRefused) {
      setRun(null);
      requestAnimationFrame(focusPane);
      return;
    }
    if (fresh.refused) {
      setRun({ state: 'blocked', here: true });
      announce(refusedSaid(fresh));
      requestAnimationFrame(focusPane);
      return;
    }
    if (serverOff(fresh)) {
      ran.current = false;
      setRun(null);
      announce('Nothing was sent. This server turns the breach check off for every account on it.');
      requestAnimationFrame(focusPane);
      return;
    }
    if (fresh.source !== source || fresh.consent !== 'on') {
      setRun(null);
      announce('Breach check paused. Review the source before starting.');
      requestAnimationFrame(focusPane);
      return;
    }
    setDisclose(false);
    setRun({ state: 'running', progress: null });
    requestAnimationFrame(focusPane);
    const latest: { progress: BreachProgress | null } = { progress: null };
    try {
      const result = await api.breachCheck(source, fresh.generation, progress => {
        if (!mounted.current) return;
        latest.progress = progress;
        setRun({ state: 'running', progress });
      });
      if (!mounted.current) return;
      const after = await api.breachPlan().catch(() => null);
      if (!mounted.current) return;
      if (after && !after.unknown && (!after.proxyRefused || result.proxyRefused)) setPlan(after);
      if (result.proxyRefused && result.source) {
        setRun({ state: 'proxy', source: result.source });
        requestAnimationFrame(focusPane);
        return;
      }
      if (!result.source) {
        if (result.pinned === 'off') {
          ran.current = false;
          setRun(null);
          announceRun('Nothing was sent. This server turns the breach check off for every account on it.');
        } else {
          setRun({ state: 'blocked' });
          announceRun('Breach check stopped. Nothing was sent.');
        }
        requestAnimationFrame(focusPane);
        return;
      }
      if (result.refused) {
        setRun({ state: 'blocked', here: true });
        announceRun(refusedSaid(after ?? plan));
        requestAnimationFrame(focusPane);
        return;
      }
      ran.current = true;
      setRun({
        state: result.finished ? 'done' : 'failed',
        answered: result.answered,
        lookups: result.lookups
      });
      const hidden = result.findings.filter(finding => finding.dismissed).length;
      announceRun(
        result.finished
          ? `Breach check finished. ${plural(result.findings.length - hidden, 'password')} found in the breach list${
              hidden ? `, ${hidden} dismissed` : ''
            }.`
          : `Breach check did not finish. ${usableAnswers(result)}`
      );
      await refreshReport();
    } catch (error) {
      if (!mounted.current) return;
      if (errorCode(error) === 'locked') return onLock();
      const progress = latest.progress;
      setRun(progress ? { state: 'failed', interrupted: true, ...progress } : { state: 'blocked' });
      announceRun(progress ? `Breach check did not finish. ${usableAnswers(progress)}` : 'Breach check stopped.');
      const after = await api.breachPlan().catch(() => null);
      if (mounted.current && after && !after.proxyRefused) setPlan(after);
    }
  };

  const retry = async () => {
    if (!proxy && answer === 'on' && plan?.source) return check();
    setBusy(true);
    const fresh = await api.breachPlan().catch(error => {
      if (errorCode(error) === 'locked') onLock();
      return null;
    });
    setBusy(false);
    if (fresh) setPlan(fresh);
    if (!fresh || fresh.unknown) {
      setRun({ state: 'blocked' });
      announce('Breach check stopped. Nothing was sent.');
    } else if (fresh.proxyRefused) {
      setRun(null);
      if (proxy && fresh.source === plan?.source) announceRun(`Breach check did not run. ${proxy}`);
    } else if (fresh.refused) {
      setRun({ state: 'blocked', here: true });
      announce(refusedSaid(fresh));
    } else if (serverOff(fresh)) {
      setRun(null);
      announce('Nothing was sent. This server turns the breach check off for every account on it.');
    } else if (fresh.consent === 'on') {
      setRun(null);
      announceRun('Settings checked. You can now run the breach check.');
    } else {
      setRun(null);
      announce(
        fresh.consent === 'off' && !disclose
          ? 'Nothing was sent. The breach check is off.'
          : 'Nothing was sent. Choose whether to start the breach check.'
      );
    }
    requestAnimationFrame(focusPane);
  };

  const setWeekly = async (enabled: boolean) => {
    if (!plan?.source || busy) return;
    weeklyChange.current += 1;
    setBusy(true);
    setFailure('');
    try {
      const fresh = await api.setWeeklyBreach(plan.source, plan.generation, enabled);
      if (mounted.current) setPlan(fresh);
    } catch (error) {
      if (!mounted.current) return;
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
      const fresh = await api.breachPlan().catch(() => null);
      if (mounted.current && fresh) setPlan(fresh);
    } finally {
      weeklyChange.current += 1;
      if (mounted.current) setBusy(false);
    }
  };

  const turnOff = async () => {
    if (!plan) return;
    setBusy(true);
    try {
      setPlan(await api.setBreachConsent(null, plan.generation));
      ran.current = false;
      setDisclose(false);
      setRun(null);
      await refreshReport();
      setFeedback('Breach check off.');
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  const dismiss = async (finding: Finding) => {
    try {
      await api.dismissFinding(finding.subject.handle, finding.check);
      setLast({ handle: finding.subject.handle, check: finding.check });
      await refreshReport();
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    }
  };

  const show = async (finding: Finding) => {
    const { subject, check } = finding;
    try {
      await api.showFinding(subject.handle, check);
      setLast(null);
      await refreshReport();
      setFeedback(`Dismissal removed: ${subject.title}, ${label(finding).toLowerCase()}.`);
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    }
  };

  const titleOf = (handle: number) => found.get(handle)?.title;
  const off = serverOff(plan);
  const cannotRun = Boolean(proxy) || (answer !== 'off' && Boolean(plan?.unknown)) || refusedHere(plan, run, answer);
  const showDisclosure =
    Boolean(plan?.source) &&
    !plan?.refused &&
    !off &&
    !cannotRun &&
    (answer === 'pending' || answer === 'paused' || (answer === 'off' && disclose));
  const notice = plan && (
    <FirstRunNotice
      plan={plan}
      server={server}
      busy={busy}
      onStart={() => void check(true)}
      onLeaveOff={() => void turnOff()}
    />
  );
  const lastBreach = report?.lastBreach?.source === plan?.source ? (report?.lastBreach ?? null) : null;
  const covered = report?.unchecked === 0;
  const lastFinished = lastBreach?.lastFinished;
  const showBreaches = (answer === 'on' || cannotRun) && !off;
  const running = showBreaches && run?.state === 'running';
  const unrun =
    !showBreaches || running
      ? ''
      : cannotRun || run?.state === 'blocked'
        ? 'did not run'
        : run?.state === 'failed' || lastBreach?.incomplete
          ? 'did not finish'
          : '';
  const finished = answer === 'on' && !off && !running && !unrun && lastFinished != null;
  const outdated = finished && !covered;
  const completeCoverage = finished && covered;
  const needsBreachCheck = showBreaches && !running && !completeCoverage;
  const loading = !report;
  const dismissed = all.dismissed;
  const undo =
    last && dismissed.find(finding => finding.subject.handle === last.handle && finding.check === last.check);

  useLayoutEffect(() => {
    if (!feedback) return;
    if (visible) pane.current?.focus();
    else setFeedback('');
  }, [feedback, visible]);

  useLayoutEffect(() => {
    if (!undo?.editable || focusedDismissal.current === last) return;
    focusedDismissal.current = last;
    if (visible) undoButton.current?.focus();
  }, [last, undo?.editable, visible]);

  const active = showBreaches ? all.active : all.active.filter(finding => finding.check !== 'breached');
  const inCheck = (id: SecurityCheck) => active.filter(finding => finding.check === id);
  const grouped = byItem(active);
  const checked = report?.checked ?? 0;

  const count = (id: Category) => {
    if (loading) return 0;
    if (id === 'attention') return grouped.length;
    if (id === 'hidden') return dismissed.length;
    return inCheck(id).length;
  };

  const nothingFound = () => {
    if (dismissed.length) return allDismissed();
    if (completeCoverage) {
      const local = checked === 1 ? 'Your password is not' : `None of your ${plural(checked, 'password')} is`;
      return (
        <Empty
          title="Nothing to do here"
          text={`${local} weak or reused. No matches in the breach list when checked on ${formatDate(lastFinished)}.`}
        />
      );
    }
    return (
      <Empty
        title="No weak or reused passwords"
        text={
          running
            ? 'You can keep working while Obsidian checks the breach list.'
            : 'Obsidian cannot say whether a password has leaked.'
        }
        action={
          needsBreachCheck && (
            <button type="button" className="btn" onClick={() => go('breached')}>
              Go to Found in a breach
            </button>
          )
        }
      />
    );
  };

  const rows = (findings: Finding[][]) => (
    <ul className="sc__list">
      {findings.map(group => (
        <FindingRow
          key={group[0].subject.handle}
          findings={group}
          detail={sentence(group[0], titleOf)}
          onOpen={onOpenItem}
          onWebsite={onOpenWebsite}
          onDismiss={finding => void dismiss(finding)}
        />
      ))}
    </ul>
  );

  const allDismissed = (id?: SecurityCheck) => {
    const hidden = id ? dismissed.filter(finding => finding.check === id) : dismissed;
    return hidden.length ? (
      <Empty
        title="Nothing left to do here"
        text={`Everything Obsidian found${id ? ' here' : ''} is dismissed: ${plural(hidden.length, 'finding')}.`}
        action={
          <button type="button" className="btn" onClick={() => go('hidden')}>
            Show dismissed
          </button>
        }
      />
    ) : null;
  };

  const checkPane = (id: SecurityCheck, empty: string) => {
    const findings = worstFirst(inCheck(id));
    if (findings.length) return rows(findings.map(finding => [finding]));
    return allDismissed(id) ?? <Empty title="Nothing to do here" text={empty} />;
  };

  const reusedPane = () => {
    const groups = reuseGroups(
      inCheck('reused'),
      dismissed.filter(finding => finding.check === 'reused')
    );
    if (!groups.length) {
      return (
        allDismissed('reused') ?? <Empty title="Nothing to do here" text="No password is used in more than one item." />
      );
    }
    return groups.map(group => (
      <Fragment key={group.shown[0].subject.handle}>
        <h3 className="sc__sub">
          {`Same password in ${plural(group.size, 'item')}`}
          {group.hidden > 0 && `, ${group.hidden} dismissed`}
        </h3>
        <ul className="sc__list">
          {group.shown.map(finding => (
            <FindingRow
              key={finding.subject.handle}
              findings={[finding]}
              detail={null}
              onOpen={onOpenItem}
              onWebsite={onOpenWebsite}
              onDismiss={one => void dismiss(one)}
            />
          ))}
        </ul>
      </Fragment>
    ));
  };

  const hiddenPane = () =>
    dismissed.length ? (
      <ul className="sc__list">
        {dismissed.map(finding => (
          <li key={`${finding.subject.handle}-${finding.check}`} className="finding">
            <ItemTile item={finding.subject} />
            <span className="finding__body">
              <span className="finding__title">
                <span>{finding.subject.title}</span>
                <span className="finding__aside">{aside(finding)}</span>
              </span>
              <span className="finding__line">
                <Status kind="neutral" label={`Dismissed: ${label(finding).toLowerCase()}`} />
                <span className="c-secondary">Comes back when this password changes.</span>
              </span>
            </span>
            {finding.editable && (
              <div className="finding__actions">
                {finding.check === 'breached' && !report?.breached.includes(finding.subject.handle) ? (
                  <span className="c-secondary">Run the breach check to show this again.</span>
                ) : (
                  <button
                    type="button"
                    className="btn"
                    aria-label={`Show again: ${finding.subject.title}, ${label(finding).toLowerCase()}`}
                    onClick={() => void show(finding)}
                  >
                    Show again
                  </button>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    ) : (
      <Empty title="Nothing to do here" text="You have not dismissed anything." />
    );

  const paneBody = () => {
    if (reportFailure) return null;
    if (loading) {
      return (
        <div role="status" aria-label="Checking passwords">
          {slow &&
            SKELETONS.map(([title, line]) => (
              <div key={`${title}-${line}`} className="skeleton-row">
                <div className="skeleton" style={{ width: 28, height: 28 }} />
                <div className="stack stack--4 grow">
                  <div className="skeleton" style={{ width: `${title}%`, height: 12 }} />
                  <div className="skeleton" style={{ width: `${line}%`, height: 8 }} />
                </div>
              </div>
            ))}
        </div>
      );
    }
    if (cat === 'hidden') return hiddenPane();
    if (!checked) {
      return (
        <Empty
          title="No passwords to check yet"
          text="Logins and other items with a password are checked here as you add them."
        />
      );
    }
    if (cat === 'attention') return grouped.length ? rows(grouped) : nothingFound();
    if (cat === 'reused') return reusedPane();
    if (cat === 'weak') return checkPane('weak', 'No password is rated Weak or Fair.');
    if (!showBreaches) return null;
    const findings = worstFirst(inCheck('breached'));
    if (findings.length) return rows(findings.map(finding => [finding]));
    const hidden = allDismissed('breached');
    if (hidden) return hidden;
    if (!completeCoverage) return null;
    return <Empty title="Nothing to do here" text="None of your passwords is in the breach list." />;
  };

  const category = CATEGORIES.find(entry => entry.id === cat) as (typeof CATEGORIES)[number];
  const attention = count('attention');
  const breachDetail = () => {
    if (!plan || completeCoverage) return '';
    if (off) return 'This server turns the breach check off.';
    if (answer === 'off' && !proxy) return 'The breach check is off.';
    if (running) return attention ? 'The breach check is running.' : '';
    if (unrun) return attention ? `The breach check ${unrun}.` : '';
    if (answer === 'paused') return 'The breach check is paused because the source changed.';
    if (outdated) return 'Passwords changed since the last breach check.';
    return 'The breach check has not run.';
  };

  const summary = () => {
    if (reportFailure) return <Status kind="warning" label="Checks unavailable" />;
    if (loading) return <Status kind="neutral" icon="state.pending" label="Checking" />;
    if (!checked) return <Status kind="neutral" label="Nothing to check yet" />;
    if (attention) return <Status kind="warning" label={`${plural(attention, 'thing')} to look at`} />;
    if (running) return <Status kind="info" icon="state.pending" label="Breach check running" />;
    if (unrun) return <Status kind="warning" label={`Breach check ${unrun}`} />;
    if (outdated) return <Status kind="warning" label="Breach coverage is out of date" />;
    if (dismissed.length) return <Status kind="neutral" icon="action.mute" label="All findings dismissed" />;
    if (completeCoverage) return <Status kind="success" label="Nothing needs attention" />;
    return <Status kind="neutral" label="Local checks only" />;
  };

  return (
    <div className="sc">
      {createPortal(<div className="sr-only" role="status" aria-live="polite" ref={liveRegion} />, document.body)}
      <header className="sc__head">
        <h1 tabIndex={-1}>Security Center</h1>
        <p className="sc__checked">
          {summary()}
          {!reportFailure && (
            <span>
              {loading
                ? 'Working through your passwords on this device.'
                : !checked
                  ? 'No item in your vaults has a password yet.'
                  : `${plural(checked, 'password')} checked on this device. ${breachDetail()}`.trim()}
            </span>
          )}
          {checked > 0 && (attention > 0 || dismissed.length > 0) && needsBreachCheck && (
            <button type="button" className="link-btn" onClick={() => go('breached')}>
              Go to Found in a breach
            </button>
          )}
          {dismissed.length > 0 && (
            <button type="button" className="link-btn" onClick={() => go('hidden')}>
              {dismissed.length} dismissed
            </button>
          )}
        </p>
      </header>
      {(failure || reportFailure) && (
        <div className="banner status--danger sc__hold" role="alert">
          <Icon name="status.danger" />
          <span>{failure || reportFailure}</span>
        </div>
      )}
      <nav className="sc__nav" aria-label="Security checks">
        <ul>
          {CATEGORIES.map(entry => (
            <li key={entry.id}>
              <button
                type="button"
                className="sc-cat"
                aria-current={cat === entry.id ? 'true' : undefined}
                onClick={() => go(entry.id)}
              >
                <Icon name={entry.icon} />
                <span className="sc-cat__label">{entry.label}</span>
                {count(entry.id) > 0 && <span className="count">{count(entry.id)}</span>}
                {entry.id === 'breached' && !off && !loading && checked > 0 && unrun && (
                  <span className="sc-cat__state sc-cat__state--warning">
                    <Icon name="status.warning" size={14} />
                    <span className="sr-only">{unrun === 'did not run' ? 'Did not run' : 'Did not finish'}</span>
                  </span>
                )}
                {entry.id === 'breached' &&
                  !off &&
                  !loading &&
                  checked > 0 &&
                  !unrun &&
                  plan &&
                  answer === 'pending' &&
                  !cannotRun && <span className="sc-cat__state">Not run</span>}
              </button>
            </li>
          ))}
        </ul>
      </nav>
      <section
        ref={pane}
        className="sc__pane"
        tabIndex={-1}
        aria-labelledby="sc-pane-title"
        aria-describedby={feedback ? 'sc-feedback' : undefined}
        onBlur={event => {
          if (event.target === event.currentTarget) setFeedback('');
        }}
      >
        <span id="sc-feedback" hidden>
          {feedback}
        </span>
        <h2 id="sc-pane-title">{category.label}</h2>
        {category.why && <p className="sc__why">{category.why}</p>}
        {cat === 'attention' && showDisclosure && !loading && checked > 0 && notice}
        {cat === 'breached' &&
          plan &&
          !loading &&
          (checked > 0 || answer === 'on') &&
          (showDisclosure ? (
            notice
          ) : (
            <BreachNote
              plan={plan}
              server={server}
              answer={answer}
              run={run}
              proxy={proxy}
              covered={covered}
              lastBreach={lastBreach}
              onWeekly={enabled => void setWeekly(enabled)}
              busy={busy}
              onRun={() => void retry()}
              onTurnOff={() => (answer === 'off' ? setDisclose(false) : void turnOff())}
              onTurnOn={() => {
                if (plan?.refused) {
                  announce(refusedSaid(plan));
                } else {
                  setDisclose(true);
                }
              }}
            />
          ))}
        {undo && (
          <div className="sc__undo" role="status">
            <span id="sc-dismissed">{`Dismissed: ${undo.subject.title}, ${label(undo).toLowerCase()}.`}</span>
            {undo.editable && (
              <button
                ref={undoButton}
                type="button"
                className="btn"
                aria-describedby="sc-dismissed"
                onClick={() => void show(undo)}
              >
                Undo
              </button>
            )}
          </div>
        )}
        {paneBody()}
      </section>
    </div>
  );
}
