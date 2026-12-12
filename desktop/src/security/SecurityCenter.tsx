import { Fragment, type ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  type BreachPlan,
  errorCode,
  errorText,
  type SecurityCheck,
  type SecurityReport,
  type Snapshot
} from '../api';
import { announce, openMenu } from '../kit/overlay';
import { Icon, Status } from '../kit/visual';
import { ItemTile } from '../vault/Row';
import { type Answer, BreachNote, FirstRunNotice, type Run, refusedHere, refusedSaid, serverOff } from './Breach';
import {
  aside,
  byItem,
  CATEGORIES,
  type Category,
  type Finding,
  findingsOf,
  label,
  plural,
  reuseGroups,
  sentence,
  severity,
  subjects,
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
      <p className="empty__title">{title}</p>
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
  const name = `${subject.title}, ${label(first).toLowerCase()}`;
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
      <div className="finding__actions">
        <button
          type="button"
          className="icon-btn"
          aria-label={`More for ${name}`}
          aria-haspopup="menu"
          aria-expanded="false"
          onClick={event =>
            openMenu(
              event.currentTarget,
              [
                Boolean(subject.host) && {
                  label: 'Open website',
                  icon: 'action.open',
                  hint: subject.host ?? undefined,
                  onSelect: () => onWebsite(subject.handle)
                },
                Boolean(subject.host) && { sep: true },
                ...findings.map(one => ({
                  label: findings.length > 1 ? `Dismiss “${label(one)}”` : 'Dismiss',
                  icon: 'action.mute',
                  hint: 'Hide until this password changes',
                  onSelect: () => onDismiss(one)
                }))
              ],
              { label: name, align: 'end' }
            )
          }
        >
          <Icon name="action.more" />
        </button>
      </div>
    </li>
  );
}

export function SecurityCenter({
  snapshot,
  server,
  visible,
  onOpenItem,
  onOpenWebsite,
  onLock
}: {
  snapshot: Snapshot;
  server: string | null;
  visible: boolean;
  onOpenItem: (handle: number) => void;
  onOpenWebsite: (handle: number) => void;
  onLock: () => void;
}) {
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [slow, setSlow] = useState(false);
  const [failure, setFailure] = useState('');
  const [cat, setCat] = useState<Category>('attention');
  const [plan, setPlan] = useState<BreachPlan | null>(null);
  const [answer, setAnswer] = useState<Answer>('pending');
  const [run, setRun] = useState<Run>(null);
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState<{ handle: number; check: SecurityCheck; title: string; label: string } | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const ran = useRef(false);

  const load = useCallback(async () => {
    try {
      setReport(await api.securityReport());
      setFailure('');
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    }
  }, [onLock]);

  useEffect(() => {
    if (!visible) return;
    void load();
  }, [visible, snapshot, load]);

  useEffect(() => {
    if (!visible || report) return;
    const timer = setTimeout(() => setSlow(true), 200);
    return () => clearTimeout(timer);
  }, [visible, report]);

  useEffect(() => {
    if (!visible) return;
    api
      .breachPlan()
      .then(fresh => setPlan(current => (fresh.unknown && ran.current && current ? current : fresh)))
      .catch(error => {
        if (errorCode(error) === 'locked') onLock();
      });
  }, [visible, snapshot, onLock]);

  const focusPane = () => root.current?.querySelector<HTMLElement>('#sc-pane-title')?.focus();

  const go = (next: Category) => {
    setCat(next);
    setLast(null);
    requestAnimationFrame(focusPane);
  };

  const check = async (consented = false) => {
    if (!consented && answer !== 'on') return;
    setBusy(true);
    let fresh: BreachPlan;
    try {
      fresh = await api.breachPlan();
      setPlan(fresh);
    } catch (error) {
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
    if (fresh.refused) {
      setRun({ state: 'blocked', here: true });
      announce(refusedSaid(fresh));
      requestAnimationFrame(focusPane);
      return;
    }
    if (serverOff(fresh)) {
      ran.current = false;
      setRun(null);
      setAnswer('pending');
      announce('Nothing was sent. This server turns the breach check off for every account on it.');
      requestAnimationFrame(focusPane);
      return;
    }
    setRun({ state: 'running' });
    announce(`Breach check started. ${plural(fresh.lookups, 'lookup')} to make.`);
    requestAnimationFrame(focusPane);
    try {
      const result = await api.breachCheck();
      const after = await api.breachPlan().catch(() => null);
      if (after && !after.unknown) setPlan(after);
      if (!result.source) {
        if (result.pinned === 'off') {
          ran.current = false;
          setRun(null);
          setAnswer('pending');
          announce('Nothing was sent. This server turns the breach check off for every account on it.');
        } else {
          setRun({ state: 'blocked' });
          announce('Breach check stopped. Nothing was sent.');
        }
        requestAnimationFrame(focusPane);
        return;
      }
      if (result.refused) {
        setAnswer('on');
        setRun({ state: 'blocked', here: true });
        announce(refusedSaid(after ?? plan));
        requestAnimationFrame(focusPane);
        return;
      }
      ran.current = true;
      setAnswer('on');
      setRun({
        state: result.finished ? 'done' : 'failed',
        answered: result.answered,
        lookups: result.lookups
      });
      const hidden = result.findings.filter(finding => finding.dismissed).length;
      announce(
        result.finished
          ? `Breach check finished. ${plural(result.findings.length - hidden, 'password')} found in the breach list${
              hidden ? `, ${hidden} dismissed` : ''
            }.`
          : `Breach check did not finish. ${result.answered} of ${plural(result.lookups, 'lookup')} answered.`
      );
      await load();
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setRun({ state: 'blocked' });
      await api
        .breachPlan()
        .then(setPlan)
        .catch(() => {});
      announce('Breach check stopped. Nothing was sent.');
    }
  };

  const retry = async () => {
    if (answer === 'on') return check();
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
    } else if (fresh.refused) {
      setRun({ state: 'blocked', here: true });
      announce(refusedSaid(fresh));
    } else if (serverOff(fresh)) {
      setRun(null);
      announce('Nothing was sent. This server turns the breach check off for every account on it.');
    } else {
      setRun(null);
      announce(
        answer === 'off'
          ? 'Nothing was sent. The breach check is off.'
          : 'Nothing was sent. Choose whether to start the breach check.'
      );
    }
    requestAnimationFrame(focusPane);
  };

  const start = () => {
    setAnswer('on');
    void check(true);
  };

  const turnOff = () => {
    ran.current = false;
    setAnswer('off');
    setRun(null);
    announce('Breach check off.');
    requestAnimationFrame(focusPane);
  };

  const leaveOff = () => {
    ran.current = false;
    setAnswer('off');
    setRun(null);
    announce('Breach check off. Nothing was sent.');
    requestAnimationFrame(focusPane);
  };

  const dismiss = async (finding: Finding) => {
    try {
      await api.dismissFinding(finding.subject.handle, finding.check);
      setLast({
        handle: finding.subject.handle,
        check: finding.check,
        title: finding.subject.title,
        label: label(finding)
      });
      await load();
      announce(`${finding.subject.title}: ${label(finding)} dismissed`);
      requestAnimationFrame(() => root.current?.querySelector<HTMLElement>('.sc__undo .btn')?.focus());
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    }
  };

  const show = async (handle: number, check: SecurityCheck, title: string, word: string) => {
    try {
      await api.showFinding(handle, check);
      setLast(null);
      await load();
      announce(
        check === 'breached' && !checking
          ? `${title}: ${word} comes back when the breach check runs`
          : `${title}: ${word} is shown again`
      );
      requestAnimationFrame(focusPane);
    } catch (error) {
      if (errorCode(error) === 'locked') return onLock();
      setFailure(errorText(error));
    }
  };

  const found = subjects(
    snapshot.items.filter(item => !item.trashed),
    snapshot.vaults
  );
  const titleOf = (handle: number) => found.get(handle)?.title;
  const off = serverOff(plan);
  const cannotRun = Boolean(plan?.unknown) || refusedHere(plan, run, answer);
  const covered = (report?.unchecked ?? 0) === 0;
  const checking = (answer === 'on' || cannotRun) && !off;
  const loading = !report;
  const all = report ? findingsOf(report.entries, found, report.breached) : { active: [], dismissed: [] };
  const dismissed = all.dismissed;
  const active = checking ? all.active : all.active.filter(finding => finding.check !== 'breached');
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
    if (!checked) {
      return (
        <Empty
          title="No passwords to check yet"
          text="Logins and other items with a password are checked here as you add them."
        />
      );
    }
    if (dismissed.length) {
      return (
        <Empty
          title="Nothing left to do here"
          text={`Everything Obsidian found is dismissed: ${plural(dismissed.length, 'finding')}.`}
          action={
            <button type="button" className="btn" onClick={() => go('hidden')}>
              Show dismissed
            </button>
          }
        />
      );
    }
    const breach = off
      ? ' The breach check is off for everyone on this server, so Obsidian cannot say whether one has leaked.'
      : answer === 'pending' && !cannotRun
        ? ' The breach check has not run, so Obsidian cannot say whether one has leaked.'
        : answer === 'off'
          ? ' The breach check is off, so Obsidian cannot say whether one has leaked.'
          : unrun
            ? ` The breach check ${unrun}, so Obsidian cannot say whether one has leaked.`
            : run?.state === 'done' && covered
              ? ' None is in the breach list.'
              : '';
    return (
      <Empty
        title="Nothing to do here"
        text={`${checked === 1 ? 'Your password is not' : `None of your ${plural(checked, 'password')} is`} weak or reused.${breach}`}
        action={
          unrun ? (
            <button type="button" className="btn" onClick={() => go('breached')}>
              Go to Found in a breach
            </button>
          ) : undefined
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

  const allDismissed = (id: SecurityCheck) => {
    const hidden = dismissed.filter(finding => finding.check === id);
    return hidden.length ? (
      <Empty
        title="Nothing left to do here"
        text={`Everything Obsidian found here is dismissed: ${plural(hidden.length, 'finding')}.`}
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
    if (!checked) return <Empty title="Nothing to do here" text="There are no passwords to check yet." />;
    return allDismissed(id) ?? <Empty title="Nothing to do here" text={empty} />;
  };

  const reusedPane = () => {
    const groups = reuseGroups(
      inCheck('reused'),
      dismissed.filter(finding => finding.check === 'reused')
    );
    if (!groups.length) {
      if (!checked) return <Empty title="Nothing to do here" text="There are no passwords to check yet." />;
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
            <div className="finding__actions">
              {finding.check === 'breached' && !report?.breached.includes(finding.subject.handle) ? (
                <span className="c-secondary">Run the breach check to show this again.</span>
              ) : (
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    void show(finding.subject.handle, finding.check, finding.subject.title, label(finding))
                  }
                >
                  Show again
                </button>
              )}
            </div>
          </li>
        ))}
      </ul>
    ) : (
      <Empty title="Nothing to do here" text="You have not dismissed anything." />
    );

  const paneBody = () => {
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
    if (cat === 'attention') return grouped.length ? rows(grouped) : nothingFound();
    if (cat === 'hidden') return hiddenPane();
    if (cat === 'reused') return reusedPane();
    if (cat === 'weak') return checkPane('weak', 'No password is rated Weak or Fair.');
    if (!checked) return <Empty title="Nothing to do here" text="There are no passwords to check yet." />;
    if (!checking) return null;
    const findings = worstFirst(inCheck('breached'));
    if (findings.length) return rows(findings.map(finding => [finding]));
    const hidden = allDismissed('breached');
    if (hidden) return hidden;
    if (run?.state !== 'done' || !covered) return null;
    return <Empty title="Nothing to do here" text="None of your passwords is in the breach list." />;
  };

  const category = CATEGORIES.find(entry => entry.id === cat) as (typeof CATEGORIES)[number];
  const attention = count('attention');
  const unrun = !checking
    ? ''
    : cannotRun || run?.state === 'blocked'
      ? 'did not run'
      : run?.state === 'failed'
        ? 'did not finish'
        : '';

  return (
    <div className="sc" ref={root}>
      <header className="sc__head">
        <h1 tabIndex={-1}>Security Center</h1>
        <p className="sc__checked">
          {loading ? (
            <Status kind="neutral" label="Checking" />
          ) : !checked ? (
            <Status kind="neutral" label="Nothing to check yet" />
          ) : attention ? (
            <Status kind="warning" label={`${plural(attention, 'thing')} to look at`} />
          ) : unrun ? (
            <Status kind="warning" label={`Breach check ${unrun}`} />
          ) : (
            <Status kind="success" label="Nothing needs attention" />
          )}
          <span>
            {loading
              ? 'Working through your passwords on this device.'
              : !checked
                ? 'No item in your vaults has a password yet.'
                : `${plural(checked, 'password')} checked on this device.` +
                  (off
                    ? ' This server turns the breach check off.'
                    : unrun
                      ? ` The breach check ${unrun}.`
                      : answer === 'pending'
                        ? ' The breach check has not run.'
                        : run?.state === 'done' && !covered
                          ? ' Passwords changed since the last breach check.'
                          : '')}
          </span>
          {!loading && checked > 0 && !off && (unrun || (run?.state === 'done' && !covered)) && (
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
      {failure && (
        <div className="banner status--danger sc__hold" role="alert">
          <Icon name="status.danger" />
          <span>{failure}</span>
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
                  answer === 'pending' &&
                  !cannotRun && <span className="sc-cat__state">Not run</span>}
              </button>
            </li>
          ))}
        </ul>
      </nav>
      <section className="sc__pane" aria-labelledby="sc-pane-title">
        <h2 id="sc-pane-title" tabIndex={-1}>
          {category.label}
        </h2>
        {category.why && <p className="sc__why">{category.why}</p>}
        {cat === 'attention' && answer === 'pending' && !off && !cannotRun && !loading && checked > 0 && plan && (
          <FirstRunNotice plan={plan} server={server} busy={busy} onStart={start} onLeaveOff={leaveOff} />
        )}
        {cat === 'breached' &&
          !loading &&
          checked > 0 &&
          (answer === 'pending' && !off && !cannotRun ? (
            plan && <FirstRunNotice plan={plan} server={server} busy={busy} onStart={start} onLeaveOff={leaveOff} />
          ) : (
            <BreachNote
              plan={plan}
              server={server}
              answer={answer}
              run={run}
              covered={covered}
              kept={inCheck('breached').length > 0 || dismissed.some(finding => finding.check === 'breached')}
              busy={busy}
              onRun={() => void retry()}
              onTurnOff={turnOff}
              onTurnOn={start}
            />
          ))}
        {last && (
          <div className="sc__undo" role="status">
            <span>{`Dismissed: ${last.title}, ${last.label.toLowerCase()}.`}</span>
            <button
              type="button"
              className="btn"
              onClick={() => void show(last.handle, last.check, last.title, last.label)}
            >
              Undo
            </button>
          </div>
        )}
        {paneBody()}
      </section>
    </div>
  );
}
