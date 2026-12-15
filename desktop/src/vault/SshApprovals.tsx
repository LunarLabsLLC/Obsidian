import { useEffect, useId, useRef, useState } from 'react';
import { api, errorCode, type SshApprovalSummary, type Status } from '../api';
import { SecretKeyField } from '../flows/SecretKeyField';
import { RevealInput } from '../kit/controls';
import { DialogView } from '../kit/overlay';
import { ItemTile } from './Row';

type Pending = SshApprovalSummary & { remaining: () => number };
type Props = { status: Status; onFailure: (message: string) => void };

export function SshApprovals({ status, onFailure }: Props) {
  const [queue, setQueue] = useState<Pending[]>([]);
  useEffect(() => {
    let active = true;
    const stop = api.onSshApproval(summary => {
      if (!active || summary.deadlineMs <= 0) return;
      const wall = Date.now() + summary.deadlineMs;
      const monotonic = performance.now() + summary.deadlineMs;
      const request = { ...summary, remaining: () => Math.min(wall - Date.now(), monotonic - performance.now()) };
      setQueue(current =>
        current.some(item => item.requestId === request.requestId) ? current : [...current, request]
      );
    });
    return () => {
      active = false;
      void stop.then(unlisten => unlisten());
    };
  }, []);

  const request = queue[0];
  if (!request) return null;
  const next = () => setQueue(current => current.filter(item => item !== request && item.remaining() > 0));
  return <Prompt key={request.requestId} request={request} status={status} onFailure={onFailure} next={next} />;
}

function Prompt({ request, status, onFailure, next }: Props & { request: Pending; next: () => void }) {
  const { requestId, keyName, fingerprint, requesterLabel, remaining } = request;
  const description = useId();
  const holder = useRef<{ el: HTMLDialogElement | null }>({ el: null });
  const settled = useRef(false);
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [manual, setManual] = useState(status.protection === 'none');
  const askKey = Boolean(status.account) && manual;
  const ready = password.length > 0 && (!askKey || secretKey.replace(/-/g, '').length === 32);
  const [seconds, setSeconds] = useState(() => Math.ceil(remaining() / 1000));

  const finish = (approve = false) => {
    if (settled.current) return;
    if (approve && (!ready || !holder.current.el?.open)) return;
    settled.current = true;
    holder.current.el?.close();
    next();
    if (remaining() <= 0) return;
    const decision = approve
      ? api.approveSsh(requestId, password, askKey ? `S1-${secretKey}` : null)
      : api.denySsh(requestId);
    void decision.catch(error => {
      const code = errorCode(error);
      if (code === 'locked') return;
      if (!approve) onFailure('Couldn’t confirm denial. The SSH request will time out.');
      else if (code === 'wrong-password')
        onFailure('Couldn’t verify your credentials. Start a new SSH signing request.');
      else if (code === 'needs-secret-key' || code === 'bad-secret-key')
        onFailure('Start a new SSH signing request and enter the Secret Key from your recovery kit.');
      else onFailure('Couldn’t approve this SSH request. Start a new request to try again.');
    });
  };

  useEffect(() => {
    const tick = () => {
      const left = remaining();
      if (left <= 0) return finish();
      const seconds = Math.ceil(left / 1000);
      setSeconds(seconds);
      timer = setTimeout(tick, left - (seconds - 1) * 1000);
    };
    let timer: ReturnType<typeof setTimeout>;
    tick();
    return () => clearTimeout(timer);
  }, [remaining]);

  return (
    <DialogView
      holder={holder.current}
      title="Sign with this SSH key?"
      describedBy={description}
      onDismiss={() => finish()}
      onClosed={() => finish()}
      body={
        <div className="stack stack--16">
          <div id={description} className="ssh-request stack stack--12">
            <div className="cluster cluster--12">
              <ItemTile item={{ kind: 'ssh-key', title: keyName }} size={40} />
              <strong className="grow t-title">
                <bdi>{keyName}</bdi>
              </strong>
            </div>
            <div className="stack stack--4">
              <span className="field__label">Fingerprint</span>
              <code className="t-code" dir="ltr">
                {fingerprint}
              </code>
            </div>
            <div className="stack stack--4">
              <span className="field__label">Requested by</span>
              <strong>
                <bdi>{requesterLabel.trim() || 'Unknown requester'}</bdi>
              </strong>
              <p className="c-secondary t-body-sm">Deny if you didn’t start this request.</p>
            </div>
          </div>
          <div className="field">
            <div className="cluster cluster--between cluster--wrap">
              <label className="field__label" htmlFor="ssh-password">
                Master password
              </label>
              {status.account && status.protection !== 'none' && (
                <span className="t-body-sm">
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      setManual(!manual);
                      setSecretKey('');
                    }}
                  >
                    {manual ? 'Use saved Secret Key' : 'Enter Secret Key manually'}
                  </button>
                </span>
              )}
            </div>
            <RevealInput
              id="ssh-password"
              noun="master password"
              value={password}
              onChange={event => setPassword(event.target.value)}
            />
          </div>
          {askKey && <SecretKeyField value={secretKey} onChange={setSecretKey} invalid={false} />}
        </div>
      }
      actions={
        <>
          <span className="ssh-expiry t-body-sm c-secondary tnum">Expires in {seconds}s</span>
          <button type="button" className="btn" data-autofocus onClick={() => finish()}>
            Deny
          </button>
          <button type="button" className="btn btn--primary" disabled={!ready} onClick={() => finish(true)}>
            Approve once
          </button>
        </>
      }
    />
  );
}
