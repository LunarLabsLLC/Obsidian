import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api, errorCode, errorText, type ShareMetadata } from '../api';
import { FieldError } from '../kit/controls';
import { announce, openDialog } from '../kit/overlay';
import { Icon } from '../kit/visual';
import { shareDate } from './ShareSheet';

const ENDED = { expired: 'Expired', revoked: 'Revoked', 'used-up': 'Used up' };

export function SharedLinks({
  linked,
  onNew,
  onLock
}: {
  linked: boolean;
  onNew: (onCreated: () => void) => void;
  onLock: () => void;
}) {
  const [links, setLinks] = useState<ShareMetadata[] | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [listError, setListError] = useState('');
  const [revokeError, setRevokeError] = useState('');
  const [revoking, setRevoking] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const revokeDialog = useRef<(() => void) | undefined>(undefined);
  const reload = () => {
    setLinks(null);
    setListError('');
    setRefresh(value => value + 1);
  };

  useLayoutEffect(() => () => revokeDialog.current?.(), []);

  useEffect(() => {
    if (!linked) return;
    let live = true;
    api.shareList().then(
      reply => {
        if (live)
          setLinks(
            [...reply].sort((a, b) => Number(Boolean(a.ended)) - Number(Boolean(b.ended)) || b.created - a.created)
          );
      },
      cause => {
        if (!live) return;
        if (errorCode(cause) === 'locked') onLock();
        else setListError(errorText(cause));
      }
    );
    return () => {
      live = false;
    };
  }, [linked, refresh, onLock]);

  const revoke = (link: ShareMetadata) => {
    revokeDialog.current = openDialog({
      title: 'Revoke this link?',
      body: () => (
        <p className="c-secondary">
          Revoking link {link.id} stops future views. Recipients can keep copies they already saved.
        </p>
      ),
      actions: close => (
        <>
          <button type="button" className="btn" data-autofocus onClick={close}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn--danger"
            onClick={async () => {
              if (!root.current || !linked) return;
              close();
              setRevokeError('');
              setRevoking(link.id);
              try {
                await api.shareRevoke(link.id);
                if (!root.current) return;
                announce('Link revoked');
                reload();
                heading.current?.focus();
              } catch (cause) {
                if (!root.current) return;
                if (errorCode(cause) === 'locked') onLock();
                else setRevokeError(errorText(cause));
              } finally {
                if (root.current) setRevoking(null);
              }
            }}
          >
            Revoke link
          </button>
        </>
      )
    });
  };

  return (
    <div ref={root} className="page page--wide shared-links">
      <header className="page__head">
        <div className="cluster cluster--between">
          <h1 ref={heading} tabIndex={-1} className="t-heading">
            Shared links
          </h1>
          {linked && (
            <div className="cluster">
              <button type="button" className="btn btn--quiet" onClick={reload} disabled={revoking !== null}>
                Refresh
              </button>
              <button type="button" className="btn" aria-haspopup="dialog" onClick={() => onNew(reload)}>
                <Icon name="action.add" /> New link
              </button>
            </div>
          )}
        </div>
        <p className="c-secondary">
          {linked
            ? 'Links created across this account. The URL and passcode are shown only when you create a link.'
            : 'Connect this vault to a server to create and manage share links.'}
        </p>
      </header>
      {linked && (
        <>
          {listError && <FieldError>{listError}</FieldError>}
          {revokeError && <FieldError>{revokeError}</FieldError>}
          {!links && !listError && (
            <p className="c-secondary" role="status">
              Loading shared links…
            </p>
          )}
          {links?.length === 0 && (
            <div className="empty">
              <span className="empty__title">No shared links</span>
              <span>Create a link to share an item or standalone text.</span>
            </div>
          )}
          {!!links?.length && (
            <table className="links-table">
              <thead>
                <tr>
                  <th scope="col">Link</th>
                  <th scope="col">Who can open</th>
                  <th scope="col">Views</th>
                  <th scope="col">Expiry and status</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {links.map(link => (
                  <tr key={link.id} className={link.ended ? 'is-ended' : undefined}>
                    <td>
                      <span className="links-table__what">{link.id}</span>
                      <span className="field__hint">Created {shareDate(link.created)}</span>
                    </td>
                    <td data-label="Access">{link.passcode ? 'Link and passcode' : 'Anyone with the link'}</td>
                    <td data-label="Views">
                      {link.views} / {link.viewLimit ?? 'unlimited'}
                      {link.lastView !== null && (
                        <div className="field__hint">Last view {shareDate(link.lastView)}</div>
                      )}
                    </td>
                    <td data-label="Expiry and status">
                      <strong>{link.ended ? ENDED[link.ended] : 'Active'}</strong>
                      {link.ended && link.endedAt !== null && <div>{shareDate(link.endedAt)}</div>}
                      {(link.ended !== 'expired' || link.endedAt !== link.expires) && (
                        <div className="field__hint">Expires {shareDate(link.expires)}</div>
                      )}
                    </td>
                    <td>
                      {!link.ended && (
                        <button
                          type="button"
                          className="btn btn--quiet"
                          aria-haspopup="dialog"
                          aria-label={`Revoke link ${link.id}`}
                          disabled={revoking !== null}
                          onClick={() => revoke(link)}
                        >
                          {revoking === link.id ? 'Revoking…' : 'Revoke'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}
