import { useCallback, useId, useLayoutEffect, useRef, useState } from 'react';
import { api, errorCode } from '../api';
import { DialogView } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';

const LIFETIME = 60_000;
const QUIET_ZONE = 4;

export function SetupQr({
  handle,
  title,
  account,
  origin,
  onClose,
  onLock
}: {
  handle: number;
  title: string;
  account: string;
  origin: HTMLElement;
  onClose: () => void;
  onLock: () => void;
}) {
  const warning = useId();
  const [phase, setPhase] = useState<'confirm' | 'pending' | 'error' | 'totp' | 'hotp'>('confirm');
  const [remaining, setRemaining] = useState(60);
  const [announcement, setAnnouncement] = useState('');
  const canvas = useRef<HTMLCanvasElement>(null);
  const hide = useRef<HTMLButtonElement>(null);
  const cancelled = useRef(false);
  const requested = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const shown = phase === 'totp' || phase === 'hotp';

  const dismiss = useCallback(() => {
    if (cancelled.current) return;
    cancelled.current = true;
    clearTimeout(timer.current);
    const image = canvas.current;
    if (image) {
      image.width = 0;
      image.closest('dialog')?.close();
    }
    if (origin.isConnected) origin.focus();
    onClose();
  }, [onClose, origin]);

  useLayoutEffect(() => {
    const image = canvas.current;
    cancelled.current = false;
    const visibility = () => {
      if (document.hidden) dismiss();
    };
    window.addEventListener('blur', dismiss);
    window.addEventListener('pagehide', dismiss);
    document.addEventListener('visibilitychange', visibility);
    const stop = api.onWindowBlur(dismiss);
    return () => {
      cancelled.current = true;
      clearTimeout(timer.current);
      if (image) image.width = 0;
      window.removeEventListener('blur', dismiss);
      window.removeEventListener('pagehide', dismiss);
      document.removeEventListener('visibilitychange', visibility);
      void stop.then(
        unlisten => unlisten(),
        () => {}
      );
    };
  }, [dismiss]);

  useLayoutEffect(() => {
    if (shown) hide.current?.focus();
  }, [shown]);

  const canShow = () =>
    !cancelled.current && !document.hidden && document.hasFocus() && canvas.current?.closest('dialog')?.open;

  const show = async () => {
    if (requested.current) return;
    if (!canShow()) return dismiss();
    requested.current = true;
    setPhase('pending');
    try {
      const { width, modules, hotp } = await api.otpSetupQr(handle);
      try {
        if (!canShow()) return dismiss();
        const image = canvas.current;
        const context = image?.getContext('2d');
        if (
          !image ||
          !context ||
          !Number.isInteger(width) ||
          width < 21 ||
          width > 177 ||
          modules.length !== width * width
        ) {
          throw new Error('Invalid QR matrix');
        }
        image.width = image.height = width + QUIET_ZONE * 2;
        context.fillStyle = '#fff';
        context.fillRect(0, 0, image.width, image.height);
        context.fillStyle = '#000';
        for (let index = 0; index < modules.length; index++) {
          if (modules[index]) {
            context.fillRect((index % width) + QUIET_ZONE, Math.floor(index / width) + QUIET_ZONE, 1, 1);
          }
        }
        const wallDeadline = Date.now() + LIFETIME;
        const monotonicDeadline = performance.now() + LIFETIME;
        let warned = false;
        const tick = () => {
          const left = Math.min(wallDeadline - Date.now(), monotonicDeadline - performance.now());
          if (left <= 0 || !canShow()) return dismiss();
          const seconds = Math.ceil(left / 1000);
          setRemaining(seconds);
          if (seconds <= 10 && !warned) {
            warned = true;
            setAnnouncement(`Setup QR code hides in ${seconds} seconds.`);
          }
          timer.current = setTimeout(tick, left - (seconds - 1) * 1000);
        };
        setPhase(hotp ? 'hotp' : 'totp');
        setAnnouncement('Setup QR code shown. Hides in 60 seconds.');
        tick();
      } finally {
        modules.fill(false);
      }
    } catch (error) {
      if (!canShow()) return dismiss();
      if (errorCode(error) === 'locked') {
        dismiss();
        onLock();
        return;
      }
      requested.current = false;
      setPhase('error');
    }
  };

  return (
    <DialogView
      title={shown ? 'Setup QR code' : 'Show setup QR code?'}
      describedBy={shown ? undefined : warning}
      onClosed={dismiss}
      onDismiss={dismiss}
      body={
        <div className="stack stack--16">
          <p className="setup-qr__account c-secondary t-body-sm">{account ? `${title} · ${account}` : title}</p>
          <canvas
            ref={canvas}
            className="setup-qr"
            hidden={!shown}
            role="img"
            aria-label={`Authenticator setup QR code for ${title}`}
          />
          {shown ? (
            <div className="stack stack--8">
              <p>Scan with your authenticator app on another device.</p>
              {phase === 'hotp' && (
                <p className="c-secondary t-body-sm">
                  This setup uses a counter. Using both devices can cause their codes to fall out of sync.
                </p>
              )}
              <p className="c-secondary t-body-sm">
                Hides in {remaining} {remaining === 1 ? 'second' : 'seconds'}
              </p>
            </div>
          ) : (
            <div className="banner status--warning">
              <Icon name="status.warning" />
              <p id={warning}>
                Anyone who scans or saves this QR code can generate future one-time codes for this account. Only show it
                when you’re ready to scan it on a device you trust.
              </p>
            </div>
          )}
          {phase === 'error' && (
            <div className="banner status--danger" role="alert">
              <Icon name="status.warning" />
              Couldn’t show the setup QR code. Try again.
            </div>
          )}
          <span className="sr-only" role="status">
            {announcement}
          </span>
        </div>
      }
      actions={
        shown ? (
          <button type="button" className="btn btn--primary" ref={hide} onClick={dismiss}>
            Hide QR code
          </button>
        ) : (
          <>
            <button type="button" className="btn" data-autofocus onClick={dismiss}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn--primary"
              aria-busy={phase === 'pending'}
              onClick={() => void show()}
            >
              {phase === 'pending' && <Spinner />}
              {phase === 'pending' ? 'Preparing QR code…' : 'Show QR code'}
            </button>
          </>
        )
      }
    />
  );
}
