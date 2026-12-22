import { useCallback, useEffect, useRef, useState } from 'react';
import { api, errorCode, type Kit, type Status } from './api';
import { Onboarding } from './flows/Onboarding';
import { SignIn } from './flows/SignIn';
import { Unlock } from './flows/Unlock';
import { closeOverlays, OverlayHost } from './kit/overlay';
import { Vault } from './vault/Vault';

type Screen = 'loading' | 'onboarding' | 'signin' | 'unlock' | 'vault';

const TOUCH_EVERY = 15000;

export function App() {
  const [screen, setScreen] = useState<Screen>('loading');
  const [status, setStatus] = useState<Status | null>(null);
  const [resume, setResume] = useState<Kit | null>(null);
  const [session, setSession] = useState(0);
  const [creating, setCreating] = useState(false);
  const touched = useRef(0);
  const routeRequest = useRef(0);
  const registration = useRef<{ interrupted: boolean } | null>(null);

  const refresh = useCallback(async (request = routeRequest.current) => {
    const next = await api.status();
    if (request !== routeRequest.current) return;
    setStatus(next);
    return next;
  }, []);

  const route = useCallback(async () => {
    const request = ++routeRequest.current;
    const next = await refresh(request);
    if (!next) return;
    const pending = next.exists && next.unlocked ? await api.pendingKit() : null;
    if (request !== routeRequest.current) return;
    setResume(pending);
    setScreen(current =>
      !next.exists
        ? current === 'signin'
          ? current
          : 'onboarding'
        : !next.unlocked
          ? 'unlock'
          : pending
            ? 'onboarding'
            : 'vault'
    );
  }, [refresh]);

  const locked = useCallback(() => {
    closeOverlays();
    setSession(n => n + 1);
    if (registration.current) {
      registration.current.interrupted = true;
      setScreen('loading');
      return;
    }
    setScreen(current => (current === 'signin' ? current : 'loading'));
    void route();
  }, [route]);

  const register = async (...args: Parameters<typeof api.signIn>) => {
    routeRequest.current += 1;
    const attempt = { interrupted: false };
    registration.current = attempt;
    try {
      await api.signIn(...args);
    } catch (error) {
      if (!attempt.interrupted) {
        if (errorCode(error) !== 'locked') throw error;
        locked();
      }
    } finally {
      registration.current = null;
    }
    if (attempt.interrupted) void route();
    return !attempt.interrupted;
  };

  const showLock = useCallback(() => void route().then(() => setSession(n => n + 1)), [route]);

  const signedOut = useCallback(() => {
    closeOverlays();
    setScreen('loading');
    setSession(n => n + 1);
    void refresh(++routeRequest.current).then(next => {
      if (next) setScreen('signin');
    });
  }, [refresh]);

  useEffect(() => {
    void route();
    const stop = api.onLocked(locked);
    return () => {
      void stop.then(unlisten => unlisten());
    };
  }, [route, locked]);

  useEffect(() => {
    if (screen !== 'vault') return;
    const activity = () => {
      const now = Date.now();
      if (now - touched.current < TOUCH_EVERY) return;
      touched.current = now;
      void api.touch();
    };
    const events = ['keydown', 'pointerdown', 'wheel'] as const;
    for (const name of events) addEventListener(name, activity, { passive: true });
    return () => {
      for (const name of events) removeEventListener(name, activity);
    };
  }, [screen]);

  return (
    <>
      {screen === 'onboarding' && (
        <Onboarding
          key={resume ? 'resume' : 'new'}
          resume={resume}
          welcome={!resume && !creating}
          onSignIn={() => {
            setCreating(false);
            setScreen('signin');
          }}
          onLock={locked}
          onDone={() => void route()}
        />
      )}
      {screen === 'signin' && (
        <SignIn
          key={session}
          onRegister={register}
          onCreate={() => {
            setCreating(true);
            setScreen('onboarding');
          }}
          onDone={() => void route()}
        />
      )}
      {screen === 'unlock' && status && (
        <Unlock key={session} status={status} onUnlocked={() => void route()} onSignedOut={signedOut} />
      )}
      {screen === 'vault' && status?.unlocked && (
        <Vault
          key={JSON.stringify([session, status.account])}
          status={status}
          onStatus={() => void refresh()}
          onLock={locked}
          onSignedOut={signedOut}
          onSignOutStuck={showLock}
        />
      )}
      <OverlayHost />
    </>
  );
}
