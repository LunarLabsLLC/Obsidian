import { expect, type Page, test } from '@playwright/test';
import {
  ACCOUNT_ID,
  FAKE_KIT,
  type FakeOptions,
  installFakeBackend,
  MASTER_PASSWORD,
  SECRET_KEY
} from './fake-backend';

const GOOD = 'tidal-gravel-orbit-ember-52';

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls.filter(
        call => call.cmd === name
      ),
    cmd
  );

async function start(page: Page, options: Omit<FakeOptions, 'password' | 'accountId' | 'secretKey'>) {
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...FAKE_KIT, ...options });
  await page.goto('/');
}

test('sign-up shows every error, prints the kit, confirms going back and can stay local', async ({ page }) => {
  await start(page, { exists: false, register: 'unreachable' });
  await page.getByRole('button', { name: 'Create a vault' }).click();
  await expect(page.getByRole('heading', { name: 'Create your account' })).toBeVisible();
  const email = page.getByRole('textbox', { name: 'Contact email (optional)' });
  await expect(email).toHaveAttribute('aria-describedby', 'email-hint');

  await page.getByRole('textbox', { name: 'Contact email (optional)' }).fill('mara.demo@example.com');
  await page.getByRole('textbox', { name: 'Master password', exact: true }).fill('short');
  await page.getByRole('textbox', { name: 'Repeat master password' }).fill('other');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(email).toHaveAccessibleDescription(/A contact email needs a server address/);
  await expect(page.getByText('Use at least 12 characters.')).toBeVisible();
  await expect(page.getByText('The two passwords are different.')).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'Server address' })).toBeFocused();

  const account = async () => {
    await page.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
    await page.getByRole('textbox', { name: 'Contact email (optional)' }).fill('mara.demo@example.com');
    await page.getByRole('textbox', { name: 'Master password', exact: true }).fill(GOOD);
    await page.getByRole('textbox', { name: 'Repeat master password' }).fill(GOOD);
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { name: 'Save your recovery kit' })).toBeVisible();
  };
  await account();
  const sheet = page.getByRole('figure', { name: 'Recovery kit preview' });
  await expect(sheet).toContainText('Account ID');
  await expect(sheet.locator('.key--id')).toHaveText(ACCOUNT_ID);
  await expect(sheet).toContainText('Contact email');

  await page.getByRole('button', { name: 'I saved it, continue' }).click();
  await expect(page.getByText('Save or print the kit before you continue.')).toBeVisible();
  await expect(page.locator('.kit-print')).toBeHidden();
  await page.getByRole('button', { name: 'Print' }).click();
  expect(await calls(page, 'window.print')).toHaveLength(1);
  await expect(page.getByText('Sent to the printer')).toBeVisible();
  await expect(page.getByText('Save or print the kit before you continue.')).toHaveCount(0);

  await page.getByRole('button', { name: 'Back' }).click();
  const leave = page.getByRole('dialog', { name: 'Go back and start over?' });
  await expect(leave).toContainText('the kit you saved will not open the new account');
  await expect(leave.getByRole('button', { name: 'Stay here' })).toBeFocused();
  await leave.getByRole('button', { name: 'Stay here' }).click();
  await expect(page.getByRole('heading', { name: 'Save your recovery kit' })).toBeVisible();
  expect(await calls(page, 'discard_account')).toHaveLength(0);
  await page.getByRole('button', { name: 'Back' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Go back' }).click();
  await expect(page.getByRole('heading', { name: 'Create your account' })).toBeVisible();
  expect(await calls(page, 'discard_account')).toHaveLength(1);

  await account();
  await page.getByRole('button', { name: 'Save kit' }).click();
  await page.getByRole('button', { name: 'I saved it, continue' }).click();
  await page.getByRole('textbox', { name: 'Last four characters of the Recovery Key' }).fill('ool7');
  await page.getByRole('button', { name: 'Confirm' }).click();
  const banner = page.getByRole('alert').filter({ hasText: 'The server did not register your account.' });
  await expect(banner).toContainText('vault.example.org could not be reached.');
  await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
  await page.getByRole('button', { name: 'Continue on this device' }).click();
  await expect(page.getByRole('heading', { name: 'Choose a theme' })).toBeVisible();
  expect((await calls(page, 'confirm_kit')).map(call => call.args)).toEqual([{ local: false }, { local: true }]);
});

test('a failed discard keeps the saved kit until a confirmed retry succeeds', async ({ page }) => {
  await start(page, { exists: false, holdDiscard: true });
  await page.getByRole('button', { name: 'Create a vault' }).click();
  await page.getByRole('textbox', { name: 'Master password', exact: true }).fill(GOOD);
  await page.getByRole('textbox', { name: 'Repeat master password' }).fill(GOOD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('button', { name: 'Save kit' }).click();
  const saved = page.getByText('Saved as a text file');
  await expect(saved).toBeVisible();
  const sheet = page.getByRole('figure', { name: 'Recovery kit preview' });
  const original = await sheet.textContent();
  const back = page.getByRole('button', { name: 'Back', exact: true });
  const dialog = page.getByRole('dialog', { name: 'Go back and start over?' });
  const confirm = dialog.getByRole('button', { name: 'Go back' });
  const finish = (success: boolean) =>
    page.evaluate(ok => (window as unknown as { __finishDiscard: (ok: boolean) => void }).__finishDiscard(ok), success);

  await back.click();
  await confirm.click();
  await expect(back).toHaveAttribute('aria-busy', 'true');
  await expect(back).toBeFocused();
  await expect(page.getByRole('button', { name: 'I saved it, continue' })).toBeDisabled();
  await page.keyboard.press('Enter');
  await expect(dialog).toBeHidden();
  expect(await calls(page, 'discard_account')).toHaveLength(1);
  await finish(false);
  await expect(page.getByRole('alert')).toHaveText('Couldn’t discard this account. Select Back to try again.');
  await expect(back).toBeFocused();
  await expect(back).toHaveAccessibleDescription(/Select Back to try again/);
  expect(await sheet.textContent()).toBe(original);
  await expect(saved).toBeVisible();

  await back.press('Enter');
  await expect(dialog.getByRole('button', { name: 'Stay here' })).toBeFocused();
  expect(await calls(page, 'discard_account')).toHaveLength(1);
  await confirm.click();
  await expect(back).toHaveAttribute('aria-busy', 'true');
  await expect(saved).toBeVisible();
  await expect(sheet).toBeVisible();
  await finish(true);
  await expect(page.getByRole('heading', { name: 'Create your account' })).toBeFocused();
  await expect(page.getByLabel('Master password', { exact: true })).toHaveValue('');
  await expect(sheet).toHaveCount(0);
  await expect(saved).toHaveCount(0);
  expect(await calls(page, 'discard_account')).toHaveLength(2);
});

test('the lock screen drops the password-only notice and signs out linked accounts only', async ({ page }) => {
  await start(page, { protection: 'file', server: 'https://vault.example.org', email: 'mara@example.com' });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByText('Password only')).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  const dialog = page.getByRole('dialog', { name: 'Sign out of this device?' });
  await expect(dialog).toContainText('Your vault and your Secret Key are removed from this device.');
  await expect(dialog).toContainText('Unlock and sync first to keep them.');
  await expect(dialog).toContainText('3f9a 1c0e 5b7d 42a8 961e 0c4d 7fb2 5a13');
  await expect(dialog).toContainText(
    'Signing in here again needs your Account ID and Secret Key from your recovery kit, and your master password.'
  );
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await dialog.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.waitForTimeout(200);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  expect(await calls(page, 'sign_out')).toHaveLength(1);
});

test('a sign-out that does not finish says so over the lock screen and can be tried again', async ({ page }) => {
  await start(page, { unlocked: true, server: 'https://vault.example.org', stuckSignOuts: 2 });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  const dialog = page.getByRole('dialog', { name: 'Sign out of this device?' });
  await dialog.getByRole('button', { name: 'Sign out' }).click();
  await expect(dialog.getByRole('alert')).toHaveText(
    'Sign-out did not finish. Your vault is still on this device and is now locked. Try again.'
  );
  await expect(page.locator('h1')).toHaveText('Unlock Obsidian');
  const again = dialog.getByRole('button', { name: 'Try again' });
  await expect(again).toBeFocused();
  await again.click();
  await expect(again).not.toHaveAttribute('aria-busy', 'true');
  await expect(dialog.getByRole('alert')).toContainText('Sign-out did not finish.');
  expect(await calls(page, 'sign_out')).toHaveLength(2);

  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByLabel('Master password', { exact: true })).toBeFocused();

  await page.getByRole('button', { name: 'Sign out' }).click();
  await dialog.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  expect(await calls(page, 'sign_out')).toHaveLength(3);
});

test('a sign-out that does not finish on the lock screen leaves the lock screen in place', async ({ page }) => {
  await start(page, { server: 'https://vault.example.org', stuckSignOuts: 1 });
  await page.getByRole('button', { name: 'Sign out' }).click();
  const dialog = page.getByRole('dialog', { name: 'Sign out of this device?' });
  await dialog.getByRole('button', { name: 'Sign out' }).click();
  await expect(dialog.getByRole('alert')).toContainText('Your vault is still on this device and is now locked.');
  await expect(dialog.getByRole('button', { name: 'Try again' })).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeFocused();
});

test('a sign-out that fails after its dialog was closed opens the dialog again', async ({ page }) => {
  await start(page, { server: 'https://vault.example.org', stuckSignOuts: 1 });
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.evaluate(() => {
    const internals = (
      window as unknown as { __TAURI_INTERNALS__: { invoke: (cmd: string, args: unknown) => unknown } }
    ).__TAURI_INTERNALS__;
    const invoke = internals.invoke;
    const held = new Promise(resolve => Object.assign(window, { __finishSignOut: resolve }));
    internals.invoke = async (cmd, args) => {
      if (cmd === 'sign_out') await held;
      return invoke(cmd, args);
    };
  });
  const dialog = page.getByRole('dialog', { name: 'Sign out of this device?' });
  const signOut = dialog.getByRole('button', { name: 'Sign out' });
  await signOut.click();
  await expect(signOut).toHaveAttribute('aria-busy', 'true');
  await signOut.click();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.locator('dialog')).toHaveCount(0);
  await page.evaluate(() => (window as unknown as { __finishSignOut: () => void }).__finishSignOut());
  await expect(dialog.getByRole('alert')).toContainText('Sign-out did not finish.');
  await expect(dialog.getByRole('button', { name: 'Try again' })).toBeVisible();
  expect(await calls(page, 'sign_out')).toHaveLength(1);
});

test('an export that cannot be written says where to go next instead of the system error', async ({ page }) => {
  await start(page, { unlocked: true, exportFails: true });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await page.getByRole('button', { name: 'Export', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Export your vault' });
  await dialog.getByLabel('File password', { exact: true }).fill(GOOD);
  await dialog.getByLabel('Repeat file password').fill(GOOD);
  await dialog.getByRole('button', { name: 'Export encrypted file' }).click();
  await expect(dialog.getByRole('alert')).toHaveText(
    'The export was not saved. Obsidian could not write the file there. Choose another location and try again.'
  );
});

async function openBackup(page: Page, options: Pick<FakeOptions, 'backupResults' | 'holdBackup'> = {}) {
  await start(page, { unlocked: true, ...options });
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await page.getByRole('button', { name: 'Save an encrypted backup' }).click();
  return page.getByRole('dialog', { name: 'Save an encrypted backup' });
}

const BACKUP = 'obsidian-backup-2026-12-20.obsidian';

test('a cancelled backup stays quiet and a written one names its file', async ({ page }) => {
  const dialog = await openBackup(page, { backupResults: [{ saved: null }, { saved: BACKUP }] });
  await expect(dialog).toContainText('Not in it: shared vaults and files attached to items.');
  expect(await calls(page, 'save_backup')).toHaveLength(0);
  const save = dialog.getByRole('button', { name: 'Save backup' });
  await save.click();
  await expect.poll(async () => (await calls(page, 'save_backup')).length).toBe(1);
  await expect(save).toHaveAttribute('aria-busy', 'false');
  await expect(dialog.getByRole('alert')).toHaveCount(0);
  const saved = page.getByRole('dialog', { name: 'Backup saved' });
  await expect(saved).toHaveCount(0);

  await save.click();
  await expect(saved).toContainText(BACKUP);
  await expect(saved).toContainText('Not in it: shared vaults and files attached to items.');
  await expect(dialog).toHaveCount(0);
  await saved.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByRole('button', { name: 'Save an encrypted backup' })).toBeFocused();
  await expect(page.getByRole('button', { name: 'Export', exact: true })).toBeVisible();
});

for (const [error, sentence, retry] of [
  ['file-not-written', 'Couldn’t save the file here.', 'Choose another location'],
  ['invalid', 'Choose a name that doesn’t identify this account.', 'Save backup'],
  ['failed', 'Couldn’t make the backup. Try again.', 'Save backup']
] as const) {
  test(`a backup refused with ${error} explains itself and can be tried again`, async ({ page }) => {
    const dialog = await openBackup(page, { backupResults: [{ error }, { saved: BACKUP }] });
    await dialog.getByRole('button', { name: 'Save backup' }).click();
    await expect(dialog.getByRole('alert')).toHaveText(sentence);
    await dialog.getByRole('button', { name: retry }).click();
    await expect(page.getByRole('dialog', { name: 'Backup saved' })).toContainText(BACKUP);
  });
}

for (const [error, message] of [
  ['recovery-key-unconfirmed', 'Save and check your Recovery Key first.'],
  [
    'recovery-key-unconfirmed-elsewhere',
    'Confirm the new Recovery Key on the device that replaced it, then sync both devices before saving a backup.'
  ]
] as const) {
  test(`a backup waits for a checked Recovery Key when ${error}`, async ({ page }) => {
    const dialog = await openBackup(page, { backupResults: [{ error }] });
    const save = dialog.getByRole('button', { name: 'Save backup' });
    await save.click();
    await expect(dialog.getByRole('alert')).toHaveText(message);
    await expect(save).toBeDisabled();
    await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  });
}

test('a vault without a Recovery Key offers no backup', async ({ page }) => {
  const dialog = await openBackup(page, { backupResults: [{ error: 'no-recovery-key' }] });
  await dialog.getByRole('button', { name: 'Save backup' }).click();
  await expect(dialog.getByRole('alert')).toContainText('This vault has no Recovery Key.');
  await expect(dialog.getByRole('button', { name: 'Save backup' })).toHaveCount(0);
});

test('a backup refused because the vault locked goes to the lock screen', async ({ page }) => {
  const dialog = await openBackup(page, { backupResults: [{ error: 'locked' }] });
  await dialog.getByRole('button', { name: 'Save backup' }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

for (const [result, title, text] of [
  [{ saved: BACKUP }, 'Backup saved', BACKUP],
  [{ error: 'file-not-written' }, 'Save an encrypted backup', 'Couldn’t save the file here.']
] as const) {
  test(`a backup that ends while locked shows "${text}" only after unlocking`, async ({ page }) => {
    const dialog = await openBackup(page, { holdBackup: true, backupResults: [result] });
    await dialog.getByRole('button', { name: 'Save backup' }).click();
    await expect(dialog.getByRole('button', { name: 'Making backup…' })).toHaveAttribute('aria-busy', 'true');
    await page.evaluate(() =>
      (
        window as unknown as { __TAURI_INTERNALS__: { invoke: (cmd: string) => Promise<unknown> } }
      ).__TAURI_INTERNALS__.invoke('lock')
    );
    await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
    await page.evaluate(() => (window as unknown as { __finishBackup: () => void }).__finishBackup());
    await expect(page.getByText(text)).toHaveCount(0);
    await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
    await page.getByRole('button', { name: 'Unlock', exact: true }).click();
    await expect(page.getByRole('dialog', { name: title })).toContainText(text);
  });
}

for (const [system, userAgent, sentence] of [
  [
    'Windows',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0',
    'Obsidian can’t confirm registration for screen lock and sleep notifications.'
  ],
  [
    'Linux',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Obsidian also locks when the screen locks or the computer goes to sleep, if your system reports it. Lock the screen once and see if Obsidian locks too.'
  ]
] as const) {
  test.describe(system, () => {
    test.use({ userAgent });

    test(`settings on ${system} describe screen lock and sleep when registration is unknown`, async ({ page }) => {
      await start(page, { unlocked: true });
      await page.getByRole('button', { name: 'Settings', exact: true }).click();
      await expect(page.locator('.setting', { hasText: 'Lock after inactivity' }).locator('.setting__desc')).toHaveText(
        sentence
      );
    });

    if (system === 'Windows') {
      test('Linux shortcuts stay out of Windows Settings', async ({ page }) => {
        await start(page, { unlocked: true });
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        await expect(page.getByText('Open Obsidian', { exact: true })).toHaveCount(0);
        expect(await calls(page, 'linux_global_shortcut_admit_settings')).toHaveLength(0);
      });

      for (const [sessionLock, suspend, description] of [
        ['registered', 'registered', 'Obsidian is registered for screen lock and sleep notifications.'],
        ['unavailable', 'unavailable', 'Obsidian couldn’t register for screen lock and sleep notifications.'],
        ['unregistered', 'unregistered', 'Obsidian is no longer registered for screen lock and sleep notifications.'],
        [
          'registered',
          'unavailable',
          'Obsidian is registered for screen lock notifications. Obsidian couldn’t register for sleep notifications.'
        ],
        [
          'unregistered',
          'registered',
          'Obsidian is no longer registered for screen lock notifications. Obsidian is registered for sleep notifications.'
        ]
      ] as const) {
        test(`settings refresh screen lock (${sessionLock}) and sleep (${suspend}) on entry`, async ({ page }) => {
          await start(page, {
            unlocked: true,
            lockWatchResults: [
              { sessionLock: 'unknown', suspend: 'unknown' },
              { sessionLock, suspend }
            ]
          });
          await page.getByRole('button', { name: 'Settings', exact: true }).click();
          await expect(page.getByRole('combobox', { name: 'Lock after inactivity' })).toHaveAccessibleDescription(
            description
          );
        });
      }

      test('returning to Security refreshes a pending screen lock registration', async ({ page }) => {
        const pending = { sessionLock: 'unknown', suspend: 'registered' } as const;
        await start(page, {
          unlocked: true,
          lockWatchResults: [pending, pending, { sessionLock: 'registered', suspend: 'registered' }]
        });
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        const lock = page.getByRole('combobox', { name: 'Lock after inactivity' });
        await expect(lock).toHaveAccessibleDescription(
          'Obsidian can’t confirm registration for screen lock notifications. Obsidian is registered for sleep notifications.'
        );
        await page.getByRole('link', { name: 'Appearance' }).click();
        await page.getByRole('link', { name: 'Security', exact: true }).click();
        await expect(lock).toHaveAccessibleDescription(
          'Obsidian is registered for screen lock and sleep notifications.'
        );
      });
    } else {
      test('only explicit setup asks the desktop for a shortcut and reads back the saved key', async ({ page }) => {
        await start(page, { unlocked: true, shortcutResults: [{}, { bindAttempted: true, savedTrigger: 'Super+O' }] });
        expect(await calls(page, 'linux_global_shortcut_admit_settings')).toHaveLength(0);
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        const setup = page.getByRole('button', { name: 'Set up shortcut' });
        await expect(setup).toBeEnabled();
        expect(await calls(page, 'linux_global_shortcut_admit_settings')).toHaveLength(1);
        expect(await calls(page, 'linux_global_shortcut_setup_open_obsidian')).toHaveLength(0);
        await setup.press('Enter');
        await expect(page.locator('#shortcut-status kbd')).toHaveText('Super+O');
        expect(await calls(page, 'linux_global_shortcut_setup_open_obsidian')).toEqual([
          { cmd: 'linux_global_shortcut_setup_open_obsidian', args: {} }
        ]);
        expect(await calls(page, 'linux_global_shortcut_resume_session')).toHaveLength(0);
        await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
        await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
        expect(await calls(page, 'linux_global_shortcut_release_settings')).toHaveLength(1);
      });

      test('an ended session needs explicit resume and a separate setup action', async ({ page }) => {
        await start(page, { unlocked: true, shortcutResults: [{ session: 'ended' }, { session: 'starting' }, {}] });
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        const resume = page.getByRole('button', { name: 'Resume session' });
        await expect(resume).toBeEnabled();
        expect(await calls(page, 'linux_global_shortcut_resume_session')).toHaveLength(0);
        await resume.click();
        await expect(page.getByRole('button', { name: 'Set up shortcut' })).toBeEnabled();
        expect(await calls(page, 'linux_global_shortcut_resume_session')).toHaveLength(1);
        expect(await calls(page, 'linux_global_shortcut_setup_open_obsidian')).toHaveLength(0);
      });

      test('a cancelled attempt requires a new session before retrying', async ({ page }) => {
        await start(page, {
          unlocked: true,
          shortcutResults: [{}, { bindAttempted: true }, {}],
          shortcutError: 'cancelled'
        });
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        const setup = page.getByRole('button', { name: 'Set up shortcut' });
        await setup.click();
        await expect(page.getByText(/Shortcut setup was cancelled/)).toBeVisible();
        expect(await calls(page, 'linux_global_shortcut_resume_session')).toHaveLength(0);
        await page.getByRole('button', { name: 'Restart session' }).click();
        await expect(setup).toBeEnabled();
        expect(await calls(page, 'linux_global_shortcut_setup_open_obsidian')).toHaveLength(1);
      });

      test('retrying a failed status check only reads the existing shortcut', async ({ page }) => {
        await start(page, { unlocked: true, shortcutResults: ['error', { savedTrigger: 'Ctrl+Alt+O' }] });
        await page.getByRole('button', { name: 'Settings', exact: true }).click();
        await expect(page.getByText('Couldn’t check the shortcut.')).toBeVisible();
        await page.getByRole('button', { name: 'Try again' }).click();
        await expect(page.locator('#shortcut-status kbd')).toHaveText('Ctrl+Alt+O');
        expect(await calls(page, 'linux_global_shortcut_setup_open_obsidian')).toHaveLength(0);
        expect(await calls(page, 'linux_global_shortcut_resume_session')).toHaveLength(0);
      });
    }

    test(`settings on ${system} describe a file-backed Secret Key`, async ({ page }) => {
      await start(page, { unlocked: true, protection: 'file' });
      await page.getByRole('button', { name: 'Settings', exact: true }).click();
      const row = page.locator('.setting', { has: page.getByText('Secret Key', { exact: true }) });
      await expect(row.locator('.setting__desc')).toHaveText(
        system === 'Windows'
          ? 'The Secret Key is kept in a file in your Windows profile. On this device your vault is protected by your master password only.'
          : 'The Secret Key is kept in a file on this device. Your vault is protected by your master password only.'
      );
      await expect(row.getByText('Password only', { exact: true })).toBeVisible();
    });
  });
}

test('a local vault has no sign out on the lock screen', async ({ page }) => {
  await start(page, { protection: 'file' });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign out' })).toHaveCount(0);
  await expect(page.getByText('Password only')).toHaveCount(0);
});

test('a vault with restored vaults connects only after the update warning', async ({ page }) => {
  await start(page, { unlocked: true, restoredVaults: true });
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: 'Connect to a server' }).click();
  const dialog = page.getByRole('dialog', { name: 'Connect to a server' });
  await dialog.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
  await dialog.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toContainText('Update Obsidian on all your devices, then select Connect again.');
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toHaveCount(0);
  expect((await calls(page, 'connect_server')).map(call => call.args.allDevicesUpdated)).toEqual([false, true]);
});

test('a local vault connects to a server, then offers sign out with its unsynced count', async ({ page }) => {
  await start(page, { unlocked: true, unsynced: 2 });
  await page.getByRole('button', { name: /^Account:/ }).click();
  await expect(page.getByRole('menuitem', { name: /Sign out/ })).toHaveCount(0);
  await page.getByRole('menuitem', { name: 'Connect to a server' }).click();
  const dialog = page.getByRole('dialog', { name: 'Connect to a server' });
  await dialog.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
  await dialog.getByRole('textbox', { name: 'Master password' }).fill('not the password');
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toContainText('That password did not unlock this vault.');
  await dialog.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toHaveCount(0);
  expect((await calls(page, 'connect_server')).at(-1)?.args).toEqual({
    server: 'https://vault.example.org',
    email: null,
    allDevicesUpdated: false,
    password: MASTER_PASSWORD
  });

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Connect to a server' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  const confirm = page.getByRole('dialog', { name: 'Sign out of this device?' });
  await expect(confirm).toContainText('2 changes on this device have not synced yet');
  await confirm.getByRole('button', { name: 'Cancel' }).click();
  expect(await calls(page, 'sign_out')).toHaveLength(0);

  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(page.getByText('Settings › Import')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Import items' })).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Security', exact: true })).toHaveAttribute('aria-current', 'page');
});

test('the title is checked on save, so the generator opens with one click', async ({ page }) => {
  await start(page, { unlocked: true });
  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login' }).click();
  await page.getByRole('textbox', { name: 'Title' }).focus();
  await page.getByRole('button', { name: 'Generate' }).click();
  await expect(page.getByLabel('Password generator')).toBeVisible();
  await expect(page.getByText('Give this item a title.')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Give this item a title.')).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'Title' })).toBeFocused();
  await page.getByRole('textbox', { name: 'Title' }).fill('E');
  await expect(page.getByText('Give this item a title.')).toHaveCount(0);
  await page.getByRole('textbox', { name: 'Title' }).fill('Example Forge');
  await page.getByRole('button', { name: 'Save' }).click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.getByRole('heading', { name: 'Example Forge' })).toBeVisible();
  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login', exact: true }).click();
  await page.getByRole('textbox', { name: 'Title' }).fill('Example Travel');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(detail.getByRole('heading', { name: 'Example Travel' })).toBeVisible();
});

test('item detail shows strength, opens the website, lists history and names the copy action', async ({ page }) => {
  await start(page, {
    unlocked: true,
    items: [
      {
        kind: 'login',
        title: 'Example Mail',
        fields: [
          { name: 'email', kind: 'email', value: 'mara@example.com' },
          { name: 'password', kind: 'hidden', value: 'Tidal-Gravel-Orbit-52' },
          { name: 'url', kind: 'url', value: 'https://mail.example.com/inbox' }
        ]
      }
    ]
  });
  await page.getByText('Example Mail').first().click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await detail.getByRole('button', { name: 'Show password' }).click();
  await expect(detail.getByText('Strong')).toBeVisible();
  await detail.getByRole('button', { name: 'Open mail.example.com' }).click();
  expect((await calls(page, 'open_website')).map(call => call.args)).toEqual([{ handle: 1, field: 'url' }]);

  await detail.getByRole('button', { name: 'History' }).click();
  const history = page.getByRole('dialog', { name: 'History' });
  await expect(history.getByText('Password changed')).toBeVisible();
  await expect(history.getByText('Created')).toBeVisible();
  await expect(history.getByText('Current')).toBeVisible();
  await page.keyboard.press('Escape');

  await detail.getByRole('button', { name: 'More actions' }).click();
  await expect(page.getByRole('menuitem', { name: 'Show setup QR code…' })).toHaveCount(0);
  await expect(page.getByRole('menuitem', { name: /Copy email/ })).toBeVisible();
  await expect(page.getByRole('menuitem', { name: /Copy username/ })).toHaveCount(0);
  await page.getByRole('menuitem', { name: 'Open website' }).click();
  expect((await calls(page, 'open_website')).at(-1)?.args).toEqual({ handle: 1, field: null });
});

const setupQrFixture = { kind: 'login', title: 'Example OTP', otpAccount: 'demo@example.com', hotp: true, fields: [] };

async function confirmSetupQr(page: Page) {
  const more = page.getByRole('button', { name: 'More actions' });
  await more.click();
  const actions = page.getByRole('menuitem');
  const labels = await actions.allTextContents();
  expect(labels[labels.indexOf('History') + 1]).toBe('Show setup QR code…');
  await actions.getByText('Show setup QR code…').click();
  return page.getByRole('dialog', { name: 'Show setup QR code?' });
}

test('setup QR waits for confirmation, focuses Hide and expires on an absolute timer', async ({ page }) => {
  await page.clock.install();
  await start(page, { unlocked: true, items: [setupQrFixture] });
  const confirm = await confirmSetupQr(page);
  const more = page.getByRole('button', { name: 'More actions' });
  await expect(confirm.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await expect(confirm.getByText(/device you trust/)).toBeVisible();
  expect(await calls(page, 'otp_setup_qr')).toHaveLength(0);
  await page.keyboard.press('Enter');
  await expect(confirm).toHaveCount(0);
  await expect(more).toBeFocused();
  expect(await calls(page, 'otp_setup_qr')).toHaveLength(0);

  await confirmSetupQr(page);
  await confirm.getByRole('button', { name: 'Show QR code' }).click();
  const shown = page.getByRole('dialog', { name: 'Setup QR code', exact: true });
  const qr = shown.getByRole('img', { name: 'Authenticator setup QR code for Example OTP' });
  await expect(qr).toBeVisible();
  await expect(shown.getByRole('button', { name: 'Hide QR code' })).toBeFocused();
  await expect(shown.getByText(/This setup uses a counter/)).toBeVisible();
  expect((await calls(page, 'otp_setup_qr')).map(call => call.args)).toEqual([{ handle: 1 }]);
  await page.clock.fastForward(50_000);
  await expect(shown.getByRole('status')).toHaveText('Setup QR code hides in 10 seconds.');
  await page.clock.fastForward(10_000);
  await expect(qr).toHaveCount(0);
  await expect(more).toBeFocused();
});

test('setup QR discards pending results after Escape, blur, visibility loss and lock', async ({ page }) => {
  await page.clock.install();
  await start(page, { unlocked: true, items: [setupQrFixture], slowQr: 1000 });
  const confirm = page.getByRole('dialog', { name: 'Show setup QR code?' });
  for (const clear of [
    () => page.keyboard.press('Escape'),
    () => page.evaluate(() => window.dispatchEvent(new Event('blur'))),
    () =>
      page.evaluate(() => {
        Object.defineProperty(document, 'hidden', { configurable: true, value: true });
        document.dispatchEvent(new Event('visibilitychange'));
        Reflect.deleteProperty(document, 'hidden');
      }),
    () => page.keyboard.press('Control+Shift+l')
  ]) {
    await confirmSetupQr(page);
    await confirm.getByRole('button', { name: 'Show QR code' }).click();
    await expect(confirm.getByRole('button', { name: 'Preparing QR code…' })).toBeVisible();
    await clear();
    await page.clock.fastForward(1100);
    await expect(page.getByRole('dialog', { name: /setup QR code/ })).toHaveCount(0);
    await expect(page.locator('.setup-qr')).toHaveCount(0);
  }
  await expect(page.getByRole('button', { name: 'Unlock' })).toBeVisible();
});

test('sign-in refuses a short Account ID on step 1, then registers the device with the kit values', async ({
  page
}) => {
  await start(page, { exists: false });
  await page.getByRole('button', { name: 'I already have an account' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();

  const id = page.getByRole('textbox', { name: 'Account ID' });
  await expect(id).toHaveAttribute('aria-describedby', 'account-hint');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('textbox', { name: 'Server address' })).toBeFocused();
  await expect(page.getByText('Enter the server address.')).toBeVisible();
  await expect(page.getByText('Enter your master password.')).toBeVisible();
  await page.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
  await expect(page.getByText('Enter the server address.')).toHaveCount(0);
  await id.fill('abc123');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(id).toHaveAccessibleDescription(/An Account ID has 32 characters/);
  await expect(id).toBeFocused();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();

  await id.fill(
    `  ${ACCOUNT_ID.replace('5b7d', '597d')
      .toUpperCase()
      .replace(/(.{4})(?=.)/g, '$1-')}  `
  );
  await expect(id).toHaveValue('3f9a 1c0e 597d 42a8 961e 0c4d 7fb2 5a13');
  await id.evaluate((input: HTMLInputElement) => input.setSelectionRange(12, 12));
  await page.keyboard.press('Backspace');
  await page.keyboard.type('b');
  await expect(id).toHaveValue('3f9a 1c0e 5b7d 42a8 961e 0c4d 7fb2 5a13');
  expect(await id.evaluate((input: HTMLInputElement) => input.selectionStart)).toBe(12);
  await expect(page.getByText('32 / 32')).toBeVisible();
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('textbox', { name: 'Master password' })).toBeFocused();
  await expect(page.getByText('Enter your master password.')).toBeVisible();
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();

  await expect(page.getByRole('heading', { name: 'Enter your Secret Key' })).toBeVisible();
  await expect(page.getByText('Account ID 3f9a 1c0e 5b7d 42a8 961e 0c4d 7fb2 5a13')).toBeVisible();
  const key = page.getByRole('textbox', { name: 'Secret Key' });
  await expect(key).toHaveAttribute('aria-describedby', 'key-hint');
  await key.fill(SECRET_KEY.replace('AMP1', 'AMP2'));
  await page.getByRole('button', { name: 'Register this device' }).click();
  await expect(key).toHaveAccessibleDescription(/This Account ID and Secret Key do not belong together/);

  await key.focus();
  await key.evaluate((input: HTMLInputElement) => input.setSelectionRange(24, 24));
  await page.keyboard.press('Backspace');
  await page.keyboard.type('1');
  await expect(key).toHaveValue(SECRET_KEY);
  await page.getByRole('button', { name: 'Register this device' }).click();
  await expect(page.getByRole('heading', { name: 'This device is registered' })).toBeVisible();
  expect((await calls(page, 'sign_in')).at(-1)?.args).toEqual({
    server: 'https://vault.example.org',
    account: ACCOUNT_ID,
    password: MASTER_PASSWORD,
    secretKey: `S1-${SECRET_KEY}`
  });
});

type SignInBackend = {
  __TAURI_INTERNALS__: { invoke: (cmd: string, args?: unknown) => Promise<unknown> };
  __finishRegistration: () => void;
  __releaseStatus: () => void;
};

async function enterSignIn(page: Page) {
  await page.getByLabel('Server address').fill('https://vault.example.org');
  await page.getByLabel('Account ID').fill(ACCOUNT_ID);
  await page.getByLabel('Master password', { exact: true }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
}

test('a lock clears both sign-in steps and a later locked result supersedes the empty status', async ({ page }) => {
  await start(page, { exists: false });
  await page.getByRole('button', { name: 'I already have an account' }).click();
  await enterSignIn(page);
  const key = page.getByLabel('Secret Key', { exact: true });
  await key.fill(SECRET_KEY);
  await page.evaluate(async () => {
    const backend = window as unknown as SignInBackend;
    const internals = backend.__TAURI_INTERNALS__;
    const invoke = internals.invoke;
    internals.invoke = async (cmd, args) => {
      const reply = await invoke(cmd, args);
      if (cmd === 'status' && !backend.__releaseStatus) {
        await new Promise<void>(resolve => {
          backend.__releaseStatus = resolve;
        });
      }
      if (cmd === 'sign_in') throw { code: 'locked' };
      return reply;
    };
    await invoke('lock');
  });
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeFocused();
  await expect(page.locator('#password')).toHaveValue('');
  await enterSignIn(page);
  await expect(key).toHaveValue('');
  await key.fill(SECRET_KEY);
  await page.getByRole('button', { name: 'Register this device' }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await page.evaluate(() => (window as unknown as SignInBackend).__releaseStatus());
  await expect(page.locator('#password')).toBeFocused();
  await expect(page.locator('#password')).toHaveValue('');
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
});

for (const outcome of ['locked', 'success', 'refused'] as const) {
  test(`a lock before installation discards a late ${outcome} reply and routes from final status`, async ({ page }) => {
    await start(page, { exists: false });
    await page.getByRole('button', { name: 'I already have an account' }).click();
    await enterSignIn(page);
    await page.locator('#secret-key').fill(SECRET_KEY);
    await page.evaluate(result => {
      const internals = (window as unknown as SignInBackend).__TAURI_INTERNALS__;
      const invoke = internals.invoke;
      internals.invoke = async (cmd, args) => {
        if (cmd !== 'sign_in') return invoke(cmd, args);
        await invoke('lock');
        await new Promise<void>(resolve => Object.assign(window, { __finishRegistration: resolve }));
        if (result === 'refused') throw { code: 'refused' };
        await invoke(cmd, args);
        if (result === 'locked') throw { code: 'locked' };
      };
    }, outcome);
    await page.getByRole('button', { name: 'Register this device' }).click();
    await expect(page.locator('#secret-key')).toHaveCount(0);
    await page.evaluate(() => (window as unknown as SignInBackend).__finishRegistration());
    if (outcome === 'refused') {
      await expect(page.getByRole('alert')).toHaveCount(0);
      await page.getByRole('button', { name: 'Create a vault' }).click();
      await expect(page.locator('#new-password')).toHaveValue('');
      await expect(page.getByRole('alert')).toHaveCount(0);
      return;
    }
    await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
    const password = page.locator('#password');
    await expect(password).toBeFocused();
    await expect(password).toHaveValue('');
    expect(await calls(page, 'unlock')).toHaveLength(0);
    await password.fill(MASTER_PASSWORD);
    await password.press('Enter');
    await expect(page.getByText('Your vault is empty.')).toBeVisible();
  });
}

test('a recovery kit that was never saved comes back after unlocking', async ({ page }) => {
  await start(page, { kitPending: true });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('heading', { name: 'Save your recovery kit' })).toBeVisible();
  await expect(page.getByRole('note')).toContainText('Obsidian locked before this kit was saved.');
  await expect(page.getByRole('note')).toContainText('These are the same keys that were made');
  await expect(page.getByText('Step 2 of 5 · Recovery kit')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Back' })).toHaveCount(0);
  await expect(page.getByRole('figure', { name: 'Recovery kit preview' }).locator('.key--id')).toHaveText(ACCOUNT_ID);
  await page.getByRole('button', { name: 'Save kit' }).click();
  await expect(page.getByText('Saved as a text file')).toBeVisible();
  await page.getByRole('button', { name: 'I saved it, continue' }).click();
  await expect(page.getByRole('heading', { name: 'Check your kit' })).toBeVisible();
  await page.getByRole('textbox', { name: 'Last four characters of the Recovery Key' }).fill('0017');
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByRole('heading', { name: 'Choose a theme' })).toBeVisible();
});

test('a Secret Key that could not be kept warns in the vault and in settings', async ({ page }) => {
  await start(page, { unlocked: true, protection: 'none' });
  const banner = page.locator('.banner.status--warning');
  const warning =
    'Obsidian could not save your Secret Key this time. Keep your recovery kit handy. You may need the key again to unlock.';
  await expect(banner).toHaveText(warning);
  await expect(page.locator('#kit-live')).toHaveText(warning);
  await banner.getByRole('button', { name: 'Dismiss' }).click();
  await expect(banner).toHaveCount(0);
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(
    page.getByText('You may need to enter this key from your recovery kit the next time you unlock.')
  ).toBeVisible();
  await expect(page.getByText('Save failed', { exact: true })).toBeVisible();
});

test('a Secret Key sealed by Windows says in settings what that protects', async ({ page }) => {
  await start(page, { unlocked: true, protection: 'dpapi' });
  await expect(page.locator('.banner.status--warning')).toHaveCount(0);
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(
    page.getByText(
      'Sealed by Windows for your account, so a copy of the file alone does not reveal it. Programs running as you can open it, and so can an administrator of this device or its domain.'
    )
  ).toBeVisible();
  await expect(page.getByText('Save failed', { exact: true })).toHaveCount(0);
});

test('maintenance stays visible while local controls work and clears on the next sync result', async ({ page }) => {
  const banner = `<a href="https://example.com">Operator notice</a>\nتحديث ${'x'.repeat(160)}`;
  await start(page, {
    unlocked: true,
    server: 'https://vault.example.org',
    protection: 'none',
    syncResults: [{ maintenance: banner }, { maintenance: null }, 'sync-unavailable', 'unreachable', 'synced']
  });

  const notice = page.locator('.banner').filter({ hasText: 'Server maintenance' });
  const account = page.getByRole('button', { name: /^Account:/ });
  await expect(notice).toContainText('You can still receive updates.');
  await expect(notice).toContainText('Changes you make stay on this device until they can sync.');
  await expect(notice.locator('bdi')).toHaveText(banner);
  await expect(notice.getByRole('link')).toHaveCount(0);
  await expect(notice.getByRole('button')).toHaveCount(0);
  await expect(account).toHaveAccessibleName(/maintenance/i);
  await expect(page.getByLabel('New item', { exact: true })).toBeEnabled();
  await expect(page.locator('.list-pane__tools > .banner').first()).toContainText('Secret Key');

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('Maintenance', { exact: true }).last()).toBeVisible();
  const sync = page.getByRole('button', { name: 'Sync now' });
  await sync.click();
  await expect(notice.locator('bdi')).toHaveCount(0);
  await expect(account).toHaveAccessibleName(/maintenance/i);
  await sync.click();
  await expect(account).toHaveAccessibleName(/server unavailable/i);
  await expect(notice).toHaveCount(0);
  await sync.click();
  await expect(account).toHaveAccessibleName(/offline/i);
  await sync.click();
  await expect(account).toHaveAccessibleName(/synced/i);
});

test('locking discards a late maintenance reply even after unlocking again', async ({ page }) => {
  await start(page, {
    unlocked: true,
    server: 'https://vault.example.org',
    syncResults: [{ maintenance: 'Late operator text', delay: 1000 }, 'synced']
  });
  await expect.poll(async () => (await calls(page, 'sync_now')).length).toBe(1);
  await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.getByRole('button', { name: /^Account:.*synced/i })).toBeVisible();
  await page.waitForTimeout(1000);
  await expect(page.getByText(/Server maintenance|Late operator text/)).toHaveCount(0);
});

const fingerprint = 'SHA256:qdYmc5m8pgaK0Z4c3UKa0J3GxnP+fmybOhif7In1F3A';

async function requestSignature(
  page: Page,
  requestId: string,
  deadlineMs = 60_000,
  requesterLabel = 'Unknown requester'
) {
  await expect(page.getByText('Your vault is empty.')).toBeVisible();
  await page.evaluate(
    summary => {
      const backend = window as unknown as { __fakeEmit: (event: string, payload: unknown) => void };
      backend.__fakeEmit('ssh-approval-requested', summary);
    },
    { requestId, deadlineMs, keyName: `Work key ${requestId}`, fingerprint, requesterLabel }
  );
  return page.getByRole('dialog', { name: 'Sign with this SSH key?' });
}

test('SSH signing defaults to Deny and dismissals deny only the displayed request', async ({ page }) => {
  await start(page, { unlocked: true });
  for (const action of ['Enter', 'Escape', 'Close']) {
    const dialog = await requestSignature(page, action);
    await expect(dialog.getByRole('button', { name: 'Deny' })).toBeFocused();
    await expect(dialog.getByText('Unknown requester')).toBeVisible();
    await expect(dialog.getByText(fingerprint)).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Approve once' })).toBeDisabled();
    if (action === 'Close') await dialog.getByRole('button', { name: 'Close' }).click();
    else await page.keyboard.press(action);
    await expect(dialog).toHaveCount(0);
  }
  expect((await calls(page, 'ssh_agent_deny')).map(call => call.args)).toEqual([
    { requestId: 'Enter' },
    { requestId: 'Escape' },
    { requestId: 'Close' }
  ]);
  expect(await calls(page, 'ssh_agent_approve')).toEqual([]);
});

test('SSH approvals isolate concurrent keys, passwords and failures', async ({ page }) => {
  await start(page, { unlocked: true });
  const dialog = await requestSignature(page, 'one', 60_000, 'Terminal');
  await expect(dialog.getByText('Terminal')).toBeVisible();
  const password = dialog.getByLabel('Master password', { exact: true });
  await password.fill(MASTER_PASSWORD);
  await password.press('Enter');
  await requestSignature(page, 'two');
  await expect(dialog.getByText('Work key one')).toBeVisible();
  const approve = dialog.getByRole('button', { name: 'Approve once' });
  await approve.click();
  await expect(dialog.getByText('Work key two')).toBeVisible();
  await expect(password).toHaveValue('');
  await expect(dialog.getByRole('button', { name: 'Deny' })).toBeFocused();
  await password.fill('incorrect');
  await approve.click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole('alert')).toContainText('Start a new SSH signing request');
  expect((await calls(page, 'ssh_agent_approve')).map(call => call.args)).toEqual([
    { requestId: 'one', password: MASTER_PASSWORD, secretKey: null },
    { requestId: 'two', password: 'incorrect', secretKey: null }
  ]);
  expect(await calls(page, 'ssh_agent_deny')).toEqual([]);
  expect(await calls(page, 'unlock')).toEqual([]);
});

test('SSH signing asks for an unstored Secret Key before consuming the request', async ({ page }) => {
  await start(page, { unlocked: true, protection: 'none', needsSecretKey: true });
  const dialog = await requestSignature(page, 'account');
  await dialog.getByLabel('Master password', { exact: true }).fill(MASTER_PASSWORD);
  const approve = dialog.getByRole('button', { name: 'Approve once' });
  await expect(approve).toBeDisabled();
  await dialog.getByLabel('Secret Key', { exact: true }).fill(SECRET_KEY);
  await approve.click();
  await expect(dialog).toHaveCount(0);
  expect((await calls(page, 'ssh_agent_approve')).map(call => call.args)).toEqual([
    { requestId: 'account', password: MASTER_PASSWORD, secretKey: `S1-${SECRET_KEY}` }
  ]);
});

test('SSH timeout drops queued requests at their original deadlines and lock clears the prompt', async ({ page }) => {
  await page.clock.install();
  await start(page, { unlocked: true });
  const dialog = await requestSignature(page, 'first', 10_000);
  await dialog.getByLabel('Master password', { exact: true }).fill(MASTER_PASSWORD);
  await requestSignature(page, 'queued', 5000);
  await page.clock.fastForward(11_000);
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, 'ssh_agent_deny')).toEqual([]);
  await requestSignature(page, 'lock');
  await expect(dialog.getByText('Work key lock')).toBeVisible();
  await page.keyboard.press('Control+Shift+l');
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, 'ssh_agent_approve')).toEqual([]);
});

test('unsupported vaults only offer password unlock', async ({ page }) => {
  await start(page, { deviceUnlock: 'unsupported' });
  await expect(page.getByLabel('Master password', { exact: true })).toBeFocused();
  await expect(page.getByRole('button', { name: 'Unlock with device' })).toHaveCount(0);
  await page.locator('#password').fill(MASTER_PASSWORD);
  await page.keyboard.press('Enter');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('Lock after inactivity')).toBeVisible();
  await expect(page.getByText(/Device unlock/)).toHaveCount(0);
  expect(await calls(page, 'unlock_with_device')).toHaveLength(0);
});

test('device unlock needs a password to change and a fresh action after every lock', async ({ page }) => {
  await start(page, { deviceUnlock: 'off', unlocked: true });
  const settings = page.getByRole('button', { name: 'Settings', exact: true });
  const lock = page.getByRole('button', { name: 'Lock vault', exact: true });
  const dialog = page.getByRole('dialog');
  const password = dialog.getByLabel('Master password', { exact: true });
  const device = page.getByRole('button', { name: 'Unlock with device' });
  await settings.click();
  await page.getByRole('button', { name: 'Turn on' }).click();
  await expect(dialog).toContainText('without another prompt');
  await expect(password).toBeFocused();
  await expect(dialog.getByRole('button', { name: 'Turn on' })).toBeDisabled();
  expect(await calls(page, 'enable_device_unlock')).toHaveLength(0);
  await password.fill('incorrect');
  await password.press('Enter');
  await expect(password).toHaveAccessibleDescription(/did not match/);
  await expect(password).toBeFocused();
  await password.fill(MASTER_PASSWORD);
  await password.press('Enter');
  await expect(page.getByText('Device unlock · On')).toBeVisible();
  await lock.click();
  await expect(page.locator('#password')).toBeFocused();
  expect(await calls(page, 'unlock_with_device')).toHaveLength(0);
  await device.press('Enter');
  await lock.click();
  await expect(device).toBeVisible();
  expect(await calls(page, 'unlock_with_device')).toHaveLength(1);
  await page.locator('#password').fill(MASTER_PASSWORD);
  await page.keyboard.press('Enter');
  await settings.click();
  await page.getByRole('button', { name: 'Turn off' }).click();
  await expect(dialog.getByRole('button', { name: 'Turn off' })).toBeDisabled();
  expect(await calls(page, 'disable_device_unlock')).toHaveLength(0);
  await password.fill(MASTER_PASSWORD);
  await password.press('Enter');
  await expect(page.getByText('Device unlock · Off')).toBeVisible();
  await lock.click();
  await expect(page.locator('#password')).toBeFocused();
  await expect(device).toHaveCount(0);
  expect(await calls(page, 'unlock_with_device')).toHaveLength(1);
});

test('a missing key leaves the password ready and setup can repair the key', async ({ page }) => {
  await start(page, { deviceUnlock: 'on', missingDeviceKey: true, protection: 'file' });
  await page.reload();
  const password = page.locator('#password');
  await expect(password).toBeFocused();
  expect(await calls(page, 'unlock_with_device')).toHaveLength(0);
  await password.fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock with device' }).click();
  await expect(page.getByRole('alert')).toContainText('Use your master password');
  await expect(password).toBeFocused();
  await expect(password).toHaveAccessibleDescription(/Device unlock is unavailable\. Use your master password/);
  await expect(password).toHaveValue(MASTER_PASSWORD);
  await password.press('Enter');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('Password only')).toHaveCount(0);
  await page.getByRole('button', { name: 'Set up again' }).click();
  await page.locator('#device-password').fill(MASTER_PASSWORD);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
  await page.getByRole('button', { name: 'Unlock with device' }).click();
  await expect(page.getByText('Your vault is empty.')).toBeVisible();
});

test('losing focus during a device unlock cancels it without a retry', async ({ page }) => {
  await start(page, { deviceUnlock: 'on', slowDevice: 500 });
  await page.getByRole('button', { name: 'Unlock with device' }).click();
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await expect(page.locator('#password')).toBeFocused();
  await expect.poll(() => calls(page, 'lock')).toHaveLength(1);
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  expect(await calls(page, 'unlock_with_device')).toHaveLength(1);
});

for (const deviceSyncError of ['unreachable', 'sync-unavailable'] as const) {
  test(`removal can be retried after ${deviceSyncError} even with a missing key`, async ({ page }) => {
    await start(page, { deviceUnlock: 'on', unlocked: true, server: 'https://vault.example.org', deviceSyncError });
    const settings = page.getByRole('button', { name: 'Settings', exact: true });
    const turnOff = async () => {
      await settings.click();
      await page.getByRole('button', { name: 'Turn off' }).click();
      await page.locator('#device-password').fill(MASTER_PASSWORD);
      await page.keyboard.press('Enter');
    };
    await turnOff();
    const error = page.getByRole('dialog').getByRole('alert');
    await expect(error).toContainText(
      deviceSyncError === 'unreachable' ? 'reach the server' : 'Sync is temporarily unavailable'
    );
    await expect(error).toContainText('key may already be gone');
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
    await page.getByRole('button', { name: 'Unlock with device' }).click();
    await expect(page.locator('#password')).toBeFocused();
    await page.locator('#password').fill(MASTER_PASSWORD);
    await page.keyboard.press('Enter');
    await turnOff();
    await expect(page.getByText('Device unlock · Off')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
  });
}
