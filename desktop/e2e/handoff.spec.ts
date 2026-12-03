import { expect, type Page, test } from '@playwright/test';
import { type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const GOOD = 'tidal-gravel-orbit-ember-52';

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls.filter(
        call => call.cmd === name
      ),
    cmd
  );

async function start(page: Page, options: Omit<FakeOptions, 'password'>) {
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...options });
  await page.goto('/');
}

test('sign-up shows every error, prints the kit, confirms going back and can stay local', async ({ page }) => {
  await start(page, { exists: false, register: 'unreachable' });
  await expect(page.getByRole('heading', { name: 'Create your account' })).toBeVisible();

  await page.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
  await page.getByRole('textbox', { name: 'Master password', exact: true }).fill('short');
  await page.getByRole('textbox', { name: 'Repeat master password' }).fill('other');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText('Enter both a server address and an email')).toBeVisible();
  await expect(page.getByText('Use at least 12 characters.')).toBeVisible();
  await expect(page.getByText('The two passwords are different.')).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'Email' })).toBeFocused();

  const account = async () => {
    await page.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
    await page.getByRole('textbox', { name: 'Email' }).fill('mara.demo@example.com');
    await page.getByRole('textbox', { name: 'Master password', exact: true }).fill(GOOD);
    await page.getByRole('textbox', { name: 'Repeat master password' }).fill(GOOD);
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { name: 'Save your recovery kit' })).toBeVisible();
  };
  await account();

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
  await page.getByRole('textbox', { name: 'Last four characters of the Recovery Key' }).fill('0007');
  await page.getByRole('button', { name: 'Confirm' }).click();
  const banner = page.getByRole('alert').filter({ hasText: 'The server did not register your account.' });
  await expect(banner).toContainText('vault.example.org could not be reached.');
  await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
  await page.getByRole('button', { name: 'Continue on this device' }).click();
  await expect(page.getByRole('heading', { name: 'Choose a theme' })).toBeVisible();
  expect((await calls(page, 'confirm_kit')).map(call => call.args)).toEqual([{ local: false }, { local: true }]);
});

test('the lock screen drops the password-only notice and signs out linked accounts only', async ({ page }) => {
  await start(page, { protection: 'password-only', server: 'https://vault.example.org', email: 'mara@example.com' });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByText('Password only')).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  const dialog = page.getByRole('dialog', { name: 'Sign out of this device?' });
  await expect(dialog).toContainText('Your vault and your Secret Key are removed from this device.');
  await expect(dialog).toContainText('Unlock and sync first to keep them.');
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await dialog.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.waitForTimeout(200);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  expect(await calls(page, 'sign_out')).toHaveLength(1);
});

test('a local vault has no sign out on the lock screen', async ({ page }) => {
  await start(page, { protection: 'password-only' });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign out' })).toHaveCount(0);
  await expect(page.getByText('Password only')).toHaveCount(0);
});

test('a local vault connects to a server, then offers sign out with its unsynced count', async ({ page }) => {
  await start(page, { unlocked: true, unsynced: 2 });
  await page.getByRole('button', { name: /^Account:/ }).click();
  await expect(page.getByRole('menuitem', { name: /Sign out/ })).toHaveCount(0);
  await page.getByRole('menuitem', { name: 'Connect to a server' }).click();
  const dialog = page.getByRole('dialog', { name: 'Connect to a server' });
  await dialog.getByRole('textbox', { name: 'Server address' }).fill('https://vault.example.org');
  await dialog.getByRole('textbox', { name: 'Email' }).fill('mara@example.com');
  await dialog.getByRole('textbox', { name: 'Master password' }).fill('not the password');
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toContainText('That password did not unlock this vault.');
  await dialog.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await dialog.getByRole('button', { name: 'Connect' }).click();
  await expect(dialog).toHaveCount(0);
  expect((await calls(page, 'connect_server')).at(-1)?.args).toEqual({
    server: 'https://vault.example.org',
    email: 'mara@example.com',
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
  await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();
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
  await expect(detail.getByText('Strong')).toBeVisible();
  await detail.getByRole('button', { name: 'Open mail.example.com' }).click();
  expect((await calls(page, 'open_website')).map(call => call.args)).toEqual([{ handle: 1, field: 'url' }]);

  await detail.getByRole('button', { name: 'History · 2 versions' }).click();
  const history = page.getByRole('dialog', { name: 'History' });
  await expect(history.getByText('Password changed')).toBeVisible();
  await expect(history.getByText('Created')).toBeVisible();
  await expect(history.getByText('Current')).toBeVisible();
  await page.keyboard.press('Escape');

  await detail.getByRole('button', { name: 'More actions' }).click();
  await expect(page.getByRole('menuitem', { name: /Copy email/ })).toBeVisible();
  await expect(page.getByRole('menuitem', { name: /Copy username/ })).toHaveCount(0);
  await page.getByRole('menuitem', { name: 'Open website' }).click();
  expect((await calls(page, 'open_website')).at(-1)?.args).toEqual({ handle: 1, field: null });
});
