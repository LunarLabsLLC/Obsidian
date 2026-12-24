import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const SERVER = 'https://vault.example.org';

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls.filter(
        call => call.cmd === name
      ),
    cmd
  );

test('schedule account deletion, dismiss banner with Later, and cancel with Keep the account', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    server: SERVER,
    email: 'mara@example.com'
  });
  await page.goto('/');

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('Delete account')).toBeVisible();
  await page.getByRole('button', { name: 'Delete account' }).click();

  const dialog = page.getByRole('dialog', { name: 'Delete your account?' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText('Your vault is deleted from vault.example.org')).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Save an encrypted backup' })).toBeVisible();

  await dialog.getByRole('button', { name: 'Delete account' }).click();
  await expect(dialog.getByText('Enter your master password.')).toBeVisible();

  const password = dialog.getByRole('textbox', { name: 'Master password' });
  await password.fill('wrong-password');
  await dialog.getByRole('button', { name: 'Delete account' }).click();
  await expect(dialog.getByText('That master password did not match. Try again.')).toBeVisible();

  await password.fill(MASTER_PASSWORD);
  await dialog.getByRole('button', { name: 'Delete account' }).click();
  await expect(dialog).toHaveCount(0);

  const settingsBanner = page.locator('.settings-security .banner.status--warning');
  await expect(settingsBanner).toBeVisible();
  await expect(settingsBanner.getByText(/Your Obsidian account is set to be deleted on/)).toBeVisible();
  await expect(settingsBanner.getByText('Your vault is deleted from vault.example.org then.')).toBeVisible();

  await page.getByRole('button', { name: /All items/ }).click();
  const vaultBanner = page.locator('.list-pane__tools .banner.status--warning');
  await expect(vaultBanner).toBeVisible();
  await expect(vaultBanner.getByRole('button', { name: 'Keep the account' })).toBeVisible();
  await vaultBanner.getByRole('button', { name: 'Later' }).click();
  await expect(vaultBanner).toHaveCount(0);

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(settingsBanner).toBeVisible();
  await settingsBanner.getByRole('button', { name: 'Keep the account' }).click();
  await expect(settingsBanner).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Delete account' })).toBeVisible();

  expect((await calls(page, 'schedule_account_deletion')).length).toBe(2);
  expect((await calls(page, 'cancel_account_deletion')).length).toBe(1);
});

test('blocking organizations refuse deletion before asking for the master password', async ({ page }) => {
  const orgId = '0123456789abcdef0123456789abcdef';
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    server: SERVER,
    deletion: { blockingOrgs: [orgId] }
  });
  await page.goto('/');

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await page.getByRole('button', { name: 'Delete account' }).click();

  const dialog = page.getByRole('dialog', { name: 'You cannot delete your account yet' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText(orgId)).toBeVisible();
  await expect(dialog.getByText(/Make someone else an owner before you delete your account/)).toBeVisible();
  await expect(dialog.getByRole('textbox', { name: 'Master password' })).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Back' }).click();
  await expect(dialog).toHaveCount(0);
});

test('interrupted deletion stays unknown until its receipt resolves on Check again', async ({ page }) => {
  const dueAt = Math.floor(Date.now() / 1000) + 7 * 86_400;
  const options: FakeOptions = {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    server: SERVER,
    deletion: {
      pending: {
        id: 'aa'.repeat(16),
        action: 'schedule',
        expiresAt: Math.floor(Date.now() / 1000) + 600,
        legacyUnknown: false
      },
      statusResults: [
        {
          dueAt: null,
          blockingOrgs: [],
          pending: {
            id: 'aa'.repeat(16),
            action: 'schedule',
            expiresAt: Math.floor(Date.now() / 1000) + 600,
            legacyUnknown: false
          },
          resolved: null
        },
        {
          dueAt,
          blockingOrgs: [],
          pending: null,
          resolved: { action: 'schedule', outcome: 'settled', dueAt }
        }
      ]
    }
  };
  await page.addInitScript(installFakeBackend, options);
  await page.goto('/');

  const banner = page.locator('.list-pane__tools .banner.status--warning');
  await expect(banner).toContainText('Account deletion status unknown');
  await banner.getByRole('button', { name: 'Check again' }).click();
  await expect(banner).toContainText('Your Obsidian account is set to be deleted on');
  await expect(banner.getByRole('button', { name: 'Keep the account' })).toBeVisible();
});

test('account-gone stops syncing, keeps the local vault readable, and offers backup before sign-out', async ({
  page
}) => {
  const options: FakeOptions = {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    server: SERVER,
    syncResults: ['account-gone'],
    deletion: { statusResults: [{ error: 'account-gone' }] },
    items: [
      {
        kind: 'login',
        title: 'Kept Local Item',
        fields: [{ name: 'username', kind: 'text', value: 'mara@example.com' }]
      }
    ]
  };
  await page.addInitScript(installFakeBackend, options);
  await page.goto('/');

  const banner = page.locator('.list-pane__tools .banner.status--danger');
  await expect(banner).toBeVisible();
  await expect(banner).toContainText('This account was deleted on vault.example.org.');
  await expect(banner.getByRole('button', { name: 'Save an encrypted backup' })).toBeVisible();
  await expect(banner.getByRole('button', { name: 'Sign out' })).toBeVisible();
  await expect(page.getByText('Kept Local Item').first()).toBeVisible();

  await banner.getByRole('button', { name: 'Save an encrypted backup' }).click();
  const backupDialog = page.getByRole('dialog', { name: 'Save an encrypted backup' });
  await expect(backupDialog).toBeVisible();
  await backupDialog.getByRole('button', { name: 'Cancel' }).click();

  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Sync now' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Delete account' })).toHaveCount(0);
});
