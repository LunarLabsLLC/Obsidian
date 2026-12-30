import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls
        .filter(call => call.cmd === name)
        .map(call => call.args),
    cmd
  );

const start = async (page: Page, options: Partial<FakeOptions> = {}) => {
  const fake: FakeOptions = {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    vaults: [
      { id: 'personal', name: 'Personal', icon: 'home', personal: true },
      { id: 'lab', name: 'Homelab', icon: 'server', personal: true },
      { id: 'team', name: 'Shared', icon: 'vault', personal: false }
    ],
    ...options
  };
  await page.addInitScript(installFakeBackend, fake);
  await page.goto('/');
};

const row = (page: Page, name: string) =>
  page.locator('.sidebar').getByRole('button', { name: new RegExp(`^${name},`) });
const drawing = (page: Page, name: string) => row(page, name).locator('.icon').first().innerHTML();
const account = (page: Page) => page.getByRole('button', { name: /^Account:/ });

test('a new vault takes the picked icon and shows it in the sidebar', async ({ page }) => {
  await start(page);
  await page.getByRole('button', { name: 'New vault' }).click();
  const dialog = page.getByRole('dialog', { name: 'New vault' });
  const icons = dialog.getByRole('radiogroup', { name: 'Icon' });
  await expect(icons.getByRole('radio')).toHaveCount(6);
  await expect(icons.getByRole('radio', { name: 'Vault' })).toBeChecked();
  await dialog.getByRole('button', { name: 'Create vault' }).click();
  await expect(dialog.getByText('Give the vault a name.')).toBeVisible();
  await dialog.getByRole('textbox', { name: 'Name' }).fill('Trips');
  await icons.getByRole('radio', { name: 'Vault' }).focus();
  await page.keyboard.press('ArrowLeft');
  await expect(icons.getByRole('radio', { name: 'Plane' })).toBeChecked();
  await dialog.getByRole('button', { name: 'Create vault' }).click();
  await expect(dialog).toHaveCount(0);
  await expect(row(page, 'Trips')).toHaveAttribute('aria-current', 'true');
  expect(await calls(page, 'create_vault')).toEqual([{ name: 'Trips', icon: 'plane' }]);
  const drawings = await Promise.all(['Personal', 'Homelab', 'Shared', 'Trips'].map(name => drawing(page, name)));
  expect(new Set(drawings).size).toBe(4);
});

test('a rename sends only what changed', async ({ page }) => {
  await start(page);
  await row(page, 'Homelab').click();
  const open = async (scope: string) => {
    await page.locator('.switcher', { hasText: scope }).click();
    await page.getByRole('menuitem', { name: 'Rename vault' }).click();
    return page.getByRole('dialog', { name: 'Rename vault' });
  };
  let dialog = await open('Homelab');
  await expect(dialog.getByRole('radio', { name: 'Server' })).toBeChecked();
  await dialog.getByRole('textbox', { name: 'Name' }).fill('Lab');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  await expect(row(page, 'Lab')).toBeVisible();
  dialog = await open('Lab');
  await dialog.getByRole('radio', { name: 'Briefcase' }).check();
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, 'edit_vault')).toEqual([
    { vault: 'lab', name: 'Lab', icon: null },
    { vault: 'lab', name: null, icon: 'briefcase' }
  ]);

  await row(page, 'Shared').click();
  await page.locator('.switcher', { hasText: 'Shared' }).click();
  await expect(page.getByRole('menuitem', { name: 'New vault' })).toBeVisible();
  await expect(page.getByRole('menuitem', { name: 'Rename vault' })).toHaveCount(0);
});

test('the account name is set in Settings and cleared again', async ({ page }) => {
  const email = 'mara.demo@example.com';
  await start(page, { server: 'https://vault.example.org', email });
  await expect(account(page)).toHaveText(/mara\.demo@example\.com.*Synced/);
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  const change = page.getByRole('button', { name: 'Change name' });
  const dialog = page.getByRole('dialog', { name: 'Change name' });
  const name = dialog.getByRole('textbox', { name: 'Name' });
  const save = dialog.getByRole('button', { name: 'Save' });
  await change.click();
  await name.fill('Ma\u202era');
  await save.click();
  await expect(dialog.getByText('Use at most 256 bytes and no hidden or control characters.')).toBeVisible();
  await name.fill('x'.repeat(257));
  await save.click();
  await expect(dialog.getByText('This name is too long. Use a shorter one.')).toBeVisible();
  await name.fill('Mara Demo');
  await save.click();
  await expect(dialog).toHaveCount(0);
  await expect(page.locator('.setting__desc', { hasText: 'Mara Demo' })).toBeVisible();
  await expect(account(page)).toHaveText(`MDMara Demo${email}`);
  await expect(account(page)).toHaveAccessibleName(`Account: Mara Demo, ${email}, synced`);
  await account(page).click();
  await expect(page.getByText(`${email} · vault.example.org · Synced`)).toBeVisible();
  await page.keyboard.press('Escape');
  await change.click();
  await expect(name).toHaveValue('Mara Demo');
  await name.fill('');
  await save.click();
  await expect(account(page)).toHaveText(/mara\.demo@example\.com.*Synced/);
});

test('a sync problem replaces the email under the name', async ({ page }) => {
  await start(page, {
    server: 'https://vault.example.org',
    email: 'mara.demo@example.com',
    accountName: 'Mara Demo',
    syncResults: ['unreachable']
  });
  await expect(account(page)).toHaveText(/Mara Demo.*Offline/);
  await expect(account(page)).not.toContainText('mara.demo@example.com');
});

test('a local vault shows the name over This device only', async ({ page }) => {
  await start(page, { accountName: 'Mara Demo' });
  await expect(account(page)).toHaveText('MDMara DemoThis device only');
});

test('a login whose vault was deleted elsewhere keeps its text and saves in another vault', async ({ page }) => {
  await page.clock.install();
  await start(page, { server: 'https://vault.example.org' });
  await row(page, 'Homelab').click();
  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login' }).click();
  const title = page.getByRole('textbox', { name: 'Title' });
  await title.fill('Router');
  await expect(page.getByRole('button', { name: 'Vault: Homelab' })).toBeVisible();

  await page.evaluate(() => (window as unknown as { __fakeDropVault: (id: string) => void }).__fakeDropVault('lab'));
  await page.clock.runFor(5 * 60 * 1000);
  await expect(row(page, 'Homelab')).toHaveCount(0);
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('Obsidian could not finish that. Try again.')).toBeVisible();
  await expect(title).toHaveValue('Router');

  await page.getByRole('button', { name: 'Save in vault' }).click();
  await page.getByRole('menuitemradio', { name: 'Personal' }).click();
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(
    page.getByRole('region', { name: 'Item details' }).getByRole('heading', { name: 'Router' })
  ).toBeVisible();
  const saved = await calls(page, 'save_item');
  expect(saved.map(call => (call.item as { vault: string }).vault)).toEqual(['lab', 'personal']);
});
