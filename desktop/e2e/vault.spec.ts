import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const SECRET = 'Tidal-Gravel-Orbit-52';

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls.filter(
        call => call.cmd === name
      ),
    cmd
  );

test('unlock, add a login, copy its password and lock', async ({ page }) => {
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...FAKE_KIT });
  await page.goto('/');

  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  const password = page.getByRole('textbox', { name: 'Master password' });
  await password.fill('wrong-password-entirely');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByText('That password did not unlock this vault.')).toBeVisible();
  await password.fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByText('Your vault is empty.')).toBeVisible();

  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login' }).click();
  await page.getByRole('textbox', { name: 'Title' }).fill('Example Mail');
  await page.getByRole('textbox', { name: 'Username or email' }).fill('mara@example.com');
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill(SECRET);
  await page.getByRole('textbox', { name: 'Website' }).fill('https://mail.example.com');
  await page.getByRole('button', { name: 'Save' }).click();

  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.getByRole('heading', { name: 'Example Mail' })).toBeVisible();
  await expect(detail.getByText('mara@example.com')).toBeVisible();
  await expect(page.locator('body')).not.toContainText(SECRET);

  await detail.getByRole('button', { name: 'Copy password' }).click();
  await expect(page.getByText('Password copied')).toBeAttached();
  expect(await calls(page, 'copy_field')).toEqual([{ cmd: 'copy_field', args: { handle: 1, field: 'password' } }]);
  expect(await calls(page, 'reveal')).toEqual([]);

  await page.getByRole('button', { name: 'Lock', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByText('Example Mail')).toHaveCount(0);
});

test('a field renamed and changed in one edit says which field it was', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    items: [
      { kind: 'login', title: 'Example Bank', fields: [{ name: 'branch', kind: 'text', value: 'Harbour Street' }] }
    ]
  });
  await page.goto('/');

  await page.getByText('Example Bank').first().click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.getByRole('textbox', { name: 'Label' }).fill('office');
  await page.getByRole('textbox', { name: 'Text', exact: true }).fill('Mill Lane');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('region', { name: 'Item details' }).getByText('Mill Lane')).toBeVisible();

  const [saved] = await calls(page, 'save_item');
  expect((saved.args.item as { fields: unknown[] }).fields).toContainEqual({
    name: 'office',
    kind: 'text',
    value: 'Mill Lane',
    previousName: 'branch'
  });
});

test('the import review screen names the entries and columns that are left out', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    importPreview: {
      file: 'bitwarden.json',
      format: 'Bitwarden JSON',
      needsPassword: false,
      kinds: [{ kind: 'login', count: 1, withCode: 0 }],
      total: 1,
      duplicates: 0,
      skipped: [
        { title: 'Office door', reason: 'item type 6 is not supported' },
        { title: null, reason: 'larger than an item can be' }
      ],
      ignoredColumns: ['loyalty_points'],
      warnings: 0
    }
  });
  await page.goto('/');
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.getByRole('button', { name: 'Import items' }).click();
  await page.getByRole('button', { name: 'Bitwarden' }).click();

  await expect(page.getByRole('heading', { name: 'Review the import' })).toBeVisible();
  await expect(page.getByText('2 entries are not imported')).toBeVisible();
  await expect(page.getByText('Office door (item type 6 is not supported)')).toBeVisible();
  await expect(page.getByText('untitled entry (larger than an item can be)')).toBeVisible();
  await expect(page.getByText('1 column in this file is not imported: loyalty_points.')).toBeVisible();
});
