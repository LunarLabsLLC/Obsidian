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
  const error = page.getByRole('alert').locator('#password-error');
  await expect(error).toBeEmpty();
  await expect(password).not.toHaveAttribute('aria-describedby');
  await password.fill('wrong-password-entirely');
  await password.press('Enter');
  const message = 'That password did not unlock this vault. Check Caps Lock and your keyboard layout.';
  await expect(error).toHaveText(message);
  await expect(password).toHaveAccessibleDescription(message);
  await expect(password).toHaveAttribute('aria-invalid', 'true');
  await expect(password).toHaveAttribute('type', 'password');
  await expect(password).toBeFocused();
  await page.keyboard.insertText(MASTER_PASSWORD);
  await expect(error).toBeEmpty();
  await expect(password).not.toHaveAttribute('aria-invalid');
  await expect(password).not.toHaveAttribute('aria-describedby');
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
  await expect(detail.getByRole('button', { name: 'Password copied' })).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'Password copied' })).toBeAttached();
  expect(await calls(page, 'copy_field')).toEqual([{ cmd: 'copy_field', args: { handle: 1, field: 'password' } }]);
  expect(await calls(page, 'reveal')).toEqual([]);

  await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await expect(page.getByText('Example Mail')).toHaveCount(0);
});

test('editing a refused password clears its error with the Secret Key field open', async ({ page }) => {
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...FAKE_KIT, needsSecretKey: true });
  await page.goto('/');

  const password = page.getByRole('textbox', { name: 'Master password' });
  const unlock = page.getByRole('button', { name: 'Unlock' });
  await password.fill('wrong-password-entirely');
  await unlock.click();
  await expect(page.getByRole('status')).toHaveText(
    'Enter the Secret Key from your recovery kit. You may need it again after restarting Obsidian.'
  );
  await page.getByLabel('Secret Key', { exact: true }).fill(FAKE_KIT.secretKey);
  await unlock.click();

  await expect(password).toHaveAttribute('aria-invalid', 'true');
  await expect(password).toHaveAccessibleDescription(/That password did not unlock this vault/);
  await password.fill(MASTER_PASSWORD);
  await expect(password).not.toHaveAttribute('aria-invalid');
  await expect(password).not.toHaveAttribute('aria-describedby');
  await unlock.click();
  await expect(page.getByText('Your vault is empty.')).toBeVisible();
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
  const { fields, opened } = saved.args.item as {
    fields: unknown[];
    opened: { fields: { id: string; name: string }[] };
  };
  expect(opened.fields).toEqual([{ id: expect.any(String), name: 'branch' }]);
  expect(fields).toContainEqual({
    name: 'office',
    kind: 'text',
    value: 'Mill Lane',
    origin: opened.fields[0].id,
    added: false
  });
});

async function editTwins(page: Page) {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    items: [
      {
        kind: 'login',
        title: 'Example Bank',
        fields: [
          { name: 'branch', kind: 'hidden', value: 'Harbour Street' },
          { name: 'branch', kind: 'hidden', value: 'Mill Lane' },
          { name: 'branch', kind: 'multiline', value: 'Closed on Sundays' },
          { name: 'url', kind: 'url', value: 'https://one.example.com' },
          { name: 'url', kind: 'url', value: 'https://two.example.com' }
        ]
      }
    ]
  });
  await page.goto('/');
  await page.getByText('Example Bank').first().click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await expect(page.getByRole('textbox', { name: 'Label' })).toHaveCount(2);
}

test('removing the first of two fields with one name keeps the second', async ({ page }) => {
  await editTwins(page);
  await page.getByRole('button', { name: 'Remove field' }).first().click();
  await page.getByRole('button', { name: 'Show branch' }).click();
  await expect(page.getByRole('textbox', { name: 'Hidden', exact: true })).toHaveValue('Mill Lane');
  await page.getByRole('button', { name: 'Save' }).click();

  const details = page.getByRole('region', { name: 'Item details' });
  await details.getByRole('button', { name: 'Show branch' }).click();
  await expect(details.getByText('Mill Lane')).toBeVisible();
  await expect(details.getByText('Closed on Sundays')).toBeVisible();
  await expect(details.getByRole('button', { name: 'Open two.example.com' })).toBeVisible();
});

test('a new field does not bring back removed ones of the same name', async ({ page }) => {
  await editTwins(page);
  const remove = page.getByRole('button', { name: 'Remove field' });
  await remove.first().click();
  await remove.click();
  await page.getByRole('button', { name: 'Add field' }).click();
  await page.getByRole('menuitem', { name: 'Text', exact: true }).click();
  await page.getByRole('textbox', { name: 'Label' }).fill('branch');
  await page.getByRole('textbox', { name: 'Text', exact: true }).fill('North Pier');
  await page.getByRole('button', { name: 'Save' }).click();

  const details = page.getByRole('region', { name: 'Item details' });
  await expect(details.getByText('North Pier')).toBeVisible();
  await expect(details.getByText('Closed on Sundays')).toBeVisible();
  await expect(details.getByRole('button', { name: 'Open two.example.com' })).toBeVisible();
  await expect(details.getByRole('button', { name: 'Show branch' })).toHaveCount(0);
  const [saved] = await calls(page, 'save_item');
  expect((saved.args.item as { fields: unknown[] }).fields).toContainEqual({
    name: 'branch',
    kind: 'text',
    value: 'North Pier',
    added: true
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

test('custom fields move with the keyboard and menu and reopen in saved order', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    items: [
      {
        kind: 'login',
        title: 'Example Bank',
        fields: [
          { name: 'branch', kind: 'text', value: 'Harbour Street' },
          { name: 'region', kind: 'text', value: 'Coastal' }
        ]
      }
    ]
  });
  await page.goto('/');
  await page.getByText('Example Bank').first().click();
  const edit = page.getByRole('button', { name: 'Edit', exact: true });
  await edit.click();

  const first = page.getByRole('button', { name: 'Reorder field 1 of 2' });
  const second = page.getByRole('button', { name: 'Reorder field 2 of 2' });
  const labels = page.getByRole('textbox', { name: 'Label', exact: true });
  await first.press('ArrowUp');
  await expect(labels.first()).toHaveValue('branch');
  await first.press('ArrowDown');
  await expect(labels.last()).toHaveValue('branch');
  await expect(second).toBeFocused();
  await expect(page.getByRole('status').filter({ hasText: 'Field moved to position 2 of 2.' })).toBeAttached();

  await second.press('Enter');
  await expect(second).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByRole('menuitem', { name: 'Move down' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(second).toBeFocused();
  await second.click();
  await page.getByRole('menuitem', { name: 'Move up' }).click();
  await expect(first).toBeFocused();
  await first.press('ArrowDown');

  await page.getByRole('button', { name: 'Save' }).click();
  await edit.click();
  await expect(labels.first()).toHaveValue('region');
  await expect(labels.last()).toHaveValue('branch');
});
