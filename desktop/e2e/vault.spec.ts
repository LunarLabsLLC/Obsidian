import { expect, type Locator, type Page, test } from '@playwright/test';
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

test('a shown password keeps its characters apart and the collapsed sidebar has the dark padlock', async ({ page }) => {
  const secret = 'a!=b->c==d||0O1lI8B';
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    items: [{ kind: 'login', title: 'Example Mail', fields: [{ name: 'password', kind: 'hidden', value: secret }] }]
  });
  await page.goto('/');
  await page.getByText('Example Mail').first().click();
  await page.getByRole('button', { name: 'Collapse sidebar' }).click();
  await expect(page.getByRole('img', { name: 'Obsidian', exact: true })).toHaveCSS(
    'background-image',
    /\/mark-on-dark-[^/]+\.svg/
  );

  const apart = (shown: Locator) => expect(shown).toHaveCSS('font-variant-ligatures', 'no-contextual');
  await page.getByRole('button', { name: 'Show password' }).click();
  await apart(page.locator('.field-row .secret span').first());
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.getByRole('button', { name: 'Show password' }).click();
  const password = page.getByRole('textbox', { name: 'Password', exact: true });
  await expect(password).toHaveValue(secret);
  await apart(password);
  const shown = await password.screenshot();
  await password.evaluate(input => {
    input.style.setProperty('font-variant-ligatures', 'none', 'important');
  });
  expect((await password.screenshot()).equals(shown)).toBe(true);
  await page.getByRole('button', { name: 'Generate' }).click();
  await apart(page.locator('.generator__value'));
});
