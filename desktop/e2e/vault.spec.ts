import { expect, type Locator, type Page, test } from '@playwright/test';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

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

test('every website of a command line login can be edited, removed and added', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    items: [
      {
        kind: 'login',
        title: 'Example Bank',
        fields: [
          { name: 'url', kind: 'url', value: 'https://one.example.com' },
          { name: 'website-2', kind: 'url', value: 'https://two.example.com' },
          { name: 'website-3', kind: 'url', value: 'https://three.example.com' }
        ]
      }
    ]
  });
  await page.goto('/');
  await page.getByText('Example Bank').first().click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const websites = page.locator('input[type=url]');
  const remove = page.getByRole('button', { name: 'Remove field' });
  await expect(websites).toHaveCount(3);
  await expect(remove).toHaveCount(2);
  await websites.nth(0).fill('https://new.example.com');
  await websites.nth(1).fill('https://changed.example.com');
  await remove.nth(1).click();
  await page.getByRole('button', { name: 'Add field' }).click();
  await page.getByRole('menuitem', { name: 'URL', exact: true }).click();
  await page.getByRole('textbox', { name: 'Label' }).last().fill('website-4');
  await websites.last().fill('https://four.example.com');
  await page.getByRole('button', { name: 'Save' }).click();

  const details = page.getByRole('region', { name: 'Item details' });
  for (const host of ['new', 'changed', 'four']) {
    await expect(details.getByRole('button', { name: `Open ${host}.example.com` })).toBeVisible();
  }
  await expect(details.getByText('three.example.com')).toHaveCount(0);
  const [saved] = await calls(page, 'save_item');
  const sent = (saved.args.item as { fields: { name: string; kind: string; value: string | null }[] }).fields;
  expect(sent.filter(field => field.kind === 'url').map(({ name, value }) => [name, value])).toEqual([
    ['url', 'https://new.example.com'],
    ['website-2', 'https://changed.example.com'],
    ['website-4', 'https://four.example.com']
  ]);
});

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

const openVault = async (page: Page, options: Partial<FakeOptions> = {}) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    holdSave: true,
    ...options,
    items: ['Example Bank', 'Example Mail', 'Example Shop'].map(title => ({
      kind: 'login',
      title,
      fields: [
        { name: 'username', kind: 'text', value: 'mara' },
        { name: 'branch', kind: 'text', value: 'Harbour Street' }
      ]
    }))
  });
  await page.goto('/');
};

const holdForm = async (page: Page, options: Partial<FakeOptions> = {}) => {
  await openVault(page, options);
  await page.locator('.row', { hasText: 'Example Bank' }).click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const username = page.getByLabel('Username or email');
  await username.fill('mara@example.com');
  return { username, save: page.locator('.detail__head .btn--primary') };
};

const finishSave = (page: Page, saved: boolean) =>
  page.evaluate(ok => (window as unknown as { __finishSave: (ok: boolean) => void }).__finishSave(ok), saved);

test('a form cannot change while it saves and a failed save gives it back', async ({ page }) => {
  const { username, save } = await holdForm(page);
  await save.evaluate(button => (button as HTMLElement).click());
  await expect(save).toHaveAttribute('aria-busy', 'true');

  await page.keyboard.type('late');
  for (const control of [
    username,
    page.getByLabel('Label', { exact: true }),
    page.locator('.detail__head .btn[aria-haspopup]'),
    page.locator('.form .btn', { hasText: 'Generate' }),
    page.locator('.form .btn', { hasText: 'Add field' }),
    page.locator('.detail__head .btn', { hasText: 'Cancel' })
  ]) {
    await control.evaluate(element => (element as HTMLElement).focus());
    await expect(control).not.toBeFocused();
  }
  await page.getByRole('button', { name: 'Trash' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('status').filter({ hasText: 'Still working. Keep Obsidian open.' })).toBeAttached();
  await page.evaluate(() => (document.activeElement as HTMLElement).blur());

  await finishSave(page, false);
  await expect(page.getByText('Obsidian could not finish that. Try again.')).toBeVisible();
  await expect(save).toHaveAttribute('aria-busy', 'false');
  await expect(username).toBeFocused();
  await expect(username).toHaveValue('mara@example.com');
  await username.press('End');
  await page.keyboard.type('.au');
  await save.focus();
  await save.press('Enter');
  await expect(save).toHaveAttribute('aria-busy', 'true');
  await finishSave(page, false);
  await expect(save).toBeFocused();
  await save.press('Enter');
  await expect(save).toHaveAttribute('aria-busy', 'true');
  await finishSave(page, true);
  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.locator('dl').getByText('mara@example.com.au')).toBeVisible();
  await expect(detail).toBeFocused();
  expect(await calls(page, 'save_item')).toHaveLength(3);
});

const leaving: Record<string, (page: Page) => Promise<void>> = {
  'Ctrl+click': page => page.locator('.row', { hasText: 'Example Mail' }).click({ modifiers: ['Control'] }),
  'Shift+click': page => page.locator('.row', { hasText: 'Example Mail' }).click({ modifiers: ['Shift'] }),
  Space: page => page.getByRole('listbox').press(' '),
  'Shift+Down': page => page.getByRole('listbox').press('Shift+ArrowDown'),
  'Ctrl+A': page => page.getByRole('listbox').press('Control+a'),
  'Move to trash': async page => {
    await page.getByRole('listbox').press('Shift+F10');
    await page.getByRole('menuitem', { name: 'Move to trash' }).click();
  }
};

for (const [name, leave] of Object.entries(leaving)) {
  test(`${name} in the list waits for a save and asks before dropping typed text`, async ({ page }) => {
    const { username, save } = await holdForm(page);
    await save.click();
    await expect(save).toHaveAttribute('aria-busy', 'true');
    await leave(page);
    await expect(page.getByRole('status').filter({ hasText: 'Still working. Keep Obsidian open.' })).toBeAttached();
    await finishSave(page, false);
    await expect(page.getByText('Obsidian could not finish that. Try again.')).toBeVisible();
    await expect(username).toHaveValue('mara@example.com');

    await leave(page);
    const dialog = page.getByRole('dialog', { name: 'Discard this item?' });
    await dialog.getByRole('button', { name: 'Keep editing' }).click();
    await expect(username).toHaveValue('mara@example.com');
    expect(await calls(page, 'trash_items')).toEqual([]);
    await leave(page);
    await dialog.getByRole('button', { name: 'Discard' }).click();
    await expect(username).toHaveCount(0);
    await expect(page.locator('.row')).toHaveCount(name === 'Move to trash' ? 2 : 3);
  });
}

test('a slow move to trash closes the discarded form and keeps one opened after it', async ({ page }) => {
  const { username } = await holdForm(page, { holdTrash: true });
  await leaving['Move to trash'](page);
  await page
    .getByRole('dialog', { name: 'Discard this item?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click();
  await expect(username).toHaveCount(0);
  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login' }).click();
  const title = page.getByRole('textbox', { name: 'Title' });
  await title.fill('Router');
  await expect(page.locator('.row')).toHaveCount(3);
  await page.evaluate(() => (window as unknown as { __finishTrash: () => void }).__finishTrash());
  await expect(page.locator('.row')).toHaveCount(2);
  await expect(page.getByRole('status').filter({ hasText: 'Item moved to trash' })).toBeAttached();
  await expect(title).toHaveValue('Router');
});

test('the lock shortcut works while a form saves', async ({ page }) => {
  const { save } = await holdForm(page);
  await save.click();
  await expect(save).toHaveAttribute('aria-busy', 'true');
  await expect(page.getByRole('region', { name: 'Item details' })).toBeFocused();
  await page.keyboard.press('Control+Shift+L');
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
});

test('a failed save leaves the focus in search', async ({ page }) => {
  const { save } = await holdForm(page);
  await save.click();
  await expect(save).toHaveAttribute('aria-busy', 'true');
  const search = page.getByRole('searchbox');
  await search.click();
  await finishSave(page, false);
  await expect(save).toHaveAttribute('aria-busy', 'false');
  await expect(search).toBeFocused();
});

test('importing into an empty vault waits for a save and asks before dropping typed text', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    holdSave: true
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'New item' }).first().click();
  await page.getByRole('option', { name: 'Login' }).click();
  const title = page.getByRole('textbox', { name: 'Title' });
  await title.fill('Router');
  const save = page.locator('.detail__head .btn--primary');
  await save.click();
  await expect(save).toHaveAttribute('aria-busy', 'true');
  const open = page.getByRole('button', { name: 'Import items' });
  await open.click();
  await finishSave(page, false);
  await expect(page.getByText('Obsidian could not finish that. Try again.')).toBeVisible();
  await expect(title).toHaveValue('Router');
  await open.click();
  await page
    .getByRole('dialog', { name: 'Discard this item?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click();
  await expect(page.getByRole('region', { name: 'Import' })).toBeVisible();
  await expect(save).toHaveCount(0);
});

test('a right-click menu stays open after the release until it is dismissed', async ({ page }) => {
  await openVault(page);
  const mail = page.locator('.row', { hasText: 'Example Mail' });
  const menu = page.getByRole('menu', { name: 'Example Mail' });
  const outside = () => page.mouse.click(1000, 700);
  await mail.hover();
  await page.mouse.down({ button: 'right' });
  await expect(menu).toBeVisible();
  await page.mouse.up({ button: 'right' });
  await expect(menu.getByRole('menuitem').first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(menu).toHaveCount(0);

  await mail.click({ button: 'right' });
  await expect(menu.getByRole('menuitem').first()).toBeFocused();
  await outside();
  await expect(menu).toHaveCount(0);

  await mail.click({ button: 'right' });
  await page.locator('.row', { hasText: 'Example Bank' }).click({ button: 'right' });
  await expect(menu).toHaveCount(0);
  await expect(page.getByRole('menu', { name: 'Example Bank' })).toBeVisible();
  await outside();
  await expect(page.getByRole('menu')).toHaveCount(0);

  await page.getByRole('listbox').press('Shift+F10');
  await expect(page.getByRole('menu')).toBeVisible();
  await outside();
  await expect(page.getByRole('menu')).toHaveCount(0);
  await page.getByRole('button', { name: 'Filter: All types' }).click();
  await expect(page.getByRole('menu', { name: 'Filter by type' })).toBeVisible();
  await outside();
  await expect(page.getByRole('menu')).toHaveCount(0);
});

test('a right-click with unsaved text asks first and opens no menu over the question', async ({ page }) => {
  const { username } = await holdForm(page);
  const mail = page.locator('.row', { hasText: 'Example Mail' });
  const dialog = page.getByRole('dialog', { name: 'Discard this item?' });
  await mail.click({ button: 'right' });
  await expect(dialog.getByRole('button', { name: 'Keep editing' })).toBeFocused();
  await expect(page.locator('.menu')).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Keep editing' }).click();
  await expect(username).toHaveValue('mara@example.com');

  await mail.click({ button: 'right' });
  await dialog.getByRole('button', { name: 'Discard' }).click();
  await expect(page.getByRole('menu', { name: 'Example Mail' }).getByRole('menuitem').first()).toBeFocused();
  await expect(username).toHaveCount(0);
});

test('scrolling the page closes a menu and scrolling the menu keeps it', async ({ page }) => {
  await openVault(page);
  await page.locator('.row', { hasText: 'Example Mail' }).click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Example Mail' });
  await menu.hover();
  await page.mouse.wheel(0, 60);
  await page.waitForTimeout(200);
  await expect(menu).toBeVisible();
  await page.mouse.move(1000, 700);
  await page.mouse.wheel(0, 60);
  await expect(menu).toHaveCount(0);
  await expect(page.getByRole('listbox')).toBeFocused();
});

test('scrolling the page keeps a popover open', async ({ page }) => {
  await openVault(page);
  await page.getByRole('button', { name: 'New item' }).first().click();
  const picker = page.getByRole('dialog', { name: 'New item' });
  await expect(picker).toBeVisible();
  await page.mouse.move(1000, 700);
  await page.mouse.wheel(0, 60);
  await page.waitForTimeout(200);
  await expect(picker).toBeVisible();
});

const overlays: Record<string, (page: Page) => Promise<Locator>> = {
  'a right-click menu': async page => {
    await page.locator('.row', { hasText: 'Example Mail' }).click({ button: 'right' });
    return page.getByRole('menu', { name: 'Example Mail' });
  },
  'a button menu': async page => {
    await page.getByRole('button', { name: 'Filter: All types' }).click();
    return page.getByRole('menu', { name: 'Filter by type' });
  },
  'a popover': async page => {
    await page.getByRole('button', { name: 'New item' }).first().click();
    return page.getByRole('dialog', { name: 'New item' });
  },
  'a popover in a form': async page => {
    await page.getByRole('button', { name: 'New item' }).first().click();
    await page.getByRole('option', { name: 'Login' }).click();
    await page.getByRole('button', { name: 'Generate' }).click();
    return page.getByRole('dialog', { name: 'Password generator' });
  },
  'a dialog': async page => {
    await page.locator('.row', { hasText: 'Example Mail' }).click({ button: 'right' });
    await page.getByRole('menuitem', { name: 'History' }).click();
    return page.locator('dialog[open]');
  }
};

for (const [name, open] of Object.entries(overlays)) {
  for (const keys of ['Control+Shift+L', 'Meta+Shift+L']) {
    test(`${keys} locks the vault while ${name} is open`, async ({ page }) => {
      await openVault(page);
      const overlay = await open(page);
      await expect(overlay).toBeVisible();
      await page.keyboard.press(keys);
      await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
      await expect(overlay).toHaveCount(0);
      await expect(page.locator('.menu, .popover, dialog')).toHaveCount(0);
      expect(await calls(page, 'lock')).toHaveLength(1);
    });
  }
}

const pressL = (page: Page, key: string, code = 'KeyL') =>
  page.getByRole('listbox', { name: 'Items' }).dispatchEvent('keydown', { key, code, ctrlKey: true, shiftKey: true });

for (const [layout, key] of Object.entries({ Russian: 'Д', Greek: 'Λ', Hebrew: 'ך', Arabic: '/' })) {
  test(`the lock shortcut works on a ${layout} keyboard`, async ({ page }) => {
    await openVault(page);
    await pressL(page, key);
    await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
    expect(await calls(page, 'lock')).toHaveLength(1);
  });
}

test('on another Latin keyboard the lock shortcut follows the letter and not the key', async ({ page }) => {
  await openVault(page);
  for (const key of ['I', 'Í', 'R', 'Ľ', 'N']) await pressL(page, key);
  await expect(page.getByRole('dialog', { name: 'New item' })).toBeVisible();
  expect(await calls(page, 'lock')).toEqual([]);
  await pressL(page, 'L', 'KeyP');
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
});

const holdAnswer = (page: Page, held: string) =>
  page.evaluate(name => {
    const internals = (
      window as unknown as { __TAURI_INTERNALS__: { invoke: (cmd: string, args: unknown) => Promise<unknown> } }
    ).__TAURI_INTERNALS__;
    const invoke = internals.invoke;
    const released = new Promise(resolve => Object.assign(window, { __answer: resolve }));
    internals.invoke = async (cmd, args) => {
      const answer = await invoke(cmd, args);
      if (cmd === name) await released;
      return answer;
    };
  }, held);

const slowDialogs: Record<string, [string, (page: Page) => Promise<void>]> = {
  History: [
    'item_history',
    async page => {
      await page.locator('.row', { hasText: 'Example Mail' }).click({ button: 'right' });
      await page.getByRole('menuitem', { name: 'History' }).click();
    }
  ],
  'the sign-out question': [
    'unsynced_changes',
    async page => {
      await page.getByRole('button', { name: /^Account/ }).click();
      await page.getByRole('menuitem', { name: 'Sign out of this device' }).click();
    }
  ]
};

for (const [name, [command, open]] of Object.entries(slowDialogs)) {
  test(`${name} never opens after the vault was locked`, async ({ page }) => {
    await openVault(page, { server: 'https://vault.example.org' });
    await holdAnswer(page, command);
    await open(page);
    await expect.poll(async () => (await calls(page, command)).length).toBe(1);
    await page.keyboard.press('Control+Shift+L');
    await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
    await page.evaluate(() => (window as unknown as { __answer: () => void }).__answer());
    await page.waitForTimeout(300);
    await expect(page.locator('dialog')).toHaveCount(0);
  });
}

test('a dialog that is about to open when the vault locks never opens', async ({ page }) => {
  await openVault(page);
  await holdAnswer(page, 'item_history');
  await slowDialogs.History[1](page);
  await expect.poll(async () => (await calls(page, 'item_history')).length).toBe(1);
  await page.evaluate(async () => {
    (window as unknown as { __answer: () => void }).__answer();
    for (let turn = 0; turn < 50; turn += 1) await Promise.resolve();
    dispatchEvent(new KeyboardEvent('keydown', { key: 'L', code: 'KeyL', ctrlKey: true, shiftKey: true }));
  });
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await page.waitForTimeout(300);
  await expect(page.locator('dialog')).toHaveCount(0);
});

test('other shortcuts do nothing behind an open menu or popover', async ({ page }) => {
  await openVault(page);
  for (const name of ['a right-click menu', 'a popover']) {
    const overlay = await overlays[name](page);
    await expect(overlay).toBeVisible();
    for (const keys of ['Control+f', '/', 'Control+n', 'Control+\\', 'Control+e', 'F6']) {
      await page.keyboard.press(keys);
      await expect(overlay).toBeVisible();
      await expect(page.locator('.menu, .popover')).toHaveCount(1);
      await expect(page.locator('.vault')).toHaveAttribute('data-sidebar', 'expanded');
      await expect(page.getByRole('searchbox')).not.toBeFocused();
      await expect(page.locator('.detail__head .btn--primary')).toHaveCount(0);
    }
    await page.keyboard.press('Escape');
    await expect(overlay).toHaveCount(0);
  }
  expect(await calls(page, 'lock')).toEqual([]);
});
