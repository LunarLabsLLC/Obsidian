import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const URL = 'https://vault.example.test/share/synthetic#one-time-url';
const PASSCODE = 'synthetic-meadow-quartz';

async function boot(
  page: Page,
  share: FakeOptions['share'] = {},
  server: string | null = 'https://vault.example.test'
) {
  await page.addInitScript(installFakeBackend, {
    ...FAKE_KIT,
    password: MASTER_PASSWORD,
    unlocked: true,
    server,
    share,
    items: [
      { title: 'Synthetic login', kind: 'login', fields: [{ name: 'password', kind: 'hidden', value: 'demo-secret' }] }
    ]
  });
  await page.goto('/');
}

function calls(page: Page, cmd: string) {
  return page.evaluate(name => {
    const state = window as unknown as Window & { __fakeCalls: { cmd: string; args: unknown }[] };
    return state.__fakeCalls.filter(call => call.cmd === name).map(call => call.args);
  }, cmd);
}

async function textSheet(page: Page) {
  await page.getByRole('button', { name: 'Shared links', exact: true }).click();
  await page.getByRole('button', { name: 'New link' }).click();
  const dialog = page.getByRole('dialog', { name: 'Share by link' });
  await expect(dialog.getByLabel('Link expires after')).toBeFocused();
  await dialog.getByLabel('Text to share').fill('Synthetic text\nwith a second line');
  return dialog;
}

test('creates standalone text with exact settings and copies the actual one-time values', async ({ page }) => {
  await boot(page);
  const dialog = await textSheet(page);
  await dialog.getByLabel('Title (optional)').fill('Synthetic title');
  await dialog.getByLabel('Link expires after').selectOption('custom');
  await dialog.getByLabel('Duration in seconds').fill('3601');
  await dialog.getByLabel('View limit', { exact: true }).selectOption('custom');
  await dialog.getByLabel('Maximum views').fill('17');
  await dialog.getByLabel('Who can open it').selectOption('passcode');
  await dialog.getByRole('button', { name: 'Create link' }).click();
  await expect(dialog.getByRole('button', { name: 'Copy link' })).toBeFocused();
  await expect(dialog.getByText('View limit: 17')).toBeVisible();
  await dialog.getByRole('button', { name: 'Copy link' }).click();
  await dialog.getByRole('button', { name: 'Copy passcode' }).click();
  expect(await calls(page, 'share_create')).toEqual([
    {
      source: { kind: 'text', title: 'Synthetic title', text: 'Synthetic text\nwith a second line' },
      settings: { lifetimeSecs: 3601, viewLimit: 17, passcode: true }
    }
  ]);
  expect(await calls(page, 'copy_text')).toEqual([{ text: URL }, { text: PASSCODE }]);
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByText(URL, { exact: true })).toHaveCount(0);
  await expect(page.getByText(PASSCODE, { exact: true })).toHaveCount(0);
  await expect(page.getByRole('row').filter({ hasText: '0 / 17' })).toBeVisible();
});

test('can leave out attachments and reports the backend result', async ({ page }) => {
  await boot(page, { attachments: true });
  await page.getByRole('button', { name: 'Share by link' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Leave out any attachments').check();
  await dialog.getByRole('button', { name: 'Create link' }).click();
  await expect(dialog.getByText('Left out: Attachments.')).toBeVisible();
  expect(await calls(page, 'share_create')).toMatchObject([
    { source: { kind: 'item', handle: 1, withOneTimeCode: false, withoutFiles: true } }
  ]);
});

test('lists account metadata with exact terminal states and revokes by full ID', async ({ page }) => {
  await boot(page);
  await page.getByRole('button', { name: 'Shared links', exact: true }).click();
  const links = page.getByRole('region', { name: 'Shared links' });
  for (const state of ['Expired', 'Revoked', 'Used up']) {
    const row = links.getByRole('row').filter({ has: page.getByText(state, { exact: true }) });
    await expect(row).toBeVisible();
    await expect(row.getByRole('button')).toHaveCount(0);
  }
  const id = '1'.padStart(32, '0');
  await links.getByRole('button', { name: `Revoke link ${id}` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke link' }).click();
  await expect(links.getByRole('row').filter({ hasText: id }).getByText('Revoked', { exact: true })).toBeVisible();
  expect(await calls(page, 'share_revoke')).toEqual([{ id }]);
  await expect(links.getByRole('button', { name: 'Copy link' })).toHaveCount(0);
});

for (const action of ['close', 'lock']) {
  test(`discards a late reply after ${action}`, async ({ page }) => {
    await boot(page, { delay: true });
    const dialog = await textSheet(page);
    await dialog.getByLabel('Who can open it').selectOption('passcode');
    await dialog.getByRole('button', { name: 'Create link' }).click();
    await expect(dialog.getByRole('button', { name: 'Creating link…' })).toBeDisabled();
    if (action === 'lock') {
      await page.evaluate(() => {
        const state = window as unknown as Window & {
          __TAURI_INTERNALS__: { invoke: (name: string) => Promise<unknown> };
        };
        return state.__TAURI_INTERNALS__.invoke('lock');
      });
    } else {
      await page.keyboard.press('Escape');
    }
    await expect(dialog).toHaveCount(0);
    if (action === 'close') await expect(page.getByRole('button', { name: 'New link' })).toBeFocused();
    await page.evaluate(() => (window as unknown as Window & { __finishShare: () => void }).__finishShare());
    await expect(page.getByText(URL, { exact: true })).toHaveCount(0);
    await expect(page.getByText(PASSCODE, { exact: true })).toHaveCount(0);
    expect(await calls(page, 'copy_text')).toEqual([]);
  });
}

test('shows the server requirement for local vaults', async ({ page }) => {
  await boot(page, undefined, null);
  await expect(page.getByRole('button', { name: 'Share by link' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Shared links', exact: true }).click();
  await expect(page.getByText('Connect this vault to a server', { exact: false })).toBeVisible();
  expect(await calls(page, 'share_list')).toEqual([]);
});

test('the share form and result can be scrolled from the keyboard', async ({ page }) => {
  await page.setViewportSize({ width: 960, height: 360 });
  await boot(page);
  const dialog = await textSheet(page);
  const body = dialog.locator('.dialog__body');
  const top = () => body.evaluate(el => el.scrollTop);
  const reach = () => body.evaluate(el => el.scrollHeight - el.clientHeight);
  const checkScroll = async (phase: string) => {
    const distance = await reach();
    expect(distance).toBeGreaterThan(0);
    await dialog.getByRole('button', { name: 'Close', exact: true }).focus();
    await page.keyboard.press('Tab');
    const focused = await body.evaluate(el => document.activeElement === el);
    await page.keyboard.press('End');
    const end = await top();
    await page.keyboard.press('Home');
    const home = await top();
    expect.soft(focused, phase).toBe(true);
    expect.soft(end, phase).toBe(distance);
    expect.soft(home, phase).toBe(0);
    await expect.soft(dialog.getByRole('region', { name: 'Share by link, scrollable content' }), phase).toHaveCount(1);
  };

  await checkScroll('form');
  await dialog.getByLabel('Text to share').fill('Synthetic text');
  await dialog.getByLabel('Who can open it').selectOption('passcode');
  await dialog.getByRole('button', { name: 'Create link' }).click();
  await expect(dialog.getByRole('button', { name: 'Copy link' })).toBeFocused();
  await checkScroll('result');
});
