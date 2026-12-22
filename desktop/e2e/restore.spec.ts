import { expect, type Page, test } from '@playwright/test';
import type { PickedBackup, RestoreReview, RestoreSummary } from '../src/api';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const KEY = 'DEM0'.repeat(14);
const PICKED: PickedBackup = { ticket: 'first', file: 'old laptop backup', size: 4096 };

const summary = (added: number, duplicates: number): RestoreSummary => ({
  vaultsCreated: added ? 1 : 0,
  foldersCreated: 0,
  added,
  addedInTrash: added ? 1 : 0,
  duplicates,
  destinations: [{ vault: 'personal', name: 'Personal', added, duplicates }]
});

const review = (added: number, duplicates: number): RestoreReview => ({
  created: 1_764_633_600,
  addsVaultsToServer: false,
  summary: summary(added, duplicates)
});

const calls = (page: Page, cmd: string) =>
  page.evaluate(
    name =>
      (window as unknown as { __fakeCalls: { cmd: string; args: Record<string, unknown> }[] }).__fakeCalls
        .filter(call => call.cmd === name)
        .map(call => call.args),
    cmd
  );

const primary = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const field = (page: Page) => page.getByRole('textbox', { name: 'Recovery Key' });
const entry = (page: Page) => page.getByRole('button', { name: 'Open an encrypted backup' });

async function openRestore(page: Page, restore: FakeOptions['restore'], options: Partial<FakeOptions> = {}) {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    ...options,
    restore
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await entry(page).click();
  await expect(page.getByRole('heading', { name: 'Open an encrypted backup' })).toBeFocused();
}

async function reachReview(page: Page) {
  await primary(page, 'Choose a file').click();
  await expect(field(page)).toBeFocused();
  await field(page).fill(KEY);
  await primary(page, 'Open backup').click();
  await expect(page.getByRole('heading', { name: 'Review the backup' })).toBeFocused();
}

test('a backup is picked, opened with its old key, reviewed and added once', async ({ page }) => {
  await openRestore(page, { pick: [PICKED], preview: [review(42, 7)], apply: [summary(42, 7)] });
  await expect(page.getByText('Not in it: shared vaults and files attached to items.')).toBeVisible();
  expect(await calls(page, 'restore_pick')).toHaveLength(0);

  await primary(page, 'Choose a file').click();
  await expect(page.getByText('old laptop backup')).toBeVisible();
  await expect(field(page)).toBeFocused();
  await field(page).fill(KEY.slice(1));
  await expect(page.getByText('55 / 56')).toBeVisible();
  await expect(primary(page, 'Open backup')).toBeDisabled();
  await field(page).press('Enter');
  expect(await calls(page, 'restore_preview')).toHaveLength(0);
  await field(page).fill(KEY);
  await field(page).press('Enter');

  await expect(page.getByRole('heading', { name: 'Review the backup' })).toBeFocused();
  await expect(field(page)).toHaveCount(0);
  await expect(page.getByText('42 to add · 7 already here')).toBeVisible();
  await expect(page.getByText('1 new vault · 1 of the 42 items goes to Trash')).toBeVisible();
  await expect(page.getByText('Destination: This device only')).toBeVisible();
  expect(await calls(page, 'restore_preview')).toEqual([
    { ticket: 'first', recoveryKey: Array(14).fill('DEM0').join('-') }
  ]);
  expect(await calls(page, 'restore_apply')).toHaveLength(0);

  await primary(page, 'Add 42 items').click();
  await expect(page.getByRole('heading', { name: '42 items added' })).toBeFocused();
  await expect(
    page.getByText('Shares, organizations and emergency access of the old account did not come back.', { exact: true })
  ).toBeVisible();
  await expect(page.getByText('7 items were already here.')).toBeVisible();
  expect(await calls(page, 'restore_apply')).toEqual([{ ticket: 'first' }]);
  await primary(page, 'Done').click();
  await expect(page.getByRole('searchbox', { name: 'Search all items' })).toBeVisible();
});

test('a wrong key stays editable and choosing another file clears it', async ({ page }) => {
  const second = { ...PICKED, ticket: 'second', file: 'newer backup' };
  await openRestore(page, {
    pick: [PICKED, null, second],
    preview: [{ error: 'recovery-key-mistyped' }, { error: 'backup-unopened' }]
  });
  await primary(page, 'Choose a file').click();
  for (const sentence of [
    'This Recovery Key has a mistyped character. Compare each group with the copy you saved.',
    'This Recovery Key does not open the backup, or the file was changed.'
  ]) {
    await field(page).fill(KEY);
    await primary(page, 'Open backup').click();
    await expect(page.getByRole('alert')).toHaveText(sentence);
    await expect(field(page)).toBeFocused();
    await expect(field(page)).toHaveValue(/^DEM0-/);
  }

  await primary(page, 'Change').click();
  await expect(field(page)).toHaveValue('');
  await expect(page.getByText('old laptop backup')).toBeVisible();
  await primary(page, 'Change').click();
  await expect(page.getByText('newer backup')).toBeVisible();
  await expect(field(page)).toBeFocused();
  await expect.poll(() => calls(page, 'restore_cancel')).toEqual([{ ticket: 'first' }]);
});

test('Escape releases the review and returns to the row that opened it', async ({ page }) => {
  await openRestore(page, { pick: [PICKED], preview: [review(2, 0)] });
  await reachReview(page);
  await page.keyboard.press('Escape');
  await expect(entry(page)).toBeFocused();
  await expect.poll(() => calls(page, 'restore_cancel')).toEqual([{ ticket: 'first' }]);
  expect(await calls(page, 'restore_apply')).toHaveLength(0);
});

test('a double click on Open backup stops at the review', async ({ page }) => {
  await openRestore(page, { pick: [PICKED], preview: [review(2, 0)], apply: [summary(2, 0)] });
  await primary(page, 'Choose a file').click();
  await field(page).fill(KEY);
  await primary(page, 'Open backup').dblclick();
  await expect(primary(page, 'Add 2 items')).toBeVisible();
  expect(await calls(page, 'restore_apply')).toHaveLength(0);
});

test('a changed vault is counted again and needs a second acceptance', async ({ page }) => {
  await openRestore(page, {
    pick: [PICKED],
    preview: [review(42, 7)],
    recount: [review(41, 8)],
    apply: [{ error: 'restore-outdated' }, summary(41, 8)]
  });
  await reachReview(page);
  await primary(page, 'Add 42 items').click();
  const notice = page.locator('.banner', { hasText: 'Your vault changed. Review the new numbers.' });
  await expect(notice).toBeFocused();
  await expect(page.getByText('42 to add')).toHaveCount(0);
  await expect(page.getByText('41 to add · 8 already here')).toBeVisible();
  expect(await calls(page, 'restore_recount')).toEqual([{ ticket: 'first' }]);
  expect(await calls(page, 'restore_apply')).toHaveLength(1);

  await primary(page, 'Add 41 items').click();
  await expect(page.getByRole('heading', { name: '41 items added' })).toBeVisible();
  expect(await calls(page, 'restore_apply')).toHaveLength(2);
});

test('a restore cut off from the server is reviewed again before anything more is added', async ({ page }) => {
  await openRestore(
    page,
    { pick: [PICKED], preview: [review(3, 0)], recount: [review(0, 3)], apply: [{ error: 'unreachable' }] },
    { server: 'https://vault.example.org', email: 'mara@example.com' }
  );
  await reachReview(page);
  await expect(page.getByText('Destination: mara@example.com')).toBeVisible();
  await primary(page, 'Add 3 items').click();
  await expect(page.getByRole('alert')).toHaveText(
    'Restore didn’t finish. Some vaults may be empty or items may already be here. Reconnect and review again.'
  );
  await expect(page.getByText('3 to add')).toHaveCount(0);
  expect(await calls(page, 'restore_recount')).toHaveLength(0);

  await primary(page, 'Review again').click();
  await expect(page.getByRole('heading', { name: 'Nothing new in this backup' })).toBeFocused();
  await expect(page.getByText('All 3 items are already here.')).toBeVisible();
  await primary(page, 'Done').click();
  await expect(entry(page)).toBeFocused();
  expect(await calls(page, 'restore_apply')).toHaveLength(1);
});

test('navigation waits for a running restore but locking does not', async ({ page }) => {
  await openRestore(page, { pick: [PICKED], preview: [review(2, 0)], hold: true });
  await reachReview(page);
  await primary(page, 'Add 2 items').click();
  await expect(primary(page, 'Adding items…')).toHaveAttribute('aria-busy', 'true');
  await expect(primary(page, 'Cancel')).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Security Center' }).click();
  await expect(page.getByRole('heading', { name: 'Review the backup' })).toBeVisible();

  await page.keyboard.press('Control+Shift+L');
  await expect(page.getByRole('heading', { name: 'Unlock Obsidian' })).toBeVisible();
  await page.evaluate(() => (window as unknown as { __finishRestore: () => void }).__finishRestore());
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.getByRole('dialog', { name: 'Restore didn’t finish' })).toContainText(
    'Check your vault, then reopen the backup to see what’s left.'
  );
  await expect(page.getByText('old laptop backup')).toHaveCount(0);
});

test('setup opens a backup from its import step and returns there on cancel', async ({ page }) => {
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    unlocked: true,
    kitPending: true,
    restore: { pick: [PICKED], preview: [review(2, 0)], apply: [summary(2, 0)] }
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'Save kit' }).click();
  await page.getByRole('button', { name: 'I saved it, continue' }).click();
  await page.getByRole('textbox', { name: 'Last four characters of the Recovery Key' }).fill('0007');
  await page.getByRole('button', { name: 'Confirm' }).click();
  await page.getByRole('button', { name: 'Continue' }).click();
  const source = page.getByRole('button', { name: 'Obsidian backup' });
  await source.click();
  await primary(page, 'Cancel').click();
  await expect(source).toBeFocused();
  await source.click();
  await reachReview(page);
  await primary(page, 'Add 2 items').click();
  await primary(page, 'Done').click();
  await expect(page.getByRole('searchbox', { name: 'Search all items' })).toBeVisible();
});
