import { createHash } from 'node:crypto';
import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, type FakeOptions, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const BREACHED = 'shop-password-01';
const SHARED = 'shared-pass-0001';
const WEAK = 'nas1234';
const RANGE = 'https://api.pwnedpasswords.com/range/*';

const login = (title: string, username: string, password: string, url?: string) => ({
  kind: 'login',
  title,
  fields: [
    { name: 'username', kind: 'text', value: username },
    { name: 'password', kind: 'hidden', value: password },
    ...(url ? [{ name: 'website', kind: 'url', value: url }] : [])
  ]
});

const ITEMS = [
  login('Shop Example', 'mara@example.com', BREACHED, 'https://shop.example.net'),
  login('NAS admin', 'admin', WEAK),
  login('Example Works SSO', 'mara.lindqvist', SHARED),
  login('Git Forge', 'mara', SHARED)
];

const sha1 = (text: string) => createHash('sha1').update(text).digest('hex').toUpperCase();

const PADDING = Array.from({ length: 3 }, (_, index) => `${'0'.repeat(32)}${index}00:0`).join('\r\n');

async function rangeServer(page: Page, options: { failPrefix?: string; breached?: string } = {}) {
  const hash = sha1(options.breached ?? BREACHED);
  await page.route(RANGE, async route => {
    const prefix = new URL(route.request().url()).pathname.split('/').pop() ?? '';
    expect(prefix).toHaveLength(5);
    expect(route.request().url()).not.toContain(hash.slice(5));
    expect(route.request().headers()['add-padding']).toBe('true');
    if (options.failPrefix && prefix === options.failPrefix) {
      return route.fulfill({ status: 503, body: 'busy' });
    }
    const rows = prefix === hash.slice(0, 5) ? `${hash.slice(5)}:271\r\n${PADDING}` : PADDING;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: rows });
  });
}

async function changeSource(page: Page, mirror: string) {
  await page.evaluate(source => {
    (window as unknown as { changeBreachSource: (source: string) => void }).changeBreachSource(source);
  }, mirror);
}

async function unlock(page: Page, options: Omit<FakeOptions, 'password' | 'accountId' | 'secretKey'> = {}) {
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...FAKE_KIT, items: ITEMS, ...options });
  await page.goto('/');
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('button', { name: 'Security check' })).toBeVisible();
}

const centre = (page: Page) => page.getByRole('region', { name: 'Security check' });

async function openCentre(page: Page) {
  await page.getByRole('button', { name: 'Security check' }).click();
  await expect(centre(page).getByRole('heading', { name: 'Security check', level: 1 })).toBeVisible();
}

const rows = (page: Page) => centre(page).locator('.sc__list > li');
const success = (page: Page) => centre(page).locator('.status--success');
const note = (page: Page) => centre(page).locator('.sc__note');
const live = (page: Page) => page.locator('#kit-live');
const runAnnouncement = (page: Page) => page.locator('.sr-only[aria-live=polite]:not(#kit-live)');
const nav = (page: Page) => centre(page).locator('.sc__nav');
const row = (page: Page, title: string) =>
  rows(page).filter({ has: page.locator('.finding__title > span', { hasText: new RegExp(`^${title}$`) }) });

async function dismiss(page: Page, title: string, label: string) {
  await centre(page)
    .getByRole('button', { name: new RegExp(`^More for ${title}, `) })
    .click();
  await page.getByRole('dialog').getByRole('button', { name: label }).click();
}

test('vault markers are item scoped, ordered by priority, and read locally', async ({ page }) => {
  let lookups = 0;
  page.on('request', request => {
    if (request.url().startsWith('https://api.pwnedpasswords.com/')) lookups += 1;
  });
  await rangeServer(page, { breached: WEAK });
  await unlock(page, { items: [...ITEMS, login('NAS backup', 'backup', WEAK)] });

  const marker = (title: string) => page.getByRole('option', { name: new RegExp(title) }).locator('.status');
  const detail = page.getByRole('region', { name: 'Item details' });
  const guidance = detail.getByRole('note');
  await expect(marker('Example Works SSO')).toHaveText('Reused');
  await expect(marker('NAS admin')).toHaveText('Reused');
  await expect(marker('Shop Example')).toHaveCount(0);

  await page.getByRole('option', { name: /NAS admin/ }).click();
  await expect(guidance).toHaveClass(/status--warning/);
  await expect(guidance).toHaveText(
    'This password is used in more than one item and is easy to guess. Change it where it is used, then save the new one here with Edit.'
  );
  await page.getByRole('option', { name: /Shop Example/ }).click();
  await expect(detail.getByRole('heading', { name: 'Shop Example' })).toBeVisible();
  await expect(guidance).toHaveCount(0);
  expect(lookups).toBe(0);

  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(row(page, 'NAS admin')).toContainText('In a breach list');

  await page.getByRole('button', { name: 'All items' }).click();
  await expect(marker('NAS admin')).toHaveText('Breached');
  await expect(marker('NAS admin')).toHaveClass(/status--danger/);
  await expect(marker('Example Works SSO')).toHaveText('Reused');
  await page.getByRole('option', { name: /NAS admin/ }).click();
  await expect(guidance).toHaveClass(/status--danger/);
  await expect(guidance).toContainText(
    'This password is in a breach list, is used in more than one item and is easy to guess.'
  );

  await openCentre(page);
  await dismiss(page, 'NAS admin', 'Dismiss');
  await expect(row(page, 'NAS admin')).toHaveCount(0);
  await page.getByRole('button', { name: 'All items' }).click();
  await expect(marker('NAS admin')).toHaveText('Reused');
  await expect(marker('NAS backup')).toHaveText('Breached');
  await page.getByRole('option', { name: /NAS admin/ }).click();
  await expect(guidance).toContainText('This password is used in more than one item and is easy to guess.');

  const backup = page.getByRole('option', { name: /NAS backup/ });
  await backup.click();
  await detail.getByRole('button', { name: 'Favorite' }).click();
  await expect(backup).toContainText('Favorite');
  await expect(marker('NAS backup')).toHaveText('Breached');
  await detail.getByRole('button', { name: 'More actions' }).click();
  await page.getByRole('menuitem', { name: 'Move to trash' }).click();
  await page.getByRole('button', { name: /^Trash,/ }).click();
  await expect(backup).toBeVisible();
  await expect(detail.getByText('In trash', { exact: true })).toBeVisible();
  await expect(marker('NAS backup')).toHaveCount(0);
  await expect(guidance).toHaveCount(0);
});

test('changing one reused password clears both vault markers and starts no lookup', async ({ page }) => {
  let lookups = 0;
  page.on('request', request => {
    if (request.url().startsWith('https://api.pwnedpasswords.com/')) lookups += 1;
  });
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await page.getByRole('button', { name: 'All items' }).click();

  const marker = (title: string) => page.getByRole('option', { name: new RegExp(title) }).locator('.status');
  await expect(marker('Git Forge')).toHaveText('Reused');
  await expect(marker('Example Works SSO')).toHaveText('Reused');
  const checked = lookups;
  expect(checked).toBeGreaterThan(0);

  await page.getByRole('option', { name: /Git Forge/ }).click();
  await page.getByRole('region', { name: 'Item details' }).getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill('tidal-gravel-orbit-ember-52');
  await page.getByRole('button', { name: 'Save' }).click();

  await expect(marker('Shop Example')).toHaveText('Breached');
  await expect(marker('Git Forge')).toHaveCount(0);
  await expect(marker('Example Works SSO')).toHaveCount(0);
  expect(lookups).toBe(checked);
});

test('Fair stays in item details and Security check without a vault marker', async ({ page }) => {
  await unlock(page, { items: [...ITEMS, login('Archive', 'mara', 'archive-12345')] });
  const archive = page.getByRole('option', { name: /Archive/ });
  await expect(page.getByRole('option', { name: /NAS admin/ }).locator('.status')).toHaveText('Weak');
  await archive.click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.getByRole('note')).toHaveClass(/status--info/);
  await expect(detail.getByRole('note')).toContainText('This password could be guessed with enough tries.');
  await expect(detail.locator('.strength')).toHaveText('Fair');
  await expect(archive.locator('.status')).toHaveCount(0);
  await openCentre(page);
  await expect(row(page, 'Archive').locator('.status')).toHaveText('Fair');
});

test('a source that changes before approval needs a fresh choice, including after turning off', async ({ page }) => {
  const mirror = 'https://breach.example.org';
  let lookups = 0;
  await page.route('**/range/*', route => {
    lookups += 1;
    expect(route.request().url()).toContain(mirror);
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  const start = centre(page).getByRole('button', { name: 'Start checking' });
  await expect(start).toBeVisible();
  await changeSource(page, mirror);
  await start.click();
  await expect(centre(page).getByText(new RegExp(mirror))).toBeVisible();
  expect(lookups).toBe(0);

  await start.click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  expect(lookups).toBe(3);
  await centre(page).getByRole('button', { name: 'Turn off' }).click();
  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  await centre(page).getByRole('button', { name: 'Turn on' }).click();
  await expect(start).toBeVisible();
  expect(lookups).toBe(3);
});

test('checking has five placeholders and no counts before a report with no passwords', async ({ page }) => {
  await unlock(page, { items: [], slowReport: 1500 });
  await openCentre(page);
  const checking = centre(page).getByRole('status', { name: 'Checking passwords' });
  await expect(checking.locator('.skeleton-row')).toHaveCount(5);
  await expect(nav(page).locator('.count')).toHaveCount(0);
  await expect(success(page)).toHaveCount(0);

  await expect(centre(page).getByText('Nothing to check yet')).toBeVisible();
  await expect(centre(page).getByRole('heading', { name: 'No passwords to check yet' })).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  await expect(success(page)).toHaveCount(0);
});

test('the report lists what each check found, grouped per item', async ({ page }) => {
  await unlock(page);
  await openCentre(page);

  await expect(centre(page).getByText('4 passwords checked on this device.')).toBeVisible();
  await expect(centre(page).getByText('The breach check has not run.')).toBeVisible();
  await expect(centre(page).getByText('3 things to look at')).toBeVisible();

  await expect(row(page, 'Example Works SSO')).toContainText('Same password as Git Forge.');
  await expect(row(page, 'NAS admin')).toContainText('Easy to guess.');
  await expect(row(page, 'Shop Example')).toHaveCount(0);

  await centre(page).getByRole('button', { name: 'Reused passwords' }).click();
  await expect(centre(page).getByRole('heading', { name: 'Reused passwords' })).toBeVisible();
  await expect(centre(page).getByRole('heading', { name: 'Same password in 2 items' })).toBeVisible();
  await expect(rows(page)).toHaveCount(2);

  await centre(page).getByRole('button', { name: 'Weak passwords' }).click();
  await expect(rows(page)).toHaveCount(1);
  await expect(row(page, 'NAS admin')).toContainText('Weak');

  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expect(centre(page).getByText('The breach check has not run yet.')).toBeVisible();
  await expect(centre(page).getByText(/in 3 lookups/)).toBeVisible();
  await expect(rows(page)).toHaveCount(0);

  await centre(page).getByRole('button', { name: 'Weak passwords' }).click();
  await row(page, 'NAS admin').getByRole('button').first().click();
  await expect(
    page.getByRole('region', { name: 'Item details' }).getByRole('heading', { name: 'NAS admin' })
  ).toBeVisible();
  await openCentre(page);
  await expect(centre(page).getByRole('heading', { name: 'Weak passwords' })).toBeVisible();
});

test('a read-only report removes undo, dismiss and restore while keeping website actions', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, { readOnlyAfterDismiss: true });
  await openCentre(page);
  await dismiss(page, 'NAS admin', 'Dismiss');
  await expect(centre(page).getByRole('button', { name: '1 dismissed' })).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Undo' })).toHaveCount(0);
  await expect(row(page, 'Git Forge')).toContainText('Reused');
  await expect(centre(page).getByRole('button', { name: /^More for/ })).toHaveCount(0);

  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  const more = row(page, 'Shop Example').getByRole('button', { name: /^More for/ });
  await more.press('Enter');
  const actions = page.getByRole('dialog', { name: /More for Shop Example/ });
  await expect(actions.getByRole('button', { name: /Open website.*shop.example.net/ })).toBeFocused();
  await expect(actions.getByRole('button', { name: /Dismiss/ })).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(more).toBeFocused();

  await centre(page).getByRole('button', { name: '1 dismissed' }).click();
  await expect(row(page, 'NAS admin')).toContainText('Dismissed: weak');
  await expect(centre(page).getByRole('button', { name: 'Show again' })).toHaveCount(0);
  await page.getByRole('button', { name: 'All items' }).click();
  await page.getByRole('option', { name: /Shop Example/ }).click();
  await expect(page.getByRole('region', { name: 'Item details' }).getByRole('note')).toHaveText(
    'This password is in a list of leaked passwords. That does not mean this account was broken into, but the password is known. You can view this item but not edit it. Ask someone who can edit Personal to change it.'
  );
});

test('selected item actions follow session editability with and without findings', async ({ page }) => {
  await unlock(page, {
    server: 'https://vault.example.test',
    readOnlyAfterDismiss: true,
    items: [...ITEMS, login('Old account', 'mara', 'tidal-gravel-orbit-ember-52')]
  });
  const detail = page.getByRole('region', { name: 'Item details' });
  const more = detail.getByRole('button', { name: 'More actions' });
  const writes = page.getByRole('menuitem', { name: /Edit|favorites|Share by link|Move to trash/ });
  const list = page.getByRole('listbox', { name: 'Items' });

  await page.getByRole('option', { name: /Git Forge/ }).click();
  await expect(detail.getByRole('note')).toContainText('save the new one here with Edit');
  await expect(detail.getByRole('button', { name: 'Share by link' })).toBeEnabled();
  await list.press('Control+e');
  await expect(page.getByRole('textbox', { name: 'Title' })).toHaveValue('Git Forge');
  await page.getByRole('button', { name: 'Cancel' }).click();
  await more.click();
  await expect(writes).toHaveCount(4);
  await page.getByRole('menuitem', { name: /Edit/ }).click();
  await expect(page.getByRole('textbox', { name: 'Title' })).toHaveValue('Git Forge');
  await page.getByRole('button', { name: 'Cancel' }).click();

  await page.getByRole('option', { name: /Old account/ }).click();
  await expect(detail.getByRole('heading', { name: 'Old account' })).toBeVisible();
  await more.click();
  await page.getByRole('menuitem', { name: 'Move to trash' }).click();
  await expect(page.getByRole('option', { name: /Old account/ })).toHaveCount(0);

  await openCentre(page);
  await dismiss(page, 'NAS admin', 'Dismiss');
  await expect(centre(page).getByRole('button', { name: '1 dismissed' })).toBeVisible();
  await page.getByRole('button', { name: 'All items' }).click();

  for (const title of ['Git Forge', 'Shop Example']) {
    await page.getByRole('option', { name: new RegExp(title) }).click();
    await expect(detail.getByRole('heading', { name: title })).toBeVisible();
    if (title === 'Git Forge') await expect(detail.getByRole('note')).toContainText('not edit it');
    else await expect(detail.getByRole('note')).toHaveCount(0);
    await expect(detail.getByRole('button', { name: /Edit|Favorite|Share by link/ })).toHaveCount(0);
    await list.press('Control+e');
    await list.press('Meta+e');
    await more.click();
    await expect(writes).toHaveCount(0);
    await page.getByRole('menuitem', { name: /Copy password/ }).click();
    await expect(live(page)).toHaveText('Password copied');
    await list.press('Shift+F10');
    await expect(writes).toHaveCount(0);
    await page.getByRole('menuitem', { name: 'History' }).click();
    await expect(page.getByRole('dialog', { name: 'History' })).toContainText(title);
    await page.keyboard.press('Escape');
  }

  await page.getByRole('button', { name: /^Trash,/ }).click();
  await expect(detail.getByText('In trash', { exact: true })).toBeVisible();
  await expect(detail.getByRole('button', { name: /Restore|Delete forever/ })).toHaveCount(0);
  await list.press('Shift+F10');
  await expect(page.getByRole('menu')).toHaveCount(0);
});

test('keyboard dismissal focuses Undo as soon as the refreshed finding renders', async ({ page }) => {
  await unlock(page, { items: [login('Router', 'admin', WEAK), login('Television', 'admin', WEAK)] });
  await openCentre(page);
  const router = row(page, 'Router');
  await router.getByRole('button').first().press('Tab');
  const more = router.getByRole('button', { name: /^More for/ });
  await expect(more).toBeFocused();
  await page.keyboard.press('Enter');
  const actions = page.getByRole('dialog', { name: /More for Router/ });
  await expect(actions.getByRole('button', { name: 'Dismiss “Reused”' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(more).toBeFocused();
  await page.keyboard.press('Space');
  await page.keyboard.press('Tab');
  const weak = actions.getByRole('button', { name: 'Dismiss “Weak”' });
  await expect(weak).toBeFocused();
  await expect(weak).toHaveAccessibleDescription('Hide until this password changes');

  await page.clock.install();
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.keyboard.press('Enter');
  const undo = centre(page).getByRole('button', { name: 'Undo' });
  await expect(undo).toBeFocused();
  await expect(undo).toHaveAccessibleDescription('Dismissed: Router, weak.');
  await expect(router).toContainText('Reused');
  await expect(router).not.toContainText('Weak');

  await page.clock.resume();
  await page.keyboard.press('Enter');
  const pane = centre(page).getByRole('region', { name: 'Needs attention' });
  await expect(pane).toBeFocused();
  await expect(pane).toHaveAccessibleDescription('Dismissal removed: Router, weak.');
  await expect(router).toContainText('Weak');
  await page.keyboard.press('Tab');
  await expect(pane).not.toHaveAttribute('aria-describedby');
});

test('restore buttons distinguish two dismissals and report the item restored', async ({ page }) => {
  await unlock(page, { items: [login('Atlas', 'admin', WEAK), login('Beacon', 'admin', WEAK)] });
  await openCentre(page);
  await nav(page).getByRole('button', { name: 'Weak passwords' }).click();
  await dismiss(page, 'Atlas', 'Dismiss');
  await dismiss(page, 'Beacon', 'Dismiss');
  await centre(page).getByRole('button', { name: '2 dismissed' }).press('Enter');
  const pane = centre(page).getByRole('region', { name: 'Dismissed' });
  await expect(pane).toBeFocused();
  await expect(pane).toHaveCSS('outline-style', 'solid');
  await page.keyboard.press('Tab');
  await expect(pane.getByRole('button', { name: 'Show again: Atlas, weak' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(pane.getByRole('button', { name: 'Show again: Beacon, weak' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(pane).toBeFocused();
  await expect(pane).toHaveAccessibleDescription('Dismissal removed: Beacon, weak.');
  await expect(row(page, 'Beacon')).toHaveCount(0);
  await expect(row(page, 'Atlas')).toBeVisible();
});

test('a finding is dismissed, undone, shown again, and comes back when the password changes', async ({ page }) => {
  await unlock(page);
  await openCentre(page);

  await dismiss(page, 'NAS admin', 'Dismiss');
  await expect(centre(page).getByText('Dismissed: NAS admin, weak.')).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Undo' })).toBeFocused();
  await expect(row(page, 'NAS admin')).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: '1 dismissed' })).toBeVisible();

  await centre(page).getByRole('button', { name: 'Undo' }).click();
  await expect(row(page, 'NAS admin')).toContainText('Easy to guess.');

  await dismiss(page, 'NAS admin', 'Dismiss');
  await centre(page).getByRole('button', { name: '1 dismissed' }).click();
  await expect(centre(page).getByRole('heading', { name: 'Dismissed' })).toBeVisible();
  await expect(row(page, 'NAS admin')).toContainText('Dismissed: weak');
  await expect(row(page, 'NAS admin')).toContainText('Comes back when this password changes.');

  await centre(page).getByRole('button', { name: 'Show again' }).click();
  await expect(centre(page).getByText('You have not dismissed anything.')).toBeVisible();

  await centre(page).getByRole('button', { name: 'Needs attention' }).click();
  await dismiss(page, 'NAS admin', 'Dismiss');
  await expect(row(page, 'NAS admin')).toHaveCount(0);

  await page.getByRole('button', { name: 'All items' }).click();
  await page.getByRole('option', { name: /NAS admin/ }).click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.getByRole('heading', { name: 'NAS admin' })).toBeVisible();
  await detail.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill('nas5678');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(detail.getByRole('heading', { name: 'NAS admin' })).toBeVisible();

  await openCentre(page);
  await expect(centre(page).getByRole('button', { name: /dismissed/ })).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Weak passwords' }).click();
  await expect(row(page, 'NAS admin')).toContainText('Easy to guess.');
});

test('the breach check runs only when started and sends one padded prefix per password', async ({ page }) => {
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(centre(page).getByText(/in 3 lookups/)).toBeVisible();
  await centre(page).getByRole('button', { name: 'How it works' }).click();
  await expect(page.getByRole('dialog')).toContainText('only the first 5 characters of that hash');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);

  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(centre(page).getByText('This run sent 3 lookups to Have I Been Pwned.')).toBeVisible();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await expect(row(page, 'Shop Example')).toContainText('The password is known. Change this one first.');

  await centre(page).getByRole('button', { name: 'Needs attention' }).click();
  await expect(rows(page).first()).toContainText('Shop Example');
  await expect(centre(page).getByText('4 things to look at')).toBeVisible();

  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Turn off' }).click();
  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  const pane = centre(page).getByRole('region', { name: 'Found in a breach' });
  await expect(pane).toBeFocused();
  await expect(pane).toHaveAccessibleDescription('Breach check off.');
  await expect(row(page, 'Shop Example')).toHaveCount(0);
});

test('a run that fails part-way keeps the findings it did get and offers another try', async ({ page }) => {
  await rangeServer(page, { failPrefix: sha1(WEAK).slice(0, 5) });
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page).getByText('Breach check did not finish', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      '1 of 3 planned lookups with Have I Been Pwned returned a usable answer. Obsidian kept the usable answers.'
    )
  ).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Try again' })).toBeVisible();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await expect(centre(page).getByText('The breach check did not finish.')).toBeVisible();
  await expect(note(page)).not.toContainText(/proxy|No part of any password was sent/);
});

test('a malformed answer does not hide a later match or imply the last lookup failed', async ({ page }) => {
  await rangeServer(page, { breached: SHARED });
  await page.route(RANGE.replace('*', sha1(WEAK).slice(0, 5)), route => route.fulfill({ body: 'malformed' }));
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page)).toContainText(
    '2 of 3 planned lookups with Have I Been Pwned returned a usable answer. Obsidian kept the usable answers.'
  );
  await expect(runAnnouncement(page)).toHaveText(
    'Breach check did not finish. 2 of 3 planned lookups returned a usable answer.'
  );
  await expect(row(page, 'Git Forge')).toContainText('In a breach list');
});

test('progress alone does not confirm that answers were kept', async ({ page }) => {
  await rangeServer(page);
  await page.route(RANGE.replace('*', sha1(WEAK).slice(0, 5)), route => route.abort());
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page)).toContainText('1 of 3 planned lookups with Have I Been Pwned returned a usable answer.');
  await expect(note(page)).not.toContainText('Obsidian kept');
});

test('a partial check with no matches does not claim an all-clear', async ({ page }) => {
  const strong = 'tidal-gravel-orbit-ember-52';
  const other = 'pewter-chisel-fathom-92';
  await rangeServer(page, { failPrefix: sha1(other).slice(0, 5) });
  await unlock(page, {
    items: [login('Mail Example', 'mara', strong), login('Bank Example', 'mara.lindqvist', other)]
  });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page).getByText('Breach check did not finish', { exact: true })).toBeVisible();
  await expect(rows(page)).toHaveCount(0);
  await expect(centre(page).getByText('None of your passwords is in the breach list.')).toHaveCount(0);
  await expect(centre(page).getByText('Nothing to do here')).toHaveCount(0);
  await expect(
    centre(page).getByText(
      '1 of 2 planned lookups with Have I Been Pwned returned a usable answer. Obsidian kept the usable answers.'
    )
  ).toBeVisible();
});

test('a breach finding goes away when that password is changed, and only then', async ({ page }) => {
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');

  await page.getByRole('button', { name: 'All items' }).click();
  await page.getByRole('option', { name: /NAS admin/ }).click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await expect(detail.getByRole('note')).toContainText('This password is easy to guess.');
  await detail.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill('pewter-chisel-fathom-92');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(detail.getByRole('heading', { name: 'NAS admin' })).toBeVisible();

  await openCentre(page);
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');

  await page.getByRole('button', { name: 'All items' }).click();
  await page.getByRole('option', { name: /Shop Example/ }).click();
  await expect(detail.getByRole('note')).toHaveText(
    'This password is in a list of leaked passwords. That does not mean this account was broken into, but the password is known. Change it on shop.example.net, then save the new one here with Edit.'
  );
  await detail.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill('tidal-gravel-orbit-ember-52');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(detail.getByRole('heading', { name: 'Shop Example' })).toBeVisible();
  await expect(page.getByRole('option', { name: /Git Forge/ }).locator('.status')).toHaveText('Reused');
  await expect(detail.locator('.detail__meta .status')).toHaveCount(0);
  await expect(detail.getByRole('note')).toHaveCount(0);
  await expect(page.getByRole('option', { name: /Shop Example/ }).locator('.status')).toHaveCount(0);

  await openCentre(page);
  await expect(row(page, 'Shop Example')).toHaveCount(0);
});

test('nothing is sent and nothing is claimed when the breach check is left off', async ({ page }) => {
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { items: [login('Strong Example', 'mara', 'tidal-gravel-orbit-ember-52')] });
  await openCentre(page);
  await expect(centre(page).getByText('Local checks only')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Leave it off' }).click();

  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      'No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
    )
  ).toBeVisible();
  await centre(page).getByRole('button', { name: 'Needs attention' }).click();
  await expect(centre(page).getByRole('heading', { name: 'No weak or reused passwords' })).toBeVisible();
  await expect(centre(page).getByText('1 password checked on this device. The breach check is off.')).toBeVisible();
  await expect(centre(page).getByText('Obsidian cannot say whether a password has leaked.')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  expect(lookups).toBe(0);
});

test('a server that turns the breach check off for everyone offers no way to turn it on', async ({ page }) => {
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { server: 'https://vault.example.org', breachPinned: 'off' });
  await openCentre(page);

  await expect(centre(page).getByText('This server turns the breach check off.')).toBeVisible();
  await expect(centre(page).getByText('The breach check has not run yet.')).toHaveCount(0);

  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      'Turned off for everyone on vault.example.org by its admin. No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
    )
  ).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Turn on' })).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  await expect(rows(page)).toHaveCount(0);

  await centre(page).getByRole('button', { name: 'How it works' }).click();
  await expect(page.getByRole('dialog')).toContainText(
    'The admin of vault.example.org turned this check off for everyone on that server, so none of this happens.'
  );
  await page.keyboard.press('Escape');
  expect(lookups).toBe(0);
});

test('a server that pins a mirror names it and sends the lookups there', async ({ page }) => {
  let pwned = 0;
  await page.route(RANGE, route => {
    pwned += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  const hash = sha1(BREACHED);
  await page.route('https://breach.example.org/range/*', async route => {
    const prefix = new URL(route.request().url()).pathname.split('/').pop() ?? '';
    expect(prefix).toHaveLength(5);
    expect(route.request().headers()['add-padding']).toBe('true');
    const rows = prefix === hash.slice(0, 5) ? `${hash.slice(5)}:271\r\n${PADDING}` : PADDING;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: rows });
  });
  await unlock(page, { server: 'https://vault.example.org', breachPinned: 'https://breach.example.org' });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(
    centre(page).getByText(
      /It compares your passwords with a list of leaked passwords at https:\/\/breach\.example\.org, chosen by the admin of vault\.example\.org/
    )
  ).toBeVisible();
  await centre(page).getByRole('button', { name: 'How it works' }).click();
  await expect(page.getByRole('dialog')).toContainText(
    'The admin of vault.example.org pointed this check at breach.example.org, their own copy of the list. Have I Been Pwned is not contacted.'
  );
  await page.keyboard.press('Escape');

  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      "This run sent 3 lookups to breach.example.org, set by the admin of vault.example.org. Only the first 5 characters of each password's SHA-1 hash leave this device."
    )
  ).toBeVisible();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  expect(pwned).toBe(0);
});

test('a policy that cannot be read offers no run and claims nothing', async ({ page }) => {
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { server: 'https://vault.example.org', breachPolicyUnreadable: true });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      'Obsidian could not read the breach setting of vault.example.org, so it cannot tell which list to use. No part of any password was sent this time.'
    )
  ).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Turn off' })).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Try again' })).toBeVisible();
  await expect(rows(page)).toHaveCount(0);

  await centre(page).getByRole('button', { name: 'Try again' }).click();
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  await expect(centre(page).getByText('Have I Been Pwned')).toHaveCount(0);
  expect(lookups).toBe(0);
});

test('a server somewhere else cannot point the lookups at this machine', async ({ page }) => {
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  let local = 0;
  await page.route('http://127.0.0.1:9001/range/*', route => {
    local += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { server: 'https://vault.example.org', breachPinned: 'http://127.0.0.1:9001' });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      '127.0.0.1:9001, set by the admin of vault.example.org, leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. Ask the admin to change that setting, then try again.'
    )
  ).toBeVisible();
  await expect(centre(page).getByText(/could not read the breach setting/)).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  for (const name of ['How it works', 'Try again', 'Turn off']) {
    await expect(centre(page).getByRole('button', { name, exact: true })).toBeVisible();
  }
  await centre(page).getByRole('button', { name: 'Try again' }).click();
  await expect(live(page)).toHaveText(
    'Breach check stopped before connecting. The list set by your server leads to this device. No part of any password was sent.'
  );
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();

  await centre(page).getByRole('button', { name: 'Turn off' }).click();
  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  await expect(
    note(page).getByText(
      'No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
    )
  ).toBeVisible();
  await expect(centre(page).getByText(/leads to this device/)).toHaveCount(0);
  await expect(centre(page).getByText('Breach check did not run')).toHaveCount(0);
  await expect(centre(page).getByText('Did not run', { exact: true })).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Turn on' })).toBeVisible();

  await centre(page).getByRole('button', { name: 'Turn on' }).click();
  await expect(note(page).getByText('Breach check off', { exact: true })).toBeVisible();
  await expect(live(page)).toContainText('leads to this device');
  expect(local).toBe(0);
  expect(lookups).toBe(0);
});

test('a source that resolves to this machine is named with the host to allow', async ({ page }) => {
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { server: 'https://vault.example.org', breachLeadsHere: true });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      'The address for Have I Been Pwned leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. A network filter or DNS blocker can cause this. Allow api.pwnedpasswords.com there, then try again.'
    )
  ).toBeVisible();
  await centre(page).getByRole('button', { name: 'Try again' }).click();
  await expect(live(page)).toHaveText(
    'Breach check stopped before connecting. The address for Have I Been Pwned leads to this device. No part of any password was sent.'
  );
  expect(lookups).toBe(0);
});

test('weekly checks need a separate opt-in after the manual check', async ({ page }) => {
  await page.clock.setFixedTime(new Date('2026-12-13T12:00:00.000Z'));
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  const weekly = note(page).getByRole('switch', { name: 'Check weekly' });
  await expect(weekly).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(weekly).toBeEnabled();
  await expect(weekly).not.toBeChecked();
  await expect(weekly).toHaveAccessibleDescription(/each password’s SHA-1 hash to Have I Been Pwned/);
  await expect(note(page).locator('time')).toHaveAttribute('datetime', '2026-12-13T12:00:00.000Z');
  await weekly.check();
  await expect(weekly).toBeChecked();
  await weekly.uncheck();
  await expect(weekly).not.toBeChecked();
});

async function checkClearVault(page: Page) {
  await rangeServer(page);
  await unlock(page, { items: [login('Mail Example', 'mara', 'tidal-gravel-orbit-ember-52')] });
  await openCentre(page);
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(success(page)).toHaveText('Nothing needs attention');
}

test('a failed recheck supersedes a complete result even while all prefixes are cached', async ({ page }) => {
  await checkClearVault(page);
  await expect(centre(page).getByText(/No matches in the breach list when checked on/)).toBeVisible();

  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  let release = () => {};
  const held = new Promise<void>(resolve => {
    release = resolve;
  });
  await page.route(RANGE, async route => {
    await held;
    await route.fulfill({ status: 503 });
  });
  await centre(page).getByRole('button', { name: 'Check now' }).click();
  await expect(note(page).getByText('Breach check running')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  release();
  await expect(note(page).getByText('Breach check did not finish')).toBeVisible();
  await expect(note(page)).toContainText(
    '0 of 1 planned lookup with Have I Been Pwned returned a usable answer. No passwords were checked this time.'
  );
  await expect(success(page)).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Needs attention' }).click();
  await expect(centre(page).getByText(/No matches in the breach list/)).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Go to Found in a breach' }).click();
  await expect(note(page).getByRole('button', { name: 'Try again' })).toBeVisible();
});

test('a new source cannot inherit a clear result or start without approval', async ({ page }) => {
  await checkClearVault(page);

  await page.getByRole('button', { name: 'All items' }).click();
  const mirror = 'https://mirror.example';
  let lookups = 0;
  await page.route(`${mirror}/range/*`, route => {
    lookups += 1;
    return route.abort();
  });
  await changeSource(page, mirror);
  await openCentre(page);
  await expect(centre(page).getByText('The breach source changed.')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  await expect(centre(page).getByText(/No matches in the breach list/)).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toBeVisible();
  expect(lookups).toBe(0);
});

test('a finished run stops claiming the all-clear once a password changes', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, { items: [login('Mail Example', 'mara', 'tidal-gravel-orbit-ember-52')] });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(centre(page).getByText('None of your passwords is in the breach list.')).toBeVisible();
  await expect(success(page)).toHaveText('Nothing needs attention');

  await page.getByRole('button', { name: 'All items' }).click();
  await page.getByRole('option', { name: /Mail Example/ }).click();
  const detail = page.getByRole('region', { name: 'Item details' });
  await detail.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('textbox', { name: 'Password', exact: true }).fill('pewter-chisel-fathom-92');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(detail.getByRole('heading', { name: 'Mail Example' })).toBeVisible();

  await openCentre(page);
  await expect(centre(page).getByText('Breach coverage is out of date')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  await expect(centre(page).getByText('None of your passwords is in the breach list.')).toHaveCount(0);
  await expect(
    centre(page).getByText('Passwords changed since the last check. Check now to cover them.')
  ).toBeVisible();
});

test('a dismissed breach finding offers Show again only while an answer still backs it', async ({ page }) => {
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');

  await dismiss(page, 'Shop Example', 'Dismiss');
  await centre(page).getByRole('button', { name: '1 dismissed' }).click();
  await expect(row(page, 'Shop Example')).toContainText('Dismissed: in a breach list');
  await expect(centre(page).getByRole('button', { name: 'Show again' })).toBeVisible();

  await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await openCentre(page);
  await centre(page).getByRole('button', { name: '1 dismissed' }).click();
  await expect(row(page, 'Shop Example')).toContainText('Run the breach check to show this again.');
  await expect(centre(page).getByRole('button', { name: 'Show again' })).toHaveCount(0);
});

test('a policy that comes back names the mirror everywhere, not the service it never used', async ({ page }) => {
  let pwned = 0;
  await page.route(RANGE, route => {
    pwned += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  const hash = sha1(BREACHED);
  await page.route('https://breach.example.org/range/*', route => {
    const prefix = new URL(route.request().url()).pathname.split('/').pop() ?? '';
    const body = prefix === hash.slice(0, 5) ? `${hash.slice(5)}:271\r\n${PADDING}` : PADDING;
    return route.fulfill({ status: 200, contentType: 'text/plain', body });
  });
  await unlock(page, {
    server: 'https://vault.example.org',
    breachPinned: 'https://breach.example.org',
    breachPolicyUnreadable: true
  });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();

  await centre(page).getByRole('button', { name: 'Try again' }).click();
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();

  await page.evaluate(() => (window as unknown as { fixBreachPolicy: () => void }).fixBreachPolicy());
  await centre(page).getByRole('button', { name: 'Try again' }).click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(
    centre(page).getByText(
      "This run sent 3 lookups to breach.example.org, set by the admin of vault.example.org. Only the first 5 characters of each password's SHA-1 hash leave this device."
    )
  ).toBeVisible();
  await centre(page).getByRole('button', { name: 'How it works' }).click();
  await expect(page.getByRole('dialog')).toContainText(
    'The admin of vault.example.org pointed this check at breach.example.org, their own copy of the list.'
  );
  await expect(page.getByRole('dialog')).not.toContainText('to Have I Been Pwned');
  await page.keyboard.press('Escape');
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  expect(pwned).toBe(0);
});

test('a vault with nothing else wrong still says the breach check did not run', async ({ page }) => {
  await unlock(page, {
    server: 'https://vault.example.org',
    breachPolicyUnreadable: true,
    items: [login('Mail Example', 'mara', 'tidal-gravel-orbit-ember-52')]
  });
  await openCentre(page);

  await expect(centre(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(centre(page).getByText('Nothing needs attention')).toHaveCount(0);
  await expect(centre(page).getByText('1 password checked on this device.')).toBeVisible();
  await expect(centre(page).getByText('Did not run', { exact: true })).toBeVisible();
  await expect(centre(page).getByText('Obsidian cannot say whether a password has leaked.')).toBeVisible();
  await centre(page).getByRole('button', { name: 'Go to Found in a breach' }).click();
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
});

test('the first-run notice waits for the plan instead of naming the wrong list', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, {
    server: 'https://vault.example.org',
    breachPinned: 'https://breach.example.org',
    slowPlan: 600
  });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();

  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toHaveCount(0);
  await expect(centre(page).getByText('Have I Been Pwned')).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toBeVisible({ timeout: 5000 });
  await expect(
    centre(page).getByText(/a list of leaked passwords at https:\/\/breach\.example\.org, chosen by the admin of/)
  ).toBeVisible();
});

test('a check whose only finding is dismissed says so instead of claiming nothing was found', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, { items: [login('NAS admin', 'admin', WEAK)] });
  await openCentre(page);
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(centre(page).getByText('1 password checked on this device.', { exact: true })).toBeVisible();
  await centre(page).getByRole('button', { name: 'Weak passwords' }).click();
  await dismiss(page, 'NAS admin', 'Dismiss');

  await expect(centre(page).getByText('Nothing left to do here')).toBeVisible();
  await expect(centre(page).getByText('Everything Obsidian found here is dismissed: 1 finding.')).toBeVisible();
  await expect(centre(page).getByText('No password is rated Weak or Fair.')).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Needs attention' }).click();
  await expect(centre(page).getByText('All findings dismissed')).toBeVisible();
  await expect(success(page)).toHaveCount(0);
  await centre(page).getByRole('button', { name: 'Show dismissed' }).click();
  await expect(row(page, 'NAS admin')).toContainText('Dismissed: weak');
});

test('a server that stops answering after a run does not take the result back', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, { server: 'https://vault.example.org' });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await page.evaluate(() => {
    const fake = window as unknown as { breakBreachPolicy: () => void; __realCheck?: unknown };
    const internals = (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a: unknown) => unknown } })
      .__TAURI_INTERNALS__;
    const real = internals.invoke.bind(internals);
    internals.invoke = (command: string, args: unknown) => {
      const answer = real(command, args);
      if (command === 'breach_check') fake.breakBreachPolicy();
      return answer;
    };
  });
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');

  await page.getByRole('button', { name: 'All items' }).click();
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await expect(note(page)).not.toContainText('No part of any password was sent this time.');
  await expect(centre(page).getByText(/Nothing was sent/)).toHaveCount(0);
  await expect(centre(page).getByText('Breach check did not run')).toHaveCount(0);

  await note(page).getByRole('button', { name: 'Check now' }).click();
  await expect(note(page)).toContainText('No part of any password was sent this time.');
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
});

async function setProxy(page: Page, block?: FakeOptions['breachProxy']) {
  await page.evaluate(value => {
    (window as unknown as { setBreachProxy: (block: FakeOptions['breachProxy']) => void }).setBreachProxy(value);
  }, block);
}

async function expectProxyBlock(page: Page, host: string) {
  const reason = `The configured proxy prevented Obsidian from verifying the source address. No part of any password was sent this time. Exclude ${host} from the proxy or remove the proxy before trying again.`;
  await expect(note(page)).toContainText('Breach check did not run');
  await expect(note(page)).toContainText(reason);
  await expect(note(page)).not.toContainText(/leads to this device|usable answer|did not finish/);
  await expect(nav(page).getByRole('button', { name: /Found in a breach.*Did not run/ })).toBeVisible();
  await expect(centre(page).locator('.sc__head')).toContainText(/breach check did not run/i);
  await expect(runAnnouncement(page)).toHaveText(`Breach check did not run. ${reason}`);
  await expect(page.locator('[aria-live]', { hasText: reason })).toHaveCount(1);
  await expect(centre(page).getByRole('button', { name: /Start checking|Check now|Try again/ })).toHaveCount(0);
  await expect(note(page).getByRole('button', { name: 'Recheck settings' })).toBeEnabled();
}

test('a proxy-blocked plan only rechecks settings and waits for consent to the current source', async ({ page }) => {
  const host = 'breachmirror.internal.securityservices.example.org';
  await page.setViewportSize({ width: 390, height: 915 });
  let lookups = 0;
  await page.route('**/range/*', route => {
    lookups += 1;
    return route.fulfill({ body: PADDING });
  });
  await unlock(page, {
    server: 'https://vault.example.org',
    breachPinned: `https://${host}`,
    breachProxy: 'plan',
    items: [ITEMS[0]]
  });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expectProxyBlock(page, host);
  expect(await note(page).evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  const recheck = note(page).getByRole('button', { name: 'Recheck settings' });
  await recheck.click();
  await expectProxyBlock(page, host);
  await note(page).getByRole('button', { name: 'Leave it off' }).click();
  await expect(note(page)).toContainText('Breach check off');
  await expect(note(page)).not.toContainText('proxy');
  await expect(runAnnouncement(page)).not.toContainText('proxy');
  await note(page).getByRole('button', { name: 'Turn on' }).click();
  await expectProxyBlock(page, host);

  await changeSource(page, 'https://new.example.org');
  await setProxy(page);
  await recheck.click();
  await expect(centre(page)).toContainText('a list of leaked passwords at https://new.example.org');
  expect(lookups).toBe(0);
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(note(page)).toContainText('Breach check on');
  expect(lookups).toBe(1);
});

test('a proxy refusal after a clear plan keeps saved findings and weekly consent until an explicit check', async ({
  page
}) => {
  await rangeServer(page);
  await unlock(page, { server: 'https://vault.example.org', readOnlyAfterDismiss: true });
  await openCentre(page);
  await dismiss(page, 'NAS admin', 'Dismiss');
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  const weekly = note(page).getByRole('switch', { name: 'Check weekly' });
  await weekly.check();
  await expect(weekly).toBeChecked();
  const finished = await note(page).locator('time').getAttribute('datetime');
  let lookups = 0;
  await page.route(RANGE, route => {
    lookups += 1;
    return route.fallback();
  });
  await setProxy(page, 'result');
  const check = note(page).getByRole('button', { name: 'Check now' });
  await check.click();
  await expectProxyBlock(page, 'api.pwnedpasswords.com');
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await expect(note(page).locator('time')).toHaveAttribute('datetime', String(finished));
  await expect(weekly).toBeChecked();
  await row(page, 'Shop Example')
    .getByRole('button', { name: /^More for/ })
    .click();
  const actions = page.getByRole('dialog', { name: /More for Shop Example/ });
  await expect(actions.getByRole('button', { name: /Open website/ })).toBeVisible();
  await expect(actions.getByRole('button', { name: /Dismiss/ })).toHaveCount(0);
  await page.keyboard.press('Escape');

  await setProxy(page, 'plan');
  const recheck = note(page).getByRole('button', { name: 'Recheck settings' });
  await recheck.click();
  await expectProxyBlock(page, 'api.pwnedpasswords.com');
  await setProxy(page);
  await recheck.click();
  await expect(check).toBeEnabled();
  await expect(runAnnouncement(page)).toContainText('Settings checked.');
  await expect(weekly).toBeChecked();
  await expect(note(page)).not.toContainText('proxy');
  await setProxy(page, 'plan');
  await check.click();
  await expectProxyBlock(page, 'api.pwnedpasswords.com');
  await setProxy(page);
  await recheck.click();
  await expect(check).toBeEnabled();
  const commands = await page.evaluate(() =>
    (window as unknown as { __fakeCalls: { cmd: string }[] }).__fakeCalls.map(call => call.cmd)
  );
  expect(commands.filter(cmd => cmd === 'breach_check')).toHaveLength(2);
  expect(lookups).toBe(0);
  await check.click();
  await expect(runAnnouncement(page)).toContainText('Breach check finished.');
  expect(lookups).toBe(3);
});

test('a refused source stops the check instead of claiming the server turned it off', async ({ page }) => {
  await rangeServer(page);
  await unlock(page, { server: 'https://vault.example.org', breachPinned: 'http://127.0.0.1:9001' });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Try again' }).click();

  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();
  await expect(centre(page).getByText(/turns the breach check off/)).toHaveCount(0);
});

test('a policy that comes back asks before it sends anything', async ({ page }) => {
  let mirror = 0;
  await page.route(RANGE, route => route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING }));
  await page.route('https://breach.example.org/range/*', route => {
    mirror += 1;
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, {
    server: 'https://vault.example.org',
    breachPinned: 'https://breach.example.org',
    breachPolicyUnreadable: true
  });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await expect(note(page).getByText('Breach check did not run', { exact: true })).toBeVisible();

  await page.evaluate(() => (window as unknown as { fixBreachPolicy: () => void }).fixBreachPolicy());
  await centre(page).getByRole('button', { name: 'Try again' }).click();

  await expect(centre(page).getByText('The breach check has not run yet.')).toBeVisible();
  await expect(centre(page).getByRole('button', { name: 'Start checking' })).toBeVisible();
  expect(mirror).toBe(0);

  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  expect(mirror).toBe(3);
});

test('a run in flight names the mirror and hides the question it already answered', async ({ page }) => {
  const seen: string[] = [];
  let release = () => {};
  let finish = () => {};
  const held = new Promise<void>(resolve => {
    release = resolve;
  });
  const remaining = new Promise<void>(resolve => {
    finish = resolve;
  });
  await page.route(RANGE, route => route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING }));
  await page.route('https://breach.example.org/range/*', async route => {
    seen.push(route.request().url());
    await (seen.length === 1 ? held : remaining);
    return route.fulfill({ status: 200, contentType: 'text/plain', body: PADDING });
  });
  await unlock(page, { server: 'https://vault.example.org', breachPinned: 'https://breach.example.org' });
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();

  await expect(note(page).getByText('Breach check running', { exact: true })).toBeVisible();
  await expect(note(page)).toContainText(
    'Checking with breach.example.org. 0 of 3 planned lookups returned a usable answer.'
  );
  const announcement = runAnnouncement(page);
  await expect(announcement).toHaveText('Breach check started.');
  await expect(centre(page).getByText('Have I Been Pwned')).toHaveCount(0);
  await expect(centre(page).getByText('Nothing about your passwords is sent until you choose here.')).toHaveCount(0);
  await expect(centre(page).getByRole('button', { name: 'Leave it off' })).toHaveCount(0);
  release();
  await expect(note(page)).toContainText('1 of 3 planned lookups returned a usable answer.');
  await expect(announcement).toHaveText('Breach check started.');
  finish();
  await expect(note(page).getByText('Breach check on', { exact: true })).toBeVisible();
  await expect(announcement).toHaveText('Breach check finished. 0 passwords found in the breach list.');
});

for (const action of ['Locking and reopening', 'Signing out']) {
  test(`${action} while a lookup is held discards its late progress and findings`, async ({ page }) => {
    let release = () => {};
    const held = new Promise<void>(resolve => {
      release = resolve;
    });
    const hash = sha1(BREACHED);
    await page.route(RANGE, async route => {
      await held;
      await route.fulfill({ status: 200, body: `${hash.slice(5)}:271\r\n${PADDING}` });
    });
    await unlock(page, { items: [ITEMS[0]], server: 'https://vault.example.org' });
    await openCentre(page);
    await nav(page)
      .getByRole('button', { name: /^Found in a breach/ })
      .click();
    const request = page.waitForRequest(RANGE);
    await centre(page).getByRole('button', { name: 'Start checking' }).click();
    await request;
    await expect(note(page)).toContainText('0 of 1 planned lookup returned a usable answer.');

    if (action === 'Signing out') {
      await page.getByRole('button', { name: 'Settings', exact: true }).click();
      await page.getByRole('button', { name: 'Sign out', exact: true }).click();
      await page
        .getByRole('dialog', { name: 'Sign out of this device?' })
        .getByRole('button', { name: 'Sign out' })
        .click();
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    } else {
      await page.getByRole('button', { name: 'Lock vault', exact: true }).click();
      await expect(note(page)).toHaveCount(0);
      await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
      await page.getByRole('button', { name: 'Unlock' }).click();
      await openCentre(page);
      await nav(page)
        .getByRole('button', { name: /^Found in a breach/ })
        .click();
      await expect(note(page).getByRole('button', { name: 'Check now' })).toBeVisible();
    }
    await expect(page.getByText('Breach check started.')).toHaveCount(0);

    const response = page.waitForResponse(RANGE);
    release();
    await (await response).finished();
    await expect(note(page).getByText(/returned a usable answer/)).toHaveCount(0);
    await expect(row(page, 'Shop Example')).toHaveCount(0);
    await expect(page.getByText(/Breach check finished/)).toHaveCount(0);
  });
}

test('the run announces the dismissed findings it leaves out of the list', async ({ page }) => {
  await rangeServer(page);
  await unlock(page);
  await openCentre(page);
  await nav(page)
    .getByRole('button', { name: /^Found in a breach/ })
    .click();
  await centre(page).getByRole('button', { name: 'Start checking' }).click();
  await expect(row(page, 'Shop Example')).toContainText('In a breach list');
  await dismiss(page, 'Shop Example', 'Dismiss');

  await centre(page).getByRole('button', { name: 'Check now' }).click();
  await expect(page.locator('[role="status"]', { hasText: 'Breach check finished' })).toContainText(
    'Breach check finished. 0 passwords found in the breach list, 1 dismissed.'
  );
});
