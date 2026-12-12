import { expect, type Page, test } from '@playwright/test';
import { FAKE_KIT, installFakeBackend, MASTER_PASSWORD } from './fake-backend';

const LOCKED_OUT =
  'Five passwords in a row did not match. You can try again in 30 seconds. Check Caps Lock and your keyboard layout while you wait.';

const live = (page: Page) => page.locator('#kit-live');

const inLiveRegion = (page: Page, selector: string) =>
  page.locator(selector).evaluate(el => Boolean(el.closest('[role=alert], [role=status], [role=log], [aria-live]')));

test('the lockout countdown is said once and is in no live region', async ({ page }) => {
  test.setTimeout(90_000);
  await page.addInitScript(installFakeBackend, { password: MASTER_PASSWORD, ...FAKE_KIT });
  await page.goto('/');

  const password = page.getByRole('textbox', { name: 'Master password' });
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await password.fill(`wrong-password-${attempt}`);
    await page.getByRole('button', { name: 'Unlock' }).click();
  }

  const banner = page.locator('.banner', { hasText: 'Five passwords in a row did not match.' });
  await expect(banner).toBeVisible();
  await expect(live(page)).toHaveText(LOCKED_OUT);
  expect(await inLiveRegion(page, '.banner .tnum')).toBe(false);
  expect(await banner.locator('[role=timer]').count()).toBe(0);

  const countdown = banner.locator('.tnum');
  const first = await countdown.textContent();
  await expect(countdown).not.toHaveText(first ?? '', { timeout: 5000 });
  await expect(live(page)).toHaveText(LOCKED_OUT);

  await expect(live(page)).toHaveText('The wait is over. The master password field is ready.', { timeout: 40_000 });
  await expect(banner).toHaveCount(0);
  await expect(password).toBeEnabled();
});

test('a dialog body that overflows is focusable and scrolls from the keyboard', async ({ page }) => {
  await page.setViewportSize({ width: 960, height: 600 });
  await page.addInitScript(installFakeBackend, {
    password: MASTER_PASSWORD,
    ...FAKE_KIT,
    items: [
      {
        kind: 'login',
        title: 'Shop Example',
        fields: [
          { name: 'username', kind: 'text', value: 'mara@example.com' },
          { name: 'password', kind: 'hidden', value: 'shop-password-01' }
        ]
      }
    ]
  });
  await page.goto('/');
  await page.getByRole('textbox', { name: 'Master password' }).fill(MASTER_PASSWORD);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.getByRole('button', { name: 'Security Center' }).click();
  await page.getByRole('button', { name: 'How it works' }).first().click();

  const dialog = page.getByRole('dialog', { name: 'How the breach check works' });
  await expect(dialog).toBeVisible();
  const body = dialog.getByRole('region', { name: 'How the breach check works, scrollable content' });
  const reach = () => body.evaluate(el => el.scrollHeight - el.clientHeight);
  expect(await reach()).toBeGreaterThan(0);

  await dialog.locator('.dialog__head .icon-btn').focus();
  await page.keyboard.press('Tab');
  await expect(body).toBeFocused();

  const top = () => body.evaluate(el => Math.round(el.scrollTop));
  expect(await top()).toBe(0);
  await page.keyboard.press('PageDown');
  const paged = await top();
  expect(paged).toBeGreaterThan(0);
  await page.keyboard.press('ArrowUp');
  expect(await top()).toBeLessThan(paged);
  await page.keyboard.press('ArrowDown');
  expect(await top()).toBe(paged);
  await page.keyboard.press('End');
  expect(await top()).toBe(await reach());
  await page.keyboard.press('PageUp');
  expect(await top()).toBeLessThan(await reach());
  await page.keyboard.press('Home');
  expect(await top()).toBe(0);

  await page.setViewportSize({ width: 1280, height: 1400 });
  await expect(dialog.getByRole('region')).toHaveCount(0);
  await expect(dialog.locator('.dialog__body')).not.toHaveAttribute('tabindex', '0');
});
