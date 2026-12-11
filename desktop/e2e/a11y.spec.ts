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
