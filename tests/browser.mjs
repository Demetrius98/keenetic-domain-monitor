import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const { port, password } = JSON.parse(readFileSync(0, 'utf8'));
const origin = 'http://127.0.0.1:' + port;
const browser = await chromium.launch(process.env.CHROME_BIN
  ? { executablePath: process.env.CHROME_BIN }
  : process.env.DM_TEST_BROWSER === 'chromium' ? {} : { channel: 'chrome' });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => new URL(route.request().url()).origin === origin
    ? route.continue() : route.abort());
  await page.goto(origin);
  await page.fill('#login [name=username]', 'monitor');
  await page.fill('#login [name=password]', password);
  await page.click('#login button');
  const action = key => page.locator('[data-a="' + key + '"]');
  const tab = key => page.locator('#tabs [data-v="' + key + '"]');
  await action('expand-https').click();
  await page.waitForSelector('.https-graph');
  assert.equal(await action('expand-https').getAttribute('aria-expanded'), 'true');
  await action('expand-ttfb').click();
  await page.waitForSelector('.web-ttfb canvas');
  assert.match(await page.locator('.web-ttfb').innerText(), /Среднее 60 мс.*Пик 70 мс/);
  await action('close-web').click();
  await page.waitForSelector('.web-ttfb', { state: 'detached' });

  await action('domain-mail').click();
  const notify = page.locator('#editForm [name=notify_down]');
  assert.equal(await notify.isChecked(), true);
  await notify.uncheck();
  await page.click('#editForm button.primary');
  await page.waitForSelector('#sheet', { state: 'hidden' });
  await page.reload();
  await action('domain-mail').click();
  assert.equal(await notify.isChecked(), false);
  await page.keyboard.press('Escape');

  await tab('metrics').click();
  for (const id of ['cpu', 'ram', 'disk']) {
    await page.waitForSelector('#plot-' + id + ' canvas');
  }
  await page.waitForFunction(() => document.getElementById('netTotal').textContent === '4');
  assert.equal(await page.locator('#netRate').innerText(), '75 %');
  await page.click('#usagePeriods [data-v="31536000"]');
  await page.waitForFunction(() => document.getElementById('netTotal').textContent === '4');
  await tab('options').click();
  const days = page.locator('#pref-general [name=days]');
  const save = page.locator('#pref-general button.primary');
  const events = page.locator('#eventList');
  assert.equal(await days.inputValue(), '30');
  assert.equal(await days.getAttribute('min'), '1');
  assert.equal(await days.getAttribute('max'), '365');
  await days.fill('7');
  let question = '';
  page.once('dialog', async dialog => {
    question = dialog.message();
    await dialog.dismiss();
  });
  await save.click();
  assert.match(question, /с 30 до 7 дн.*без возможности восстановления/);
  await page.reload();
  await tab('events').click();
  assert.match(await events.innerText(), /old-event/);
  await tab('options').click();
  assert.equal(await days.inputValue(), '30');
  await days.fill('7');
  page.once('dialog', dialog => dialog.accept());
  await save.click();
  await page.waitForFunction(() => document.getElementById('foot').textContent.includes('7 дн.'));
  await tab('events').click();
  assert.doesNotMatch(await events.innerText(), /old-event/);
  assert.match(await events.innerText(), /recent-event/);
  await page.reload();
  await tab('options').click();
  assert.equal(await days.inputValue(), '7');
  await tab('sites').click();
  await page.click('#exit');
  await page.waitForSelector('#login');
  assert.equal(await page.locator('#rows tr').count(), 0);
  assert.deepEqual(errors, []);
  console.log('Browser: login, HTTPS/TTFB charts, persisted preference, metrics, retention cancellation, cleanup and logout OK');
} finally {
  await browser.close();
}
