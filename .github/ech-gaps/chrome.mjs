// Positive control for check A: the full Chromium build with default flags.
import { chromium } from 'playwright';

const browser = await chromium.launch({ channel: 'chromium' });
console.log('chromium ' + browser.version());
const page = await browser.newPage();
for (const url of ['https://crypto.cloudflare.com/cdn-cgi/trace', 'https://github.com/', 'https://registry.npmjs.org/is-number']) {
  try {
    const res = await page.goto(url, { timeout: 20000 });
    const body = url.includes('trace') ? await page.innerText('body') : '';
    console.log(url, res && res.status(), (body.match(/^sni=\w+/m) || [''])[0]);
  } catch (e) {
    console.log(url, 'error', e.message.split('\n')[0]);
  }
}
await browser.close();
