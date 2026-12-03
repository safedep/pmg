// Loads an ECH test page and a site without ECH in Chromium, and prints one
// RESULT line. Arguments: <case name> <shell|full>. CHECK_PROXY sets a proxy.
import { chromium } from 'playwright';

const [, , name, build] = process.argv;
const opts = {};
if (build === 'full') opts.channel = 'chromium';
if (process.env.CHECK_PROXY) opts.proxy = { server: process.env.CHECK_PROXY };

const out = { name, build, proxy: process.env.CHECK_PROXY || '' };
const browser = await chromium.launch(opts);
out.version = browser.version();
const page = await browser.newPage();
for (const [key, url] of [
  ['ech', 'https://crypto.cloudflare.com/cdn-cgi/trace'],
  ['control', 'https://github.com/'],
]) {
  try {
    const res = await page.goto(url, { timeout: 20000 });
    const body = key === 'ech' ? await page.innerText('body') : '';
    out[key] = { ok: !!res && res.ok(), status: res ? res.status() : 0, sni: (body.match(/^sni=(\w+)/m) || [])[1] || '' };
  } catch (e) {
    out[key] = { ok: false, error: e.message.split('\n')[0] };
  }
}
await browser.close();
console.log('RESULT ' + JSON.stringify(out));
