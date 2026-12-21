// Loads a registry and a site that is not a registry in Chromium with default
// flags, and prints one ISSUER line with the issuer of each server certificate.
// Arguments: <case name> <shell|full>.
import { chromium } from 'playwright';

const [, , name, build] = process.argv;
const opts = {};
if (build === 'full') opts.channel = 'chromium';

const out = { name, build };
const browser = await chromium.launch(opts);
out.version = browser.version();
const page = await browser.newPage({ ignoreHTTPSErrors: true });
for (const [key, url] of [
  ['registry', 'https://registry.npmjs.org/'],
  ['control', 'https://github.com/'],
]) {
  try {
    const res = await page.goto(url, { timeout: 20000 });
    const sec = res ? await res.securityDetails() : null;
    out[key] = { status: res ? res.status() : 0, issuer: sec ? sec.issuer() : '' };
  } catch (e) {
    out[key] = { status: 0, issuer: '', error: e.message.split('\n')[0] };
  }
}
await browser.close();
console.log('ISSUER ' + JSON.stringify(out));
