import { chromium } from 'playwright';
const [name, build, ...extra] = process.argv.slice(2);
const opts = { args: ['--no-proxy-server', '--host-resolver-rules=MAP github.com 127.0.0.1:8443', ...extra] };
if (build === 'full') opts.channel = 'chromium';
const b = await chromium.launch(opts);
const p = await b.newPage();
console.log(`HELLO-CASE ${name} ${build} ${b.version()} ${extra.join(' ')}`);
try { await p.goto('https://github.com/', { timeout: 5000 }); } catch {}
if (build === 'full') {
  await p.goto('chrome://policy');
  await p.waitForTimeout(1500);
  const txt = await p.evaluate(() => document.body.innerText);
  const line = txt.split('\n').filter(l => /EncryptedClientHello|No policies/i.test(l)).join(' | ');
  console.log(`POLICY ${name} ${line || '(none shown)'}`);
}
await b.close();
