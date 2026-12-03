import { chromium } from 'playwright';
const [name, build, ...extra] = process.argv.slice(2);
const opts = { args: ['--no-proxy-server', '--host-resolver-rules=MAP github.com 127.0.0.1:8443', ...extra] };
if (build === 'full') opts.channel = 'chromium';
const b = await chromium.launch(opts);
const p = await b.newPage();
console.log(`HELLO-CASE ${name} ${build} ${b.version()} ${extra.join(' ')}`);
try { await p.goto('https://github.com/', { timeout: 5000 }); } catch {}
if (build === 'full') {
  const q = await b.newPage();
  let txt = '';
  try {
    await q.goto('chrome://policy');
    await q.waitForTimeout(1500);
    txt = await q.evaluate(() => document.body.innerText);
  } catch (e) { txt = 'policy page error ' + e.message.split('\n')[0]; }
  const line = txt.split('\n').filter(l => /EncryptedClientHello|No policies|policy page error/i.test(l)).join(' | ');
  console.log(`POLICY ${name} ${line || '(none shown)'}`);
}
await b.close();
