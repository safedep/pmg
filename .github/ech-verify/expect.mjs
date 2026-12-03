// Compares the RESULT lines with the expected outcome of each case and
// writes a table to the job summary. A case without an expectation is
// recorded only.
import { readFileSync, appendFileSync } from 'node:fs';

const expect = {
  'pre-shell': { ech: true, sni: 'encrypted', control: true },
  'pre-full': { ech: true, sni: 'encrypted', control: true },
  'enf-shell-nopolicy': { ech: false, control: true },
  'enf-full-nopolicy': { ech: false, control: true },
  'enf-full-policy': { ech: true, sni: 'plaintext', control: true },
  'enf-full-proxy': { ech: true, sni: 'encrypted', control: true },
  'ctr-full-nopolicy': { ech: false, control: true },
  'ctr-full-policy': { ech: true, sni: 'plaintext', control: true },
  'ctr-ns-proxy': { ech: false, control: false },
};

const results = readFileSync(process.argv[2], 'utf8').split('\n')
  .filter((l) => l.startsWith('RESULT ')).map((l) => JSON.parse(l.slice(7)));

let failed = false;
const rows = ['| Case | Build | Proxy | ECH page | sni | Control | Expected | Verdict |', '|---|---|---|---|---|---|---|---|'];
for (const r of results) {
  const e = expect[r.name];
  const got = { ech: r.ech.ok, sni: r.ech.sni, control: r.control.ok };
  let verdict = 'recorded';
  if (e) {
    const match = e.ech === got.ech && e.control === got.control && (!e.sni || e.sni === got.sni);
    verdict = match ? 'as expected' : 'NOT as expected';
    if (!match) failed = true;
  }
  const fmt = (x) => (x.ok ? 'ok ' + x.status : 'fail ' + (x.error || x.status));
  rows.push(`| ${r.name} | ${r.build} ${r.version} | ${r.proxy || '-'} | ${fmt(r.ech)} | ${r.ech.sni || '-'} | ${fmt(r.control)} | ${e ? JSON.stringify(e) : '-'} | ${verdict} |`);
}
for (const name of Object.keys(expect)) {
  if (!results.some((r) => r.name === name)) { rows.push(`| ${name} | - | - | - | - | - | missing | NOT as expected |`); failed = true; }
}
const table = rows.join('\n');
console.log(table);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, '## ECH under PMG enforcement\n\n' + table + '\n');
process.exit(failed ? 1 : 0);
