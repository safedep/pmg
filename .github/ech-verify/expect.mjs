// Compares the RESULT lines with the expected outcome of each case and
// writes a table to the job summary. A case with a -dns or -doh suffix is
// asserted only when its baseline in the same setup showed ECH. A case
// without an expectation is recorded only.
import { readFileSync, appendFileSync } from 'node:fs';

const expect = {
  'enf-shell-nopolicy': { ech: true, sni: 'plaintext', control: true },
  'enf-full-nopolicy': { ech: true, sni: 'encrypted', control: true },
  'enf-full-policy': { ech: true, sni: 'plaintext', control: true },
  'enf-shell-policy': { ech: true, sni: 'plaintext', control: true },
  'enf-full-proxy': { ech: true, control: true },
  'ctr-full-nopolicy': { ech: true, sni: 'encrypted', control: true },
  'ctr-full-policy': { ech: true, sni: 'plaintext', control: true },
  'ctr-ns-proxy': { ech: false, control: false },
};
const PMG_CA = 'SafeDep PMG Proxy CA';

const lines = readFileSync(process.argv[2], 'utf8').split('\n');
const results = lines.filter((l) => l.startsWith('RESULT ')).map((l) => JSON.parse(l.slice(7)));
const issuers = lines.filter((l) => l.startsWith('ISSUER ')).map((l) => JSON.parse(l.slice(7)));
const byName = Object.fromEntries(results.map((r) => [r.name, r]));
const echIn = (name) => byName[name]?.ech?.sni === 'encrypted';

let failed = false;
const rows = ['| Case | Build | Proxy | ECH page | sni | Control | Expected | Verdict |', '|---|---|---|---|---|---|---|---|'];
const fmt = (x) => (x.ok ? 'ok ' + x.status : 'fail ' + (x.error || x.status));
for (const r of results) {
  const m = r.name.match(/^(.*?)(?:-(dns|doh))?$/);
  const base = m[1];
  const setup = m[2];
  const e = expect[base];
  const got = { ech: r.ech.ok, sni: r.ech.sni, control: r.control.ok };
  let verdict = 'recorded';
  if (e) {
    const baseline = setup && (base.startsWith('ctr') ? `pre-ctr-${setup}` : `pre-full-${setup}`);
    if (baseline && !echIn(baseline)) {
      verdict = `not asserted: no ECH in ${baseline}`;
    } else {
      const match = e.ech === got.ech && e.control === got.control && (!e.sni || e.sni === got.sni);
      verdict = match ? 'as expected' : 'NOT as expected';
      if (!match) failed = true;
    }
  }
  rows.push(`| ${r.name} | ${r.build} ${r.version || ''} | ${r.proxy || '-'} | ${fmt(r.ech)} | ${r.ech.sni || '-'} | ${fmt(r.control)} | ${e ? JSON.stringify(e) : '-'} | ${verdict} |`);
}
const baselines = results.filter((r) => r.name.startsWith('pre-'));
if (!baselines.some((r) => r.ech.sni === 'encrypted')) {
  rows.push('| (all baselines) | - | - | - | - | - | ECH in one baseline | NOT as expected: Chromium never sent ECH, so the test is inconclusive |');
  failed = true;
}
if (!byName['ctr-ns-proxy']) { rows.push('| ctr-ns-proxy | - | - | - | - | - | present | NOT as expected: missing |'); failed = true; }
rows.push('', '| Issuer case | Build | registry.npmjs.org issuer | github.com issuer | Expected | Verdict |', '|---|---|---|---|---|---|');
for (const r of issuers) {
  const enf = r.name.startsWith('enf-');
  let verdict = 'recorded';
  if (enf) {
    const match = r.registry.issuer.includes(PMG_CA) && !!r.control.issuer && !r.control.issuer.includes(PMG_CA);
    verdict = match ? 'as expected' : 'NOT as expected';
    if (!match) failed = true;
  }
  const cell = (x) => `${x.status} ${x.issuer || x.error || '-'}`;
  rows.push(`| ${r.name} | ${r.build} ${r.version || ''} | ${cell(r.registry)} | ${cell(r.control)} | ${enf ? 'registry PMG CA, github not PMG CA' : '-'} | ${verdict} |`);
}
for (const n of ['enf-issuer-shell', 'enf-issuer-full']) {
  if (!issuers.some((r) => r.name === n)) { rows.push(`| ${n} | - | - | - | present | NOT as expected: missing |`); failed = true; }
}
const table = rows.join('\n');
console.log(table);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, '## ECH under PMG enforcement\n\n' + table + '\n');
process.exit(failed ? 1 : 0);
