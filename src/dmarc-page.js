import { readReport, unique, summary, percent, csv } from './dmarc.js';
import { unpack } from './files.js';
import { $, el, plural, save, table, note, list, picker } from './ui.js';

const day = t => t === null ? 'an unknown date' : new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }).format(t);
const n = x => x.toLocaleString('en-GB');
const ACTION = { none: 'delivered as normal', pass: 'delivered as normal', quarantine: 'treated as suspicious, usually sent to spam', reject: 'refused' };
const POLICY = { none: 'asks receivers to do nothing about mail that fails. You only get reports.', quarantine: 'asks receivers to treat mail that fails as suspicious, usually by sending it to spam.', reject: 'asks receivers to refuse mail that fails.' };
const says = s => !s.failed ? 'All passed.' : (s.passed ? 'Some passed. For the rest: ' : '') + (
  s.cause === 'forwarded' ? 'The receiver says it was forwarded or came through a mailing list.'
  : s.cause === 'own' ? `The report shows a passed check for ${s.own.slice(0, 3).join(', ')}, which looks like your own domain, but still counts the mail as failed. If your DMARC record says adkim=s or aspf=s, that domain must be exactly the same as the one in the From address. If your record says neither, or the two are already the same, the reporter may have made a mistake.`
  : s.cause === 'other' ? `It proved it came from ${s.domains.slice(0, 3).join(', ')}, not from your domain. If you use this service, set it up to sign as your domain.`
  : 'Nothing proves you sent it. It’s a fake, a forwarded message, or a service of yours that isn’t set up.');
picker(async (files, sample) => {
  const got = [], failed = [];
  for (const f of files) for (const x of await unpack(f.name, f.bytes)) {
    try { if (x.error) throw new Error(x.error); got.push(readReport(x.name, x.bytes)); } catch (e) { failed.push(`${x.name}: ${e.message}`); }
  }
  const out = $('out');
  if (!got.length) { out.replaceChildren(note('bad', 'We couldn’t read that', list(failed))); return false; }
  const { reports, twice } = unique(got), skipped = reports.flatMap(r => r.skipped), errors = reports.flatMap(r => r.errors.map(e => `${r.org}: ${e}`));
  const size = d => reports.filter(r => r.domain === d).reduce((a, r) => a + r.rows.reduce((b, x) => b + x.count, 0), 0);
  const domains = [...new Set(reports.map(r => r.domain))].sort((a, b) => size(b) - size(a));
  const body = el('div');
  const draw = domain => {
    const t = summary(reports, domain), kids = [];
    const where = Object.entries(t.actions).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${n(v)} ${ACTION[k] ?? `marked “${k}”`}`).join('; ');
    kids.push(el('h2', { textContent: domain || 'Domain not given' }));
    kids.push(!t.total ? note('warn', 'These reports list no messages') : note(t.failed ? 'warn' : 'good', t.failed ? `${n(t.passed)} of ${plural(t.total, 'message')} passed (${percent(t.passed, t.total)})` : t.total === 1 ? 'The only message passed' : `All ${n(t.total)} messages passed`,
      ...(t.failed ? [`${n(t.failed)} failed. What receivers did with ${t.failed === 1 ? 'it' : 'them'}: ${where}.`] : []), `From ${plural(t.reporters.length, 'reporter')} (${t.reporters.slice(0, 5).join(', ')}${t.reporters.length > 5 ? '…' : ''}), ${day(t.begin)} to ${day(t.end)}. Other receivers may have seen mail that isn’t here.`));
    const p = t.policy;
    if (p?.p) kids.push(el('p', {}, el('strong', { textContent: `Your policy when the latest report was made: p=${p.p}. ` }), POLICY[p.p] ? `It ${POLICY[p.p]}` : '', p.pct && p.pct !== '100' ? ` It also says pct=${p.pct}, a setting that was dropped from the standard in 2026.` : '', p.testing === 'y' ? ' It’s marked as testing (t=y), so receivers may not apply it.' : ''));
    if (t.senders.length) {
      kids.push(el('h3', { textContent: 'Who is sending as this domain' }), table('Senders', ['Sender', 'Messages', 'Failed', 'What it means'], t.senders.slice(0, 100).map(s => {
        const who = [el('strong', { textContent: s.who || s.key })], other = s.from.filter(f => f !== domain);
        if (s.who) who.push(el('br'), s.ips.length > 2 ? `${s.ips.length} addresses` : s.ips.join(', '));
        if (other.length) who.push(el('br'), `as ${other.slice(0, 3).join(', ')}`);
        return [who, n(s.count), n(s.failed), says(s)];
      }), [1, 2], true));
      if (t.senders.length > 100) kids.push(el('p', { textContent: `Showing the first 100 of ${n(t.senders.length)} senders. The CSV has them all.` }));
    }
    body.replaceChildren(...kids);
  };
  const kids = [];
  if (failed.length) kids.push(note('bad', `${plural(failed.length, 'file')} couldn’t be read and ${failed.length === 1 ? 'isn’t' : 'aren’t'} counted`, list(failed)));
  if (skipped.length) kids.push(note('bad', `${plural(skipped.length, 'record')} couldn’t be understood and ${skipped.length === 1 ? 'isn’t' : 'aren’t'} counted`, list(skipped)));
  if (twice.length) kids.push(note('warn', `${plural(twice.length, 'report')} added twice. The second copy is left out.`, list(twice)));
  if (errors.length) kids.push(note('warn', 'Problems the reporters mentioned', list(errors)));
  if (sample) kids.push(el('p', { textContent: 'This is made-up sample data.' }));
  if (domains.length > 1) {
    const pick = el('select', {}, ...domains.map(d => el('option', { value: d, textContent: `${d || 'not given'} (${plural(size(d), 'message')})` })));
    pick.addEventListener('change', () => draw(pick.value));
    kids.push(el('form', { className: 'plan' }, el('div', { className: 'fields' }, el('label', {}, `These reports cover ${domains.length} domains. Show`, pick))));
  }
  const go = el('button', { type: 'button', textContent: 'Download every record as a CSV' });
  go.addEventListener('click', () => save(`${sample ? 'sample-' : ''}dmarc-report.csv`, csv(reports)));
  out.replaceChildren(...kids, body, el('p', {}, go));
  draw(domains[0]);
}, ['sample-dmarc.zip', 'sample-dmarc.xml.gz']);
