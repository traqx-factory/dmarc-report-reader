// Reads DMARC aggregate reports and works out who sent mail using a domain.
import { tree } from './xml.js';
import { decodeXml, toCsv } from './files.js';

// Networks each company lists in its own public SPF record, read on 23 December 2026.
const NETS = {
  'Google': '74.125.0.0/16 192.178.47.0/24 192.179.92.0/22 209.85.128.0/17 2001:4860:4864::/56 2404:6800:4864::/56 2607:f8b0:4864::/56 2800:3f0:4864::/56 2a00:1450:4864::/56 2c0f:fb50:4864::/56',
  'Microsoft 365': '40.92.0.0/15 40.107.0.0/16 52.100.0.0/15 52.102.0.0/16 52.103.0.0/17 104.47.0.0/17 2a01:111:f400::/48 2a01:111:f403::/49 2a01:111:f403:8000::/51 2a01:111:f403:c000::/51 2a01:111:f403:f000::/52',
  'Amazon SES': '199.255.192.0/22 199.127.232.0/22 54.240.0.0/18 69.169.224.0/20 23.249.208.0/20 23.251.224.0/19 76.223.176.0/20 54.240.64.0/18 76.223.128.0/19 216.221.160.0/19 206.55.144.0/20 24.110.64.0/18',
  'Mailchimp': '205.201.128.0/20 198.2.128.0/18 148.105.0.0/16',
  'SendGrid': '167.89.0.0/17 208.117.48.0/20 50.31.32.0/19 198.37.144.0/20 198.21.0.0/21 192.254.112.0/20 168.245.0.0/17 149.72.0.0/16 159.183.0.0/16 134.128.64.0/18',
};
// Domains these services sign with. Only used when the check on that domain passed, so it can't be faked.
const SIGNS = { 'gappssmtp.com': 'Google', 'onmicrosoft.com': 'Microsoft 365', 'amazonses.com': 'Amazon SES', 'sendgrid.net': 'SendGrid', 'mcsv.net': 'Mailchimp', 'mcdlv.net': 'Mailchimp', 'rsgsv.net': 'Mailchimp', 'mandrillapp.com': 'Mailchimp Transactional', 'mailgun.org': 'Mailgun', 'mtasv.net': 'Postmark', 'sparkpostmail.com': 'SparkPost', 'hubspotemail.net': 'HubSpot', 'zendesk.com': 'Zendesk', 'shopifyemail.com': 'Shopify', 'klaviyomail.com': 'Klaviyo', 'mailjet.com': 'Mailjet', 'sendinblue.com': 'Brevo', 'ccsend.com': 'Constant Contact', 'mktomail.com': 'Marketo', 'salesforce.com': 'Salesforce', 'exacttarget.com': 'Salesforce' };

// An address as [bits, value], or null if it isn't one.
export const ip = s => {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) { const p = s.split('.').map(Number); return p.some(n => n > 255) ? null : [32, p.reduce((a, n) => a << 8n | BigInt(n), 0n)]; }
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return null;
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) { const v = ip(tail[2]); if (!v) return null; s = tail[1] + (v[1] >> 16n).toString(16) + ':' + (v[1] & 0xffffn).toString(16); }
  const half = s.split('::'); if (half.length > 2) return null;
  const [a, b] = half.map(h => h ? h.split(':') : []), n = 8 - a.length - (b?.length ?? 0);
  if (b ? n < 1 : n) return null;
  const all = b ? [...a, ...Array(n).fill('0'), ...b] : a;
  return all.every(g => /^[0-9a-f]{1,4}$/i.test(g)) ? [128, all.reduce((x, g) => x << 16n | BigInt('0x' + g), 0n)] : null;
};
const RANGES = Object.entries(NETS).flatMap(([who, l]) => l.split(' ').map(c => { const [a, n] = c.split('/'), [bits, v] = ip(a), cut = BigInt(bits - n); return { who, bits, cut, net: v >> cut }; }));
export const network = s => { const v = ip(s); return v ? RANGES.find(r => r.bits === v[0] && v[1] >> r.cut === r.net)?.who ?? '' : ''; };
const service = d => { for (let x = d; x.includes('.'); x = x.slice(x.indexOf('.') + 1)) if (SIGNS[x]) return SIGNS[x]; return ''; };

const low = s => s.toLowerCase().replace(/\.$/, '');
const time = s => /^\d{9,10}$/.test(s) ? Number(s) * 1000 : null;
export const readReport = (name, bytes) => {
  const start = String.fromCharCode(...bytes.subarray(0, 400));
  if (/^\s*(Received|From|Return-Path|Delivered-To|MIME-Version|X-)[^\n]*:/im.test(start) && !/^[^\w]*</.test(start)) throw new Error('This is a whole email. Save the attachment from it and add that.');
  if (/^\s*\{/.test(start)) throw new Error('This looks like a TLS report, not a DMARC report.');
  if (!/^(\xef\xbb\xbf|\xff\xfe|\xfe\xff)?[\s\0]*</.test(start)) throw new Error('This isn’t a DMARC report.');
  // Some reporters put an unfinished schema tag before the report.
  const text = decodeXml(bytes), root = tree(/<xs:schema\b/.test(text) && !text.includes('</xs:schema>') ? text.replace(/<xs:schema\b[^>]*>/, '') : text);
  if (root.name !== 'feedback') throw new Error('This XML file isn’t a DMARC report.');
  const m = root.at('report_metadata'), p = root.at('policy_published');
  const r = { file: name, org: m?.text('org_name') || m?.text('email').split('@')[1] || 'Unknown reporter', id: m?.text('report_id') ?? '', begin: time(m?.text('date_range/begin') ?? ''), end: time(m?.text('date_range/end') ?? ''),
    domain: low(p?.text('domain') ?? ''), policy: { p: low(p?.text('p') ?? ''), sp: low(p?.text('sp') ?? ''), pct: p?.text('pct') ?? '', testing: low(p?.text('testing') ?? '') }, errors: m?.all('error').map(e => e.text()).filter(Boolean) ?? [], rows: [], skipped: [] };
  root.all('record').forEach((rec, i) => {
    const row = rec.at('row'), ev = row?.at('policy_evaluated'), ids = rec.at('identifiers') ?? rec.at('identities'), auth = rec.at('auth_results');
    const count = row?.text('count') ?? '', src = row?.text('source_ip') ?? '', dkim = low(ev?.text('dkim') ?? ''), spf = low(ev?.text('spf') ?? '');
    const bad = !/^\d{1,12}$/.test(count) ? `the message count is “${count.slice(0, 20)}”` : !ip(src) ? `the sender’s address is “${src.slice(0, 40)}”` : !/^(pass|fail)$/.test(dkim) && !/^(pass|fail)$/.test(spf) ? 'it doesn’t say whether the messages passed' : '';
    if (bad) { r.skipped.push(`${name}, record ${i + 1}: ${bad}.`); return; }
    const res = k => (auth?.all(k) ?? []).map(a => ({ domain: low(a.text('domain')), result: low(a.text('result')), selector: a.text('selector') }));
    r.rows.push({ ip: src, count: Number(count), dkim: dkim === 'pass', spf: spf === 'pass', pass: dkim === 'pass' || spf === 'pass', action: low(ev.text('disposition')) || 'not stated',
      from: low(ids?.text('header_from') ?? '') || r.domain, reasons: ev.all('reason').map(x => low(x.text('type'))).filter(Boolean), dkimAuth: res('dkim'), spfAuth: res('spf') });
  });
  return r;
};

// Leaves out a second copy of the same report.
export const unique = reports => {
  const seen = new Set(), twice = [];
  const kept = reports.filter(r => { const k = [r.org, r.id, r.domain, r.begin, r.id ? '' : JSON.stringify(r.rows)].join('|'); if (seen.has(k)) { twice.push(r.file); return false; } seen.add(k); return true; });
  return { reports: kept, twice };
};
const proof = r => {
  const ok = [...r.dkimAuth, ...r.spfAuth].filter(a => a.result === 'pass' && a.domain).map(a => a.domain);
  return { domains: [...new Set(ok)], who: ok.map(service).find(Boolean) || network(r.ip) };
};
// Is d the visitor's own domain, or a part of it? Strict matching can fail mail that passed for one of those.
const within = (a, b) => a === b || a.endsWith('.' + b);
const mineOf = (r, domain) => proof(r).domains.filter(d => [domain, r.from].some(o => o && (within(d, o) || within(o, d))));
// Why a set of messages failed. The words are chosen on the page.
const why = (r, domain) => r.reasons.some(x => /^(forwarded|mailing_list|trusted_forwarder)$/.test(x)) ? 'forwarded' : mineOf(r, domain).length ? 'own' : proof(r).domains.length ? 'other' : 'none';

export const summary = (reports, domain) => {
  const mine = reports.filter(r => r.domain === domain), t = { total: 0, passed: 0, failed: 0, actions: {}, reporters: [...new Set(mine.map(r => r.org))], begin: null, end: null, senders: [], policy: null };
  const by = new Map(); let newest = -1;
  for (const r of mine) {
    if (r.begin !== null) t.begin = t.begin === null ? r.begin : Math.min(t.begin, r.begin);
    if (r.end !== null) t.end = t.end === null ? r.end : Math.max(t.end, r.end);
    if ((r.end ?? 0) > newest) { newest = r.end ?? 0; t.policy = r.policy; }
    for (const x of r.rows) {
      t.total += x.count; t[x.pass ? 'passed' : 'failed'] += x.count;
      if (!x.pass) t.actions[x.action] = (t.actions[x.action] ?? 0) + x.count;
      const { who, domains } = proof(x), key = who || x.ip;
      const s = by.get(key) ?? { who, key, ips: new Set(), count: 0, passed: 0, failed: 0, dkim: 0, spf: 0, why: {}, domains: new Set(), own: new Set(), from: new Set() };
      by.set(key, s); s.ips.add(x.ip); s.count += x.count; s.from.add(x.from); if (x.dkim) s.dkim += x.count; if (x.spf) s.spf += x.count;
      if (x.pass) s.passed += x.count; else { s.failed += x.count; const w = why(x, domain); s.why[w] = (s.why[w] ?? 0) + x.count; if (w === 'other') domains.forEach(d => s.domains.add(d)); if (w === 'own') mineOf(x, domain).forEach(d => s.own.add(d)); }
    }
  }
  t.senders = [...by.values()].map(s => ({ ...s, ips: [...s.ips], domains: [...s.domains], own: [...s.own], from: [...s.from], cause: Object.entries(s.why).sort((a, b) => b[1] - a[1])[0]?.[0] ?? '' })).sort((a, b) => b.failed - a.failed || b.count - a.count);
  return t;
};
// Rounds down, so anything short of every message never shows as 100%.
export const percent = (n, total) => total ? `${Math.floor(n * 1000 / total) / 10}%` : '–';
const list = a => a.map(x => `${x.domain}${x.selector ? ` (${x.selector})` : ''}: ${x.result}`).join('; ');
const date = t => t === null ? '' : new Date(t).toISOString().slice(0, 16).replace('T', ' ');
export const csv = reports => toCsv([['Reporter', 'Report ID', 'From (UTC)', 'To (UTC)', 'Domain', 'Sender address', 'Likely service', 'Messages', 'DMARC', 'DKIM for your domain', 'SPF for your domain', 'What the receiver did', 'Reason given', 'From address domain', 'DKIM results', 'SPF results'],
  ...reports.flatMap(r => r.rows.map(x => [r.org, r.id, date(r.begin), date(r.end), r.domain, x.ip, proof(x).who, x.count, x.pass ? 'pass' : 'fail', x.dkim ? 'pass' : 'fail', x.spf ? 'pass' : 'fail', x.action, x.reasons.join('; '), x.from, list(x.dkimAuth), list(x.spfAuth)]))]);
