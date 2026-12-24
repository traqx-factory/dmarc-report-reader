// Run: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import * as dmarc from '../src/dmarc.js';
import { zip, unpack, toCsv, decode } from '../src/files.js';
import { tree } from '../src/xml.js';

const enc = s => new TextEncoder().encode(s), dec = b => new TextDecoder().decode(b);
const sample = n => new Uint8Array(readFileSync(new URL('../samples/' + n, import.meta.url)));
const rec = (ip, n, dk, sp, extra = '', auth = '') => `<record><row><source_ip>${ip}</source_ip><count>${n}</count><policy_evaluated><disposition>none</disposition><dkim>${dk}</dkim><spf>${sp}</spf>${extra}</policy_evaluated></row><identifiers><header_from>a.example</header_from></identifiers><auth_results>${auth}</auth_results></record>`;
const rep = (id, ...r) => dmarc.readReport('r.xml', enc(`<?xml version="1.0"?><feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0"><report_metadata><org_name>O</org_name><report_id>${id}</report_id><date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata><policy_published><domain>A.example</domain><p>none</p></policy_published>${r.join('')}</feedback>`));
test('DMARC: totals, either check is enough, and odd records are listed, not counted', () => {
  const r = rep(1, rec('192.0.2.1', 5, 'pass', 'fail'), rec('192.0.2.1', 2, 'fail', 'pass'), rec('192.0.2.2', 3, 'fail', 'fail'), rec('192.0.2.3', 'lots', 'pass', 'pass'), rec('nonsense', 1, 'pass', 'pass'), rec('192.0.2.4', 1, '', ''));
  const s = dmarc.summary([r], 'a.example'); assert.deepEqual([s.total, s.passed, s.failed], [10, 7, 3]); assert.equal(r.skipped.length, 3); assert.equal(s.senders[0].key, '192.0.2.2');
});
test('DMARC: the same report twice counts once', () => assert.equal(dmarc.unique([rep(1, rec('192.0.2.1', 5, 'pass', 'fail')), rep(1, rec('192.0.2.1', 5, 'pass', 'fail')), rep(2)]).reports.length, 2));
test('DMARC: 99.96% never shows as 100%', () => { assert.equal(dmarc.percent(9996, 10000), '99.9%'); assert.equal(dmarc.percent(5, 5), '100%'); });
test('DMARC: a service is only named from a passed check or its own network', () => {
  const a = r => `<dkim><domain>sendgrid.net</domain><result>${r}</result></dkim>`, who = r => dmarc.summary([rep(1, rec('192.0.2.1', 1, 'fail', 'fail', '', a(r)))], 'a.example').senders[0];
  assert.equal(who('pass').who, 'SendGrid'); assert.equal(who('pass').cause, 'other'); assert.equal(who('fail').who, ''); assert.equal(who('fail').cause, 'none');
  assert.equal(dmarc.network('209.85.220.41'), 'Google'); assert.equal(dmarc.network('2a01:111:f400:7e00::1'), 'Microsoft 365'); assert.equal(dmarc.network('209.86.0.1'), ''); assert.equal(dmarc.ip('1.2.3.256'), null); assert.equal(dmarc.ip('1::2::3'), null); assert.deepEqual(dmarc.ip('::ffff:1.2.3.4'), [128, 0xffff01020304n]);
});
test('DMARC: a check that passed for your own domain is never called someone else’s', () => {
  const a = (d, k = 'dkim') => `<${k}><domain>${d}</domain><result>pass</result></${k}>`, who = x => dmarc.summary([rep(1, rec('192.0.2.1', 1, 'fail', 'fail', '', x))], 'a.example').senders[0];
  for (const x of [a('a.example'), a('A.example.'), a('mail.a.example', 'spf'), a('a.example') + a('sendgrid.net')]) { const s = who(x); assert.equal(s.cause, 'own', x); assert.ok(s.own.every(d => /(^|\.)a\.example$/.test(d))); assert.deepEqual(s.domains, []); }
  const s = who(a('nota.example')); assert.equal(s.cause, 'other'); assert.deepEqual(s.domains, ['nota.example']); assert.deepEqual(s.own, []);
});
test('DMARC: zip, gz, a zip in a zip, and damaged files', async () => {
  for (const n of ['sample-dmarc.zip', 'sample-dmarc.xml.gz']) for (const x of await unpack(n, sample(n))) assert.equal(dmarc.readReport(x.name, x.bytes).domain, 'example.com');
  const inner = await zip([{ name: 'a.xml.gz', data: new Uint8Array(gzipSync('<feedback/>')) }]), got = await unpack('o.zip', await zip([{ name: 'i.zip', data: inner }]));
  assert.equal(dec(got[0].bytes), '<feedback/>');
  assert.match((await unpack('a.gz', new Uint8Array(gzipSync('hello world')).subarray(0, 15)))[0].error, /damaged/);
  const z = await zip([{ name: 'a.txt', data: enc('hello hello hello') }]); z[40] ^= 1; assert.match((await unpack('a.zip', z))[0].error, /damaged/);
});
test('CSV text can’t run as a formula, and amounts stay numbers', () => {
  assert.equal(toCsv([['=1+1', '-5.00', '+++090/1+++', 'a,"b"\nc', '@x']]), '\ufeff\'=1+1,-5.00,\'+++090/1+++,"a,""b""\nc",\'@x\r\n');
});
test('XML: cut-off, mismatched and entity-defining files are refused', () => {
  for (const s of ['<a><b></a>', '<a>', '<a', '', 'x', '<a/><b/>', '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>']) assert.throws(() => tree(s), Error, s);
  assert.equal(tree('<a x="1>2"><![CDATA[<&]]>&amp;&#65;</a>').text(), '<&&A');
});
test('text encodings', () => { assert.equal(decode(Uint8Array.of(0x43, 0x61, 0x66, 0xe9)).text, 'Café'); assert.equal(decode(Uint8Array.of(0xff, 0xfe, 0x41, 0)).text, 'A'); });
