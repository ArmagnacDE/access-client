// Bisheriger Verlauf unter Antwort-Entwürfen (S578, Sascha 27.12.2026: „stelle sicher dass alle entwürfe den vollen
// antwortverlauf unten haben“). Ohne Netz, alle Mails erfunden (test/helpers/history-cases.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { call, draftCalls, google, rawOf, setup } from './helpers/google-mail-fake.mjs';
import { BOX, CASES, ERIKA, lastId, SHOP, SPED, stored, thread } from './helpers/history-cases.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { draftMail } from '../src/mail/draft.js';
import { buildThreadQuote } from '../src/mail/history.js';

const EXPECTED = JSON.parse(fs.readFileSync(new URL('./fixtures/support-history.json', import.meta.url), 'utf8'));
const bodyOf = (raw) => Buffer.from(raw.split('\r\n\r\n').slice(1).join('\r\n\r\n').replace(/\r\n/g, ''), 'base64').toString('utf8');
const count = (s, w) => s.split(w).length - 1;
/** HTML-Entwurf als sichtbarer Text, zum Zählen. */
const shown = (h) => h.replace(/<br>|<\/(div|p|blockquote)>/g, '\n').replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
const draft = async (t, mails, args, f = google({ mails })) => {
  const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', lastId(mails), ...args], { fetchImpl: f, env: setup(t).env });
  assert.equal(r.code, 0, r.err);
  return { f, r, body: bodyOf(rawOf(draftCalls(f).at(-1))) };
};
const OWN = { text: ['--body', 'Meine Antwort\nNina'], html: ['--html', '--body', '<p>Meine Antwort</p><p>Nina</p>'] };

for (const [name, c] of Object.entries(CASES)) {
  for (const kind of ['text', 'html']) {
    test(`1, 2 und 4, ${name}, ${kind === 'html' ? 'HTML' : 'Klartext'}: jede Nachricht einmal, Fremdes nie, Aufbau der Support-App`, async (t) => {
      const mails = thread(...c.mails);
      const { r, body } = await draft(t, mails, [...(c.args ?? []), ...OWN[kind]]);
      const text = kind === 'html' ? shown(body) : body;
      for (const w of c.has) assert.equal(count(text, w), 1, `${w}\n${text.slice(0, 3000)}`);
      for (const w of c.not ?? []) assert.ok(!text.includes(w), `${w}\n${text.slice(0, 3000)}`);
      assert.ok(text.trimStart().startsWith('Meine Antwort'), 'eigener Text oben');
      const at = c.has.filter((w) => /^(EINS|ZWEI|DREI)$/.test(w)).map((w) => text.indexOf(w));
      assert.deepEqual(at, [...at].sort((a, b) => b - a), 'neueste zuerst');
      assert.equal(r.json.zitat, true);
      if (c.single) return assert.match(body, /(^|>)On (?:Tue|Shop|Erika)?.* wrote:/m);
      if (c.own) return undefined;
      const [before, after] = kind === 'html' ? ['<p>Meine Antwort</p><p>Nina</p><br><br>', ''] : ['Meine Antwort\nNina\n\n', '\n'];
      assert.ok(body.startsWith(before) && body.endsWith(after));
      assert.equal(stored(body.slice(before.length, body.length - after.length)), EXPECTED.cases[name][kind]);
    });
  }
}

const three = () => thread(...CASES['drei Nachrichten, die sich gegenseitig zitieren'].mails);
test('1: Kopf je Nachricht mit Absender und Datum, neueste zuerst', async (t) => {
  const { body } = await draft(t, three(), OWN.text);
  assert.deepEqual(body.split('\n').filter((l) => / schrieb .*:$/.test(l)), [
    'Am 24.11.2026 um 12:00 Uhr schrieb Erika Beispiel <erika@kunde.example>:',
    `> Am 24.11.2026 um 11:00 Uhr schrieb Shop Beispiel <${BOX}>:`,
    '> Am 24.11.2026 um 10:00 Uhr schrieb Erika Beispiel <erika@kunde.example>:',
  ]);
});

test('2: ausdrückliches --to an jemanden, der nichts kennt: kein Verlauf, Entwurf entsteht, Grund in der Ausgabe; auch bei nur einer Mail', async (t) => {
  for (const mails of [three(), thread({ text: 'EINS geheim' })]) {
    for (const own of Object.values(OWN)) {
      const { r, body } = await draft(t, mails, ['--to', 'fremd@woanders.example', ...own]);
      assert.doesNotMatch(body, /EINS|ZWEI|DREI|erika|gmail_quote/);
      assert.equal(r.json.zitat, false);
      assert.match(r.json.zitatGrund, /Empfänger nicht beteiligt/);
    }
  }
});

test('2: fehlende Nachrichten nennt die Ausgabe (zitatHinweis), der Entwurf nicht; vollständig: kein Hinweis', async (t) => {
  const a = await draft(t, thread(...CASES['Spedition: Entwurf an die Kundin'].mails), OWN.text);
  assert.match(a.r.json.zitatHinweis, /^2 Nachrichten fehlen: /);
  assert.doesNotMatch(a.body, /fehl(t|en)/);
  assert.equal((await draft(t, three(), OWN.text)).r.json.zitatHinweis, undefined);
});

test('2: Gmails dekodierter Name mit Komma zählt als beteiligt; eine zweite Adresse im Namen nie', () => {
  const m = (from) => Object.entries(thread({ from, text: 'EINS' }, { from, text: 'ZWEI' })).map(([id, x]) => ({ id, labelIds: x.labels, payload: { ...x.body, headers: Object.entries(x.headers).map(([name, value]) => ({ name, value })) } }));
  const quote = (from, to) => buildThreadQuote(m(from), { mailbox: BOX, recipients: [to], own: { text: 'x' } }).quote;
  assert.match(quote('Müller, Jörg <jm@kunde.example>', 'JM@kunde.example').text, /EINS/);
  assert.equal(quote('Jörg jm@kunde.example <boese@x.example>', 'jm@kunde.example'), null);
  assert.equal(quote('Müller, jm@kunde.example <boese@x.example>, Rest', 'jm@kunde.example'), null);
  assert.equal(quote('"jm@kunde.example" <boese@x.example>', 'jm@kunde.example'), null);
});

test('2: Eine Grußformel oder ein Satz, den die Kundin auch direkt bekam, löst nichts aus (kein Block fällt zu Unrecht weg)', async (t) => {
  const sig = 'Viele Grüße aus dem Lager\nNina Beispiel\nShop Beispiel GmbH, Musterweg 1, 12345 Musterstadt';
  const mails = thread({ text: 'EINS: Wo ist mein Paket?' }, { from: SHOP, to: SPED, text: `INTERN: Bitte prüfen.\n\n${sig}` }, { from: SHOP, to: ERIKA, text: `ZWEI: Kommt.\n\n${sig}` },
    { text: `DREI: Danke!\n\nAm 24.11.2026 um 12:00 Uhr schrieb ${SHOP}:\n> ZWEI: Kommt bald.\n> ${sig.replaceAll('\n', '\n> ')}` });
  const { body } = await draft(t, mails, OWN.text);
  for (const w of ['EINS', 'DREI']) assert.equal(count(body, w), 1, w);
  assert.doesNotMatch(body, /INTERN/);
});

test('2: Verlauf mit gesperrter Sicherheitsmail: Exit 1, nichts angelegt', async (t) => {
  const mails = three();
  mails.n1.labels = ['Label_S'];
  const f = google({ mails });
  const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'n3', ...OWN.text], { fetchImpl: f, env: setup(t).env });
  assert.equal(r.code, 1);
  assert.equal(draftCalls(f).length, 0);
});

test('4: Klartext bleibt unter der Lesegrenze der App, auch mit vielen kurzen Zeilen und Umlauten; HTML ebenso', async (t) => {
  const mails = thread({ text: 'EINS' }, { text: `DREI\n${'ä\n'.repeat(49_000)}` });
  const a = await draft(t, mails, OWN.text);
  assert.ok(Buffer.byteLength(a.body) < 200_000, String(Buffer.byteLength(a.body)));
  assert.match(a.body, /fehlt/);
  const b = await draft(t, thread({ text: 'EINS' }, { text: `DREI ${'"'.repeat(99_000)}` }), ['--html', '--body', `<p>${'x'.repeat(1_000_000)}</p>`]);
  assert.ok(Buffer.byteLength(b.body) < 1_450_000, String(Buffer.byteLength(b.body)));
});

test('5 und Nina: --replace auf einen Entwurf mit Zitat ergibt den Verlauf genau einmal, ein PUT, Gegenprobe ok, auch mit Anhang und mehrfach', async (t) => {
  for (const own of Object.values(OWN)) {
    const f = google({ mails: three() });
    const { env, ablage } = setup(t);
    const file = path.join(ablage, 'neu.pdf');
    fs.writeFileSync(file, '%PDF-1.4');
    let id = null;
    const sizes = new Set();
    for (let i = 0; i < 3; i += 1) {
      const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'n3', ...own, '--attach', file, ...(id ? ['--replace', id] : [])], { fetchImpl: f, env });
      assert.equal(r.code, 0, r.err);
      if (id) assert.equal(r.json.gegenprobe.ok, true);
      id = r.json.nachrichtId;
      const raw = rawOf(draftCalls(f).at(-1));
      const text = Buffer.from(/base64\r\n\r\n([\s\S]*?)\r\n--/.exec(raw)[1].replace(/\r\n/g, ''), 'base64').toString('utf8');
      for (const w of ['EINS', 'ZWEI', 'DREI', 'Meine Antwort']) assert.equal(count(text, w), 1, w);
      assert.match(raw, /filename="neu\.pdf"/);
      sizes.add(text.length);
    }
    assert.equal(sizes.size, 1, 'wächst nicht');
    assert.deepEqual(draftCalls(f).map((c) => c.method), ['POST', 'PUT', 'PUT']);
  }
});

test('5: --no-quote: kein Verlauf, nichts mit format=full gelesen', async (t) => {
  const { f, r, body } = await draft(t, three(), [...OWN.text, '--no-quote']);
  assert.equal(body, 'Meine Antwort\nNina');
  assert.equal(r.json.zitat, false);
  assert.ok(!f.log.some((c) => c.q.format === 'full'));
});

test('5: Verlauf nicht lesbar oder unvollständig: Exit 1, nichts geschrieben; nur der Bau scheitert: Entwurf ohne Zitat mit Grund', async (t) => {
  for (const broken of [{ ok: false, status: 500, json: async () => ({}) }, { ok: true, status: 200, json: async () => ({ id: 't-1', messages: [{ id: 'n3', labelIds: [] }] }) }]) {
    const base = google({ mails: three() });
    const f = Object.assign(async (url, init) => (/threads\/t-1\?.*format=full/.test(String(url)) ? broken : base(url, init)), { log: base.log });
    const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'n3', ...OWN.text], { fetchImpl: f, env: setup(t).env });
    assert.equal(r.code, 1);
    assert.equal(draftCalls(f).length, 0);
  }
  const f = google({ mails: three() });
  const r = await draftMail({ keyFile: path.join(setup(t).dir, 'sa-mail-test.json'), mailbox: BOX, text: 'Danke', replyTo: 'n3', fetchImpl: f, quoteBuilder: () => { throw new Error('kaputt'); } });
  assert.deepEqual([r.zitat, /kaputt/.test(r.zitatGrund), bodyOf(rawOf(draftCalls(f)[0]))], [false, true, 'Danke']);
});

test('7: README nennt das neue Verhalten, zitatHinweis und den Hinweis für Aufrufer der Bibliothek', () => {
  const readme = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.match(readme, /Bisheriger Verlauf unter der Antwort/);
  assert.match(readme, /zitatHinweis/);
  assert.match(readme, /\*\*Update[^\n]*Verlauf[\s\S]{0,900}mail_draft/);
});
