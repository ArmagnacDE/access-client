// Bisheriger Verlauf unter Antwort-Entwürfen (S578, Sascha 27.12.2026: „stelle sicher dass alle entwürfe den vollen
// antwortverlauf unten haben“). Ohne Netz, alle Mails erfunden (test/helpers/history-cases.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { call, draftCalls, google, rawOf, setup } from './helpers/google-mail-fake.mjs';
import { BOX, CASES, DREI, ERIKA, lastId, SHOP, SPED, stored, thread, ZWEI } from './helpers/history-cases.mjs';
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
    { text: `DREI: Danke!\n\nAm 24.11.2026 um 12:00 Uhr schrieb ${SHOP}:\n> ZWEI: Kommt.\n> ${sig.split('\n').slice(1).join('\n> ')}` });
  const { body } = await draft(t, mails, OWN.text);
  for (const w of ['EINS', 'DREI']) assert.equal(count(body, w), 1, w);
  assert.doesNotMatch(body, /INTERN/);
});

// ---------- Codex S578: je Blocker ein Fall, der gegen 66464d4 rot lief ----------
const PRICE = 'Unser Einkaufspreis liegt bei genau siebzig Euro.';
const INTERNAL = { from: SHOP, to: SPED, text: PRICE };
const cited = (text) => ({ from: SHOP, to: ERIKA, text: `ZWEI: Siehe unten.\n\nWeiter im Text\n${text.split('\n').map((l) => `> ${l}`).join('\n')}\n\nGruß` });
const never = async (t, mails, words, args = ['--to', 'erika@kunde.example']) => {
  for (const own of Object.values(OWN)) {
    const { body } = await draft(t, mails, [...args, ...own]);
    for (const w of words) assert.ok(!body.includes(w), `${w}\n${body}`);
    assert.equal(count(body, 'DREI'), 1);
  }
};
test('Codex B1: zwei Adressen ohne Komma machen niemanden zum Beteiligten', (t) => never(t, thread({ ...INTERNAL, to: 'Spedition <erika@kunde.example> <dispo@spedition.example>' }, { text: DREI }), ['Einkaufspreis']));
test('Codex B2: auch ein kurzes Zitat einer internen Mail kommt nicht mit, auch ein einzelnes Wort oder nur ein Link', async (t) => {
  for (const [full, quoted] of [['EK 37 Euro pro Kiste. Nur für interne Kalkulation.', 'EK 37 Euro pro Kiste.'], ['Geheimwort', 'Geheimwort'], ['Siehe https://intern.example/kalkulation', 'https://intern.example/kalkulation']]) {
    await never(t, thread({ ...INTERNAL, text: full }, cited(quoted), { text: DREI }), ['EK 37', 'Geheimwort', 'intern.example']);
  }
});
test('Codex B3: Text nur im HTML-Teil einer internen Mail, wortgleich weitergeleitet', (t) => never(t, thread({ ...INTERNAL, text: 'Bitte klären.', html: `<p>Bitte klären.</p><table><tr><td>${PRICE}</td></tr></table>` },
  { from: SHOP, to: ERIKA, text: `Anbei.\n\n---------- Forwarded message ---------\nVon: ${SHOP}\nTo: ${SPED}\n\n${PRICE}` }, { text: DREI }), ['Einkaufspreis', 'dispo@']));
test('Codex B4: Text eines verworfenen oder noch liegenden Entwurfs kommt nicht über ein Zitat herein', async (t) => {
  await never(t, thread({ ...INTERNAL, to: ERIKA, labels: ['DRAFT', 'TRASH'] }, cited(PRICE), { text: DREI }), ['Einkaufspreis']);
});
test('Codex B5: fehlt der Inhalt eines Textteils in der Antwort, ist das ein Lesefehler: Exit 1, nichts geschrieben; als Verweis (attachmentId) nicht, und sein Zitat bleibt draußen', async (t) => {
  const broken = { mimeType: 'text/plain', filename: '', headers: [], body: { size: 60 } };
  const f = google({ mails: thread({ ...INTERNAL, body: broken }, cited(PRICE), { text: DREI }) });
  const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'n3', ...OWN.text], { fetchImpl: f, env: setup(t).env });
  assert.deepEqual([r.code, draftCalls(f).length], [1, 0]);
  assert.match(r.err, /Verlauf: Antwort unvollständig/);
  await never(t, thread({ ...INTERNAL, body: { ...broken, body: { size: 60, attachmentId: 'a9' } } }, cited(PRICE), { text: DREI }), ['Einkaufspreis']);
});
test('Codex B7: Neben sehr langem eigenem Text bleibt der Entwurf unter der Lesegrenze der App, notfalls ohne Verlauf und mit Grund', async (t) => {
  const mails = thread({ text: 'EINS' }, { text: `DREI ${'x'.repeat(3000)}` });
  const { r, body } = await draft(t, mails, ['--body', 'y'.repeat(199_000)]);
  assert.ok(body.length < 200_000);
  assert.deepEqual([r.json.zitat, /kein Platz/.test(r.json.zitatGrund)], [false, true]);
  const near = await draft(t, mails, ['--body', 'y'.repeat(197_500)]);
  assert.ok(near.body.length < 200_000);
  assert.match(near.body, /Rest dieser Nachricht fehlt/);
});
// Reviewer S578 (gegen c28ff10 rot): Liegt eine interne Mail im Verlauf, fällt trotzdem keine Kundenmail mit normalem Zitat weg
const DATE = 'Am Di., 24. Nov. 2026 um 12:00 Uhr schrieb';
const SHIPPED = 'ZWEI: Hallo Erika,\ndein Paket ist unterwegs.\nViele Grüße\nNina';
const link = 'https://track.example/paket?id=123&lang=de';
for (const [name, ours, reply] of [
  ['BL1 deutscher Gmail-Kopf mit Wochentag, Zitat gekürzt', { text: SHIPPED }, `DREI: Danke!\n\n${DATE} ${SHOP}:\n> dein Paket ist unterwegs.\n> Nina`],
  ['BL1 Kopf vor der Adresse umgebrochen', { text: SHIPPED }, `DREI: Danke!\n\n${DATE} Mein Lieblingsladen\n<${BOX}>:\n\n> dein Paket ist unterwegs.\n> Nina`],
  ['H3 englischer und italienischer Kopf', { text: SHIPPED }, `DREI: Danke!\n\nIl giorno mar 24 nov 2026 alle ore 12:00 ${SHOP} ha scritto:\n> dein Paket ist unterwegs.\n>\n> On Tue, Nov 24, 2026 at 12:00 PM EST ${SHOP} wrote:\n> > Nina`],
  ['BL2 Link nur im HTML unserer Mail', { html: `<p>ZWEI: Hallo Erika,</p><p>hier die <a href="${link.replace('&', '&amp;')}">Sendungsverfolgung</a>.</p><p>Nina</p>` }, `DREI: Danke!\n\n${DATE} ${SHOP}:\n> hier die Sendungsverfolgung <${link}>.\n> Nina`],
  ['H1 Antworten zwischen den Zitatzeilen', { text: SHIPPED }, `${DATE} ${SHOP}:\n> dein Paket ist unterwegs.\n\nDREI: Super, wann genau?\n\n> Nina\n\nBis bald`],
  ['H2 Outlook-Kopf mit Namen aus dem Adressbuch', { text: SHIPPED }, `DREI: Danke!\n\nVon: Mein Lieblingsladen <${BOX}>\nGesendet: Dienstag, 24. November 2026 12:00\nAn: Erika Privat <erika@kunde.example>\nBetreff: Re: Frage zur Lieferung\n\ndein Paket ist unterwegs.`],
]) {
  test(`Reviewer ${name}: die Kundenmail bleibt, Internes nicht`, async (t) => {
    const mails = thread({ text: 'EINS: Wo ist mein Paket?' }, INTERNAL, { from: SHOP, to: ERIKA, ...ours }, { text: reply });
    for (const own of Object.values(OWN)) {
      const { r, body } = await draft(t, mails, own);
      for (const w of ['EINS', 'ZWEI', 'DREI']) assert.equal(count(body, w), 1, `${w}\n${body}`);
      assert.doesNotMatch(body, /Einkaufspreis/);
      assert.match(r.json.zitatHinweis, /^1 Nachricht fehlt: /);
    }
  });
}
test('Reviewer, Gegenproben: fremder Name, Betreff, Link oder unmarkierter Text im Zitat hält die Mail weiter draußen', async (t) => {
  for (const reply of [`${DATE} ${SPED}:\n> dein Paket ist unterwegs.\n> Nina`, `${DATE} Spedition Muster\n<dispo@spedition.example>:\n> dein Paket ist unterwegs.\n> Nina`, `Von: ${SHOP}\nGesendet: Dienstag, 24. November 2026 12:00\nBetreff: Einkaufspreis siebzig <${BOX}>\n\ndein Paket ist unterwegs.\nNina`,
    `> Nina <https://intern.example/kalkulation>`, `${DATE} ${SHOP}:\n${PRICE}\n> Nina`]) {
    const mails = thread(INTERNAL, { from: SHOP, to: ERIKA, text: SHIPPED }, { from: SHOP, to: ERIKA, text: `VIER: siehe unten\n\n${reply}` }, { text: DREI });
    const { body } = await draft(t, mails, OWN.text);
    assert.doesNotMatch(body, /VIER|Einkaufspreis|dispo|intern\.example/, reply);
    assert.match(body, /DREI/);
  }
});
test('Reviewer H5: Fehlt ausgerechnet die beantwortete Mail, sagt der Hinweis das', async (t) => {
  const mails = thread({ text: 'EINS' }, INTERNAL, { text: `DREI: Danke\n\n> ${PRICE}` });
  const { r, body } = await draft(t, mails, OWN.text);
  assert.doesNotMatch(body, /DREI/);
  assert.match(r.json.zitatHinweis, /^ACHTUNG: Die beantwortete Mail fehlt im Verlauf/);
});
test('1: Zitat aus einem anderen Gespräch bleibt, wenn es vor der ersten internen Mail stand; auch wenn die Kundin es später wieder zitiert', async (t) => {
  const shopMail = `Am 20.11.2026 um 08:00 Uhr schrieb ${SHOP}:\n> BESTÄTIGUNG: Danke für Deine Bestellung 4711.`;
  const mails = thread({ text: `EINS: Frage dazu.\n\n${shopMail}` }, INTERNAL, { from: SHOP, to: ERIKA, text: ZWEI }, { text: `${DREI}\n\n> BESTÄTIGUNG: Danke für Deine Bestellung 4711.\nDas meine ich.` });
  const { body } = await draft(t, mails, OWN.text);
  for (const w of ['EINS', 'ZWEI', 'DREI', 'Das meine ich']) assert.equal(count(body, w), 1, w);
  assert.equal(count(body, 'BESTÄTIGUNG'), 2);
});
test('1: --replace lässt nichts anders wegfallen als das Anlegen (der alte Entwurf trägt dasselbe Zitat)', async (t) => {
  const full = thread({ text: 'EINS: Frage.\n\n> Meine Antwort\n> Nina\nanderen Gespräch' }, { from: SHOP, to: ERIKA, text: ZWEI }, { text: DREI });
  const part1 = thread({ text: 'EINS: Frage.\n\n> Meine Antwort\n> Zeile aus einem anderen Gespräch\n> Nina\nMehr dazu.' }, { from: SHOP, to: ERIKA, text: ZWEI }, { text: DREI });
  for (const own of Object.values(OWN)) for (const mails of [part1, full]) {
    const f = google({ mails });
    const a = await draft(t, mails, own, f);
    const b = await draft(t, mails, [...own, '--replace', a.r.json.nachrichtId], f);
    assert.equal(b.body, a.body);
    assert.equal(count(b.body, 'anderen Gespräch'), 1);
  }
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
