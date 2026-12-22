// S544: Der Link in der Ausgabe von access-mail öffnet genau den Entwurf (draft-links.json), sonst wie bisher den
// Ordner in Gmail. Ohne Netz, alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { call, DOM, draftCalls, google, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { draftMail } from '../src/mail/draft.js';

const APP = 'https://app.example.org/drafts/';
const LINKS = { [`hello@${DOM}`]: APP, [`Mail@${DOM.toUpperCase()}`]: `${APP}mail-`, [`sascha@${DOM}`]: `${APP}sascha-` };
const gmailLink = (box) => `https://mail.google.com/mail/?authuser=${encodeURIComponent(box)}#drafts`;
const schreibe = (dir, inhalt) => fs.writeFileSync(path.join(dir, 'draft-links.json'), typeof inhalt === 'string' ? inhalt : JSON.stringify(inhalt));
const neu = (from) => ['draft', '--from', from, '--to', 'k@kunde.example', '--subject', 'Angebot', '--body', 'Text'];
const mail = { labels: ['INBOX'], thread: 'v7', headers: { From: 'k@kunde.example', Subject: 'Frage', 'Message-ID': '<o@kunde.example>' } };
const ENTWURF = {
  labels: ['DRAFT'], thread: 'alt1', draftId: 'r-1', headers: { To: 'k@kunde.example', Subject: 'Angebot' },
  raw: Buffer.from('To: k@kunde.example\r\nSubject: Angebot\r\n\r\nAlt\r\n').toString('base64url'),
};

test('S544: je Postfach der Link auf genau diesen Entwurf, Groß- und Kleinschreibung egal; anderes Postfach wie bisher Gmail', async (t) => {
  const { env, dir } = setup(t);
  schreibe(dir, { _doc: 'Beispiel', ...LINKS });
  const f = google(); // eins für alle: Der Token je Postfach bleibt im Zwischenspeicher
  for (const [from, start] of [
    ['hello', APP], [`Hello@${DOM.toUpperCase()}`, APP], ['mail', `${APP}mail-`], [`MAIL@${DOM}`, `${APP}mail-`],
    ['sascha', `${APP}sascha-`], [`Sascha@${DOM}`, `${APP}sascha-`], ['warehouse', null],
  ]) {
    const r = await call(runMail, neu(from), { fetchImpl: f, env });
    assert.equal(r.code, 0, r.err);
    assert.match(r.json.verlauf, /^t-neu-/);
    assert.equal(r.json.link, start ? start + r.json.verlauf : gmailLink(`warehouse@${DOM}`), from);
  }
});

test('S544: Antwort → Verlauf der Ausgangsmail; Ersetzen → Verlauf des neuen Entwurfs, auch wenn Gmail ihn wechselt', async (t) => {
  const { env, dir } = setup(t);
  schreibe(dir, LINKS);
  const antwort = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'aa11', '--body', 'Danke'], { fetchImpl: google({ mails: { aa11: mail } }), env });
  assert.equal(antwort.json.link, `${APP}mail-v7`, antwort.err);
  for (const [box, start, keepThread, verlauf] of [['sascha', `${APP}sascha-`, true, 'alt1'], ['hello', APP, false, 't-neu-alt1n']]) {
    const r = await call(runMail, [...neu(box), '--replace', 'alt1'], { fetchImpl: google({ keepThread, mails: { alt1: ENTWURF } }), env });
    assert.equal(r.code, 0, r.err);
    assert.equal(r.json.verlauf, verlauf);
    assert.equal(r.json.link, start + verlauf);
  }
});

test('S544: ohne draft-links.json bleibt der Gmail-Link; Bibliothek ohne draftLinks ebenso', async (t) => {
  const { env, dir } = setup(t);
  const f = google();
  const r = await call(runMail, neu('hello'), { fetchImpl: f, env });
  assert.equal(r.json.link, gmailLink(`hello@${DOM}`));
  const o = { keyFile: path.join(dir, 'sa-mail-test.json'), to: 'k@kunde.example', subject: 's', text: 'x' };
  assert.equal((await draftMail({ ...o, mailbox: `hello@${DOM}`, fetchImpl: f })).link, gmailLink(`hello@${DOM}`));
  const mit = await draftMail({ ...o, mailbox: `hello@${DOM}`, draftLinks: { [`hello@${DOM}`]: APP }, fetchImpl: f });
  assert.equal(mit.link, APP + mit.verlauf);
  // Review S544: nach dem Anlegen wirft nichts mehr, der Entwurf liegt da schon
  const leer = await draftMail({ ...o, mailbox: `hello@${DOM}`, draftLinks: null, fetchImpl: f });
  assert.equal(leer.link, gmailLink(`hello@${DOM}`));
});

test('S544: Host in draft-links.json darf groß geschrieben sein', async (t) => {
  const { env, dir } = setup(t);
  schreibe(dir, { [`hello@${DOM}`]: 'https://App.Example.org/drafts/' });
  const r = await call(runMail, neu('hello'), { fetchImpl: google(), env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.link, `https://App.Example.org/drafts/${r.json.verlauf}`);
});

test('S544: nennt Gmail keinen Verlauf, zeigt der Link den Ordner statt ins Leere', async (t) => {
  const { env, dir } = setup(t);
  schreibe(dir, LINKS);
  const f = google();
  const ohne = async (url, init) => {
    const r = await f(url, init);
    if (init?.method !== 'POST' || !String(url).includes('/drafts')) return r;
    const j = await r.json();
    delete j.message.threadId;
    return { ...r, json: async () => j };
  };
  const r = await call(runMail, neu('mail'), { fetchImpl: ohne, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.link, gmailLink(`mail@${DOM}`));
});

test('S544: kaputte draft-links.json → Exit 1 vor jedem Netzzugriff, Meldung ohne Dateiinhalt', async (t) => {
  const { env, dir } = setup(t);
  const box = `hello@${DOM}`;
  for (const kaputt of ['{', '[]', 'null', { hello: APP }, { [box]: 'http://app.example.org/drafts/' }, { [box]: 7 }, { [box]: 'https://app.example.org/drafts' },
    { [box]: 'https://app.example.org/x#drafts/' }, { [box]: 'https://app.example.org/?q=/' }, { [box]: 'https://u:geheim@app.example.org/' },
    { [box]: 'https://app.example.org/a b/' }, { [box]: APP, [box.toUpperCase()]: APP }]) {
    schreibe(dir, kaputt);
    const f = google();
    const r = await call(runMail, neu('hello'), { fetchImpl: f, env });
    assert.equal(r.code, 1, JSON.stringify(kaputt));
    assert.match(r.err, /draft-links\.json/);
    assert.doesNotMatch(r.err, /geheim/);
    assert.equal(f.log.length, 0);
    assert.equal(draftCalls(f).length, 0);
  }
});
