// Vertrag mit der Support-App (S578): Sie vergleicht das Zitat jedes Entwurfs mit dem Gespräch und warnt bei jeder Abweichung.
// Läuft nur mit SUPPORT_APP_DIR, einem Ordner mit ihrem Code (lib/, node_modules mit access-client und entities); die CI hat ihn
// nicht und prüft gegen die gespeicherten Ergebnisse. Mit SUPPORT_APP_WRITE=1 schreibt er sie neu (test/fixtures/support-history.json).
// Aufruf: README, „Vertrag mit der Support-App“. Ohne Netz, alle Mails erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { call, draftCalls, google, READONLY, setup } from './helpers/google-mail-fake.mjs';
import { BOX, CASES, lastId, stored, thread } from './helpers/history-cases.mjs';
import { configureGmailGuard, gmailGet } from '../src/gmail.js';
import { run as runMail } from '../src/mail/cli.js';
import { buildThreadQuote } from '../src/mail/history.js';
import { mailToken } from '../src/mail/existing-draft.js';

const DIR = process.env.SUPPORT_APP_DIR;
const FIXTURE = new URL('./fixtures/support-history.json', import.meta.url);
const opts = { skip: DIR ? false : 'SUPPORT_APP_DIR fehlt' };
const app = async (f) => import(pathToFileURL(path.join(DIR, 'lib', f)).href);
const guard = () => configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });
/** Verlauf roh lesen (format full), wie ihn die App von Gmail bekommt. */
const readRaw = async (f, dir) => (await gmailGet({ token: await mailToken(path.join(dir, 'sa-mail-test.json'), BOX, READONLY, f), mailbox: BOX, path: 'threads/t-1', params: { format: 'full' }, fetchImpl: f })).messages;
/** Dieser Verlauf durch das Einlesen der App. */
async function inApp(messages) {
  const { createMailbox } = await app('mailbox.mjs');
  const box = createMailbox({ keyFile: '/x.json', mailbox: BOX, fetchImpl: async () => { throw new Error('Netz'); }, tokenFn: async () => 'x', gmailGetImpl: async () => ({ id: 't-1', messages }) });
  return box.getThread('t-1');
}

test('Zitatregeln: derselbe Code wie in der App', opts, () => {
  const bare = (s) => s.split('\n').filter((l) => l.trim() && !/^\s*(\/\/|\/\*\*|\*)/.test(l)).map((l) => l.replace(/ \/\/ .*$/, '')).join('\n');
  assert.equal(bare(fs.readFileSync(new URL('../src/mail/support-quotes.js', import.meta.url), 'utf8')), bare(fs.readFileSync(path.join(DIR, 'lib/quotes.mjs'), 'utf8')));
});

const written = {};
for (const [name, c] of Object.entries(CASES)) {
  test(`3, ${name}: Verlauf wie von der App gebaut; die App erkennt ihn in Klartext und HTML als unverändert, auch nach --replace`, opts, async (t) => {
    guard();
    const { buildHistory } = await app('history-quote.mjs');
    for (const kind of ['text', 'html']) {
      const { env, dir } = setup(t);
      const mails = thread(...c.mails);
      const f = google({ mails });
      const recipients = c.args?.filter((x) => x.includes('@'));
      const own = kind === 'html' ? ['--html', '--body', '<p>Meine <b>Antwort</b></p><p>Nina</p>'] : ['--body', 'Meine Antwort\n\nNina'];
      const argv = ['draft', '--from', 'hello', '--reply-to', lastId(mails), ...(c.args ?? []), ...own];
      let id = null;
      for (let i = 0; i < 2; i += 1) {
        const r = await call(runMail, [...argv, ...(id ? ['--replace', id] : [])], { fetchImpl: f, env });
        assert.equal(r.code, 0, r.err);
        id = r.json.nachrichtId;
        const messages = await readRaw(f, dir);
        const seen = await inApp(messages);
        const d = seen.openDrafts.find((x) => x.messageId === id);
        assert.deepEqual([d.quoteEdited, d.incomplete], [undefined, undefined]);
        assert.equal(d.text.trim(), 'Meine Antwort\n\nNina', 'ins Antwortfeld kommt nur der eigene Text');
        if (c.single) continue;
        const to = recipients ?? r.json.an.map((a) => /<([^>]+)>/.exec(a)?.[1] ?? a);
        const theirs = buildHistory({ ...seen, reply: { ...seen.reply, toAddrs: to } });
        const { quote } = buildThreadQuote(messages, { mailbox: BOX, recipients: to, own: { [kind]: '' } });
        if (!c.own) assert.equal(quote[kind], theirs[kind]);
        (written[name] ??= {})[kind] = stored(theirs[kind]);
      }
      assert.deepEqual(draftCalls(f).map((x) => x.method), ['POST', 'PUT']);
    }
  });
}

test('3: von Hand verschachtelter Verlauf (Einmalskript 27.12.2026) warnt; mit --replace und dem eigenen Verlauf nicht mehr', opts, async (t) => {
  guard();
  const { env, dir } = setup(t);
  const f = google({ mails: thread(...CASES['unsere Antwort zitiert die Kundenmail nicht'].mails) });
  const block = (head, body) => `<div class="gmail_quote"><div dir="ltr" class="gmail_attr">${head}<br></div><blockquote class="gmail_quote" style="margin:0 0 0 .8ex">${body}</blockquote></div>`;
  const nested = `<p>Hallo</p><br><br>${block(`On Tue, 24 Nov 2026 11:00:00 +0100 Shop Beispiel &lt;${BOX}&gt; wrote:`, `<p>ZWEI: Es ist unterwegs.</p><p>Nina</p><br>${block('On Tue, 24 Nov 2026 10:00:00 +0100 Erika Beispiel &lt;erika@kunde.example&gt; wrote:', 'EINS: Wann kommt mein Paket mit den drei Flaschen?<br><br>Gruß Erika')}`)}`;
  const argv = ['draft', '--from', 'hello', '--reply-to', 'n2', '--html'];
  const a = await call(runMail, [...argv, '--no-quote', '--body', nested], { fetchImpl: f, env });
  assert.equal(a.code, 0, a.err);
  assert.equal((await inApp(await readRaw(f, dir))).openDrafts[0].quoteEdited, true);
  const b = await call(runMail, [...argv, '--body', '<p>Hallo</p>', '--replace', a.json.nachrichtId], { fetchImpl: f, env });
  assert.equal(b.code, 0, b.err);
  assert.equal((await inApp(await readRaw(f, dir))).openDrafts[0].quoteEdited, undefined);
});

test('gespeicherte Ergebnisse der App sind aktuell', opts, () => {
  const now = `${JSON.stringify({ _doc: 'Von der Support-App gebaute Verläufe, geschrieben von test/support-app-contract.test.mjs', cases: written }, null, 1)}\n`;
  if (process.env.SUPPORT_APP_WRITE === '1') fs.writeFileSync(FIXTURE, now);
  assert.equal(fs.readFileSync(FIXTURE, 'utf8'), now);
});
