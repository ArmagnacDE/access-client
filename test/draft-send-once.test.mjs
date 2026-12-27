// S566 „Entwurf nie doppelt absenden“: fetch folgt 307/308 und wiederholt bei 421 von selbst, mit dem ganzen Entwurf. Hier
// läuft der echte Standard-Transport (kein fetchImpl) gegen einen lokalen Server; umgelenkt ist nur das Ziel der Verbindung.
// Ohne Netz, alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { call, DOM, google, SA_KEY, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { configureGmailGuard, createCheckedDraft, deleteCheckedDraft, gmailPost, updateCheckedDraft } from '../src/gmail.js';
import { getDelegatedToken } from '../src/google-auth.js';
import { createMailService, validateServiceConfig } from '../src/mail-service/server.js';

configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });

const BOX = `hello@${DOM}`;
const NEU = ['draft', '--from', 'hello', '--to', 'kunde@example.com', '--subject', 'Grüße', '--body', 'Schöne Grüße'];
const b64 = (s) => Buffer.from(s).toString('base64url');
const ALT = b64('To: Kunde <k@kunde.example>\r\nSubject: Re: Frage\r\n\r\nAlter Text\r\n');
const mails = () => ({
  m1: { labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', To: BOX, Subject: 'Frage', 'Message-ID': '<m1@x>' }, body: { mimeType: 'text/plain', body: { data: b64('Hallo') } }, thread: 't-1' },
  alt1: { labels: ['DRAFT'], headers: { From: BOX, To: 'Kunde <k@kunde.example>', Subject: 'Re: Frage' }, body: { mimeType: 'text/plain', body: { data: b64('Alter Text') } }, thread: 't-1', draftId: 'r-1', raw: ALT },
});
const DISPATCHER = Symbol.for('undici.globalDispatcher.1');

/**
 * Lokaler Server als Google: `schreiben(req, res, body, nr)` beantwortet die nr-te schreibende Anfrage an Gmail und gibt true
 * zurück, sonst antwortet die Attrappe. fetch und node:https bleiben echt, nur die Verbindung geht auf 127.0.0.1.
 */
async function lokalesGoogle(t, schreiben = () => false, stand = mails()) {
  const g = google({ mails: stand });
  const geschrieben = [];
  const srv = http.createServer(async (req, res) => {
    const teile = [];
    try { for await (const c of req) teile.push(c); } catch { return; }
    const body = Buffer.concat(teile).toString('utf8');
    const gmail = req.url.startsWith('/gmail/');
    if (gmail && req.method !== 'GET') {
      geschrieben.push({ weg: `${req.method} ${decodeURIComponent(req.url).split('/').slice(5).join('/')}`, body, headers: req.headers });
      if (schreiben(req, res, body, geschrieben.length)) return;
    }
    const r = await g(`https://${gmail ? 'gmail' : 'oauth2'}.googleapis.com${req.url}`, { method: req.method, headers: { Authorization: req.headers.authorization }, body });
    res.writeHead(r.status, { 'Content-Type': 'application/json' }).end(JSON.stringify(await r.json()));
  });
  await new Promise((ok) => { srv.listen(0, '127.0.0.1', ok); });
  t.after(() => { srv.closeAllConnections(); srv.close(); });
  const lokal = `http://127.0.0.1:${srv.address().port}`;
  await fetch('data:,x'); // legt den Dispatcher an
  const echt = globalThis[DISPATCHER];
  assert.equal(typeof echt?.dispatch, 'function', 'Dispatcher von fetch gefunden (sonst ginge der Test ins Netz)');
  globalThis[DISPATCHER] = { dispatch: (opt, handler) => echt.dispatch({ ...opt, origin: lokal }, handler) };
  t.after(() => { globalThis[DISPATCHER] = echt; });
  t.mock.method(https, 'request', (url, opt, cb) => http.request(lokal + new URL(url).pathname, opt, cb));
  return { g, geschrieben, wege: () => geschrieben.map((x) => x.weg) };
}

/** Erste schreibende Anfrage mit `code` beantworten, eine zweite nähme die Attrappe an. */
const erstMit = (code, ziel = (url) => url) => (req, res, body, nr) => {
  if (nr > 1) return false;
  res.writeHead(code, code === 421 ? {} : { Location: ziel(req.url) }).end();
  return true;
};
/** Eigener Schlüssel je Aufruf: Der Token-Cache gilt je Schlüssel, jede Attrappe kennt nur ihre Tokens. */
let nr = 0;
const token = () => getDelegatedToken({ key: { ...SA_KEY, client_email: `once-${++nr}@p.iam.gserviceaccount.com` }, sub: BOX, scopes: ['https://www.googleapis.com/auth/gmail.compose'] });
const neuerEntwurf = async (x = {}) => createCheckedDraft({ token: await token(), expectedMailbox: BOX, to: 'k@kunde.example', subject: 'S', text: 'T', ...x });
const ersetzen = async (x = {}) => updateCheckedDraft({
  token: await token(), expectedMailbox: BOX, messageId: 'alt1', previousRaw: ALT, to: 'k@kunde.example', subject: 'Re: Frage', text: 'Neu', reply: { threadId: 't-1', inReplyTo: '<m1@x>', references: '<m1@x>' }, ...x,
});

for (const code of [307, 308, 421]) {
  test(`S566: access-mail draft, Gmail antwortet ${code}: POST drafts kommt genau einmal an, Exit 1, „NICHT wiederholen“`, async (t) => {
    const s = await lokalesGoogle(t, erstMit(code));
    const { env } = setup(t);
    const r = await call(runMail, NEU, { env });
    assert.deepEqual(s.wege(), ['POST drafts']);
    assert.equal(r.code, 1, r.err);
    assert.match(r.err, new RegExp(`API ${code}.*NICHT wiederholen`));
    assert.equal(r.out, '');
  });

  test(`S566: access-mail draft --replace, Gmail antwortet ${code}: PUT drafts/<id> kommt genau einmal an, Exit 1, Sicherung bleibt`, async (t) => {
    const s = await lokalesGoogle(t, erstMit(code));
    const { env } = setup(t);
    const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'm1', '--replace', 'alt1', '--body', 'Neu'], { env });
    assert.deepEqual(s.wege(), ['PUT drafts/r-1'], r.err);
    assert.equal(r.code, 1, r.err);
    assert.match(r.err, new RegExp(`API ${code}.*NICHT wiederholen`));
    assert.ok(r.json.ersetzt.sicherung);
  });

  test(`S566: updateCheckedDraft, Gmail antwortet ${code}: PUT drafts/<id> kommt genau einmal an, Ausgang unklar`, async (t) => {
    const s = await lokalesGoogle(t, erstMit(code));
    const e = await ersetzen().catch((x) => x);
    assert.deepEqual(s.wege(), ['PUT drafts/r-1']);
    assert.match(String(e?.message), new RegExp(`API ${code}; Entwurf evtl\\. ersetzt.*NICHT wiederholen`));
    assert.equal(e.nichtsGeschrieben, undefined, 'nicht als „sicher nichts geändert“ melden');
  });

  test(`S566: gmailPost gibt ${code} nie als Antwort zurück (Aufrufer werten < 500 als „nicht angelegt“ und wiederholen)`, async (t) => {
    const s = await lokalesGoogle(t, erstMit(code));
    const at = await token();
    await assert.rejects(gmailPost({ token: at, mailbox: BOX, path: 'drafts', body: { message: { raw: 'eA' } } }), (e) => e.status === code && e.cause?.code === `HTTP_${code}`);
    assert.equal(s.geschrieben.length, 1);
  });

  test(`S566: Mail-Entwurfsdienst, Gmail antwortet ${code}: POST und PUT kommen je genau einmal an, access-mail Exit 1`, async (t) => {
    for (const [argv, weg] of [[NEU, 'POST drafts'], [null, 'PUT drafts/r-1']]) {
      await t.test(weg, async (t2) => {
        const s = await lokalesGoogle(t2, erstMit(code));
        const { env, dir } = setup(t2);
        const key = { ...SA_KEY, client_email: `once-${++nr}@p.iam.gserviceaccount.com` };
        const svc = createMailService({
          config: validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true }),
          getToken: (sub, scope) => getDelegatedToken({ key, sub, scopes: [scope], viaMailService: false }),
          audit: () => {},
        });
        const server = http.createServer((req, res) => svc.handle(req, res, { socket: 'sessions' }));
        const sock = path.join(dir, 's.sock');
        await new Promise((ok) => { server.listen(sock, ok); });
        const vorher = process.env.ACCESS_MAIL_SERVICE;
        process.env.ACCESS_MAIL_SERVICE = sock;
        t2.after(() => {
          if (vorher === undefined) delete process.env.ACCESS_MAIL_SERVICE; else process.env.ACCESS_MAIL_SERVICE = vorher;
          server.closeAllConnections(); server.close();
        });
        if (argv) {
          const r = await call(runMail, argv, { env });
          assert.equal(r.code, 1, r.err);
          assert.match(r.err, /NICHT wiederholen/);
        } else await assert.rejects(ersetzen(), /evtl\. ersetzt.*NICHT wiederholen/);
        assert.deepEqual(s.wege(), [weg]);
      });
    }
  });
}

test('S566: Weiterleitung auf ein anderes Ziel: Entwurf und Token gehen nicht dorthin', async (t) => {
  const s = await lokalesGoogle(t, erstMit(307, () => 'https://fremd.example/gmail/v1/users/x/drafts'));
  await assert.rejects(neuerEntwurf(), /API 307; Entwurf evtl\. angelegt.*NICHT wiederholen/);
  assert.deepEqual(s.wege(), ['POST drafts']);
});

test('S566: Erfolg wie vorher: Umlaute und ein Entwurf über 64 KB kommen vollständig an, bei POST und PUT', async (t) => {
  const s = await lokalesGoogle(t);
  const text = `Schöne Grüße aus Condom, 45 € für 0,7 l 🥃\r\n${'ä€🥃x'.repeat(60_000)}`;
  const at = await token();
  const r = await gmailPost({ token: at, mailbox: BOX, path: 'drafts', body: { message: { raw: b64(`Subject: x\r\n\r\n${text}`) }, pruefung: text } });
  assert.equal(r.ok, true);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).id, 'r-123');
  const [a] = s.geschrieben;
  assert.ok(a.body.length > 300_000);
  assert.equal(JSON.parse(a.body).pruefung, text);
  assert.equal(a.headers['content-type'], 'application/json');
  assert.equal(a.headers.authorization, `Bearer ${at}`);
  assert.equal(Number(a.headers['content-length']), Buffer.byteLength(a.body));

  assert.equal((await ersetzen({ text })).draftId, 'r-1');
  assert.deepEqual(s.wege(), ['POST drafts', 'PUT drafts/r-1']);
  const mime = Buffer.from(JSON.parse(s.geschrieben[1].body).message.raw, 'base64url').toString('utf8');
  const rumpf = Buffer.from(mime.slice(mime.indexOf('\r\n\r\n')), 'base64').toString('utf8');
  assert.ok(rumpf.includes('ä€🥃x'.repeat(60_000)));
});

test('S566: große Antwort von Gmail wird ganz gelesen', async (t) => {
  await lokalesGoogle(t, (req, res) => { res.writeHead(200).end(JSON.stringify({ fuell: 'ä'.repeat(200_000), id: 'r-9', message: { id: 'm9', threadId: 't9' } })); return true; });
  assert.equal((await neuerEntwurf()).draftId, 'r-9');
});

test('S566: 4xx, 5xx, Abbruch und Zeitüberschreitung melden wie vorher, je eine Anfrage', async (t) => {
  const absage = (code, message) => (req, res) => { res.writeHead(code, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: { code, message } })); return true; };
  const faelle = {
    400: [absage(400, 'Invalid draft'), /Gmail-Entwurf: API 400: Invalid draft$/],
    403: [absage(403, 'Delegation denied'), /Gmail-Entwurf: API 403: Delegation denied$/],
    500: [absage(500, 'x'), /API 500; Entwurf evtl\. angelegt.*NICHT wiederholen/],
    'HTML statt JSON': [(req, res) => { res.writeHead(200).end('<html>'); return true; }, /Antwort ohne Entwurfs-ID.*NICHT wiederholen/],
    'Verbindung weg': [(req, res) => { res.destroy(); return true; }, /Verbindung abgebrochen \((UND_ERR_SOCKET|ECONNRESET)\).*NICHT wiederholen/],
    'Antwort bricht ab': [(req, res) => { res.writeHead(200, { 'Content-Length': 100 }); res.write('{'); setImmediate(() => res.destroy()); return true; }, /NICHT wiederholen/],
  };
  for (const [name, [tu, soll]] of Object.entries(faelle)) {
    await t.test(name, async (t2) => {
      const s = await lokalesGoogle(t2, tu);
      await assert.rejects(neuerEntwurf(), soll);
      assert.deepEqual(s.wege(), ['POST drafts']);
    });
  }
  await t.test('Zeitüberschreitung', async (t2) => {
    const s = await lokalesGoogle(t2, () => true); // antwortet nie
    const at = await token();
    await assert.rejects(gmailPost({ token: at, mailbox: BOX, path: 'drafts', body: {}, timeoutMs: 300 }), (e) => e.name === 'TimeoutError' && !e.cause);
    assert.equal(s.geschrieben.length, 1);
  });
});

test('S566: eigener fetchImpl bleibt der Transport, mit redirect: manual; 307 und 421 sind auch dort ein Fehler', async () => {
  for (const code of [307, 421]) {
    const rufe = [];
    const fetchImpl = async (url, init) => { rufe.push(init); return { ok: false, status: code, json: async () => ({}) }; };
    await assert.rejects(gmailPost({ token: 'T', path: 'drafts', body: {}, fetchImpl }), (e) => e.status === code);
    assert.deepEqual(rufe.map((i) => [i.method, i.redirect]), [['POST', 'manual']]);
  }
});

// Codex B1 (PR #29): Welcher Transport gilt, darf nicht davon abhängen, was beim Laden des Moduls als fetch dastand.
test('S566 (Codex B1): fetch beim Laden ersetzt, danach wieder echt: bei 421 trotzdem genau eine Anfrage', async (t) => {
  const s = await lokalesGoogle(t, erstMit(421));
  const at = await token();
  const m = t.mock.method(globalThis, 'fetch', async () => { throw new Error('Attrappe'); });
  const frisch = await import('../src/gmail.js?s566=restored');
  m.mock.restore();
  await assert.rejects(frisch.gmailPost({ token: at, mailbox: BOX, path: 'drafts', body: {} }), (e) => e.status === 421);
  assert.deepEqual(s.wege(), ['POST drafts']);
});

test('S566 (Codex B1): Attrappe schon beim Laden da: sie bleibt der Transport, nichts geht über node:https', async (t) => {
  const direkt = t.mock.method(https, 'request', () => { throw new Error('am fetch vorbei'); });
  const attrappe = async () => ({ ok: true, status: 200, json: async () => ({ id: 'r-1' }) });
  t.mock.method(globalThis, 'fetch', attrappe);
  const frisch = await import('../src/gmail.js?s566=mocked');
  for (const x of [{}, { fetchImpl: globalThis.fetch }]) assert.equal((await frisch.gmailPost({ token: 'T', path: 'drafts', body: {}, ...x })).status, 200);
  assert.equal(globalThis.fetch.mock.callCount(), 2);
  assert.equal(direkt.mock.callCount(), 0);
});

// S569: Der Dienst nennt Gmails 307, 308 und 421 beim Namen (502 mit Status) statt „500 interner Fehler“ bzw. sie roh durchzureichen.
/** Dienst auf einem lokalen Socket, dahinter lokalesGoogle bzw. `fetchImpl`. Der Dienst-Token steht nach dem ersten Abruf in tokens. */
async function dienst(t, extra = {}) {
  const { env, dir } = setup(t);
  const key = { ...SA_KEY, client_email: `once-${++nr}@p.iam.gserviceaccount.com` };
  const audit = [];
  const tokens = [];
  const svc = createMailService({
    config: validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true }),
    getToken: async (sub, scope) => { const at = await getDelegatedToken({ key, sub, scopes: [scope], viaMailService: false }); tokens.push(at); return at; },
    audit: (e) => audit.push(e),
    ...extra,
  });
  const server = http.createServer((req, res) => svc.handle(req, res, { socket: 'sessions' }));
  const sock = path.join(dir, 's.sock');
  await new Promise((ok) => { server.listen(sock, ok); });
  const vorher = process.env.ACCESS_MAIL_SERVICE;
  process.env.ACCESS_MAIL_SERVICE = sock;
  t.after(() => {
    if (vorher === undefined) delete process.env.ACCESS_MAIL_SERVICE; else process.env.ACCESS_MAIL_SERVICE = vorher;
    server.closeAllConnections(); server.close();
  });
  const roh = (method, weg, body) => new Promise((ok, fehler) => {
    const req = http.request({ socketPath: sock, agent: false, method, path: `/gmail/v1/users/${encodeURIComponent(BOX)}/${weg}` }, (res) => {
      let text = ''; res.on('data', (c) => { text += c; }); res.on('end', () => ok({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', fehler);
    req.end(body == null ? undefined : JSON.stringify(body));
  });
  return { env, audit, tokens, roh };
}
/** Gmail antwortet mit `code`, Zieladresse und einem Fehler-JSON, das Token und Entwurf zurückspiegelt. */
const mitEcho = (code) => (req, res, body, n) => {
  if (n > 1) return false;
  res.writeHead(code, { Location: 'https://fremd.example/ziel', 'Content-Type': 'application/json' })
    .end(JSON.stringify({ error: { code, message: `Echo ${req.headers.authorization} ${body} https://fremd.example/ziel` } }));
  return true;
};

for (const code of [307, 308, 421]) {
  test(`S569: Dienst, Gmail antwortet ${code}: 502 mit Status, ohne Token, Zieladresse und Inhalt, genau eine Anfrage`, async (t) => {
    const raw = b64('Subject: Vertraulich\r\n\r\nGeheimer Text');
    for (const [method, weg, body, folge] of [
      ['POST', 'drafts', { message: { raw } }, 'Entwurf evtl. angelegt'],
      ['PUT', 'drafts/r-1', { id: 'r-1', message: { raw } }, 'Entwurf evtl. ersetzt'],
      ['DELETE', 'drafts/r-1', null, 'Entwurf evtl. gelöscht'],
    ]) {
      await t.test(method, async (t2) => {
        const s = await lokalesGoogle(t2, mitEcho(code));
        const d = await dienst(t2);
        const r = await d.roh(method, weg, body);
        assert.equal(r.status, 502, r.text);
        const { error } = JSON.parse(r.text);
        assert.equal(error.code, 502);
        assert.equal(error.message, `Mail-Entwurfsdienst: Gmail antwortet ${code}; ${folge}, nicht wiederholen`);
        assert.deepEqual(error.mailService, { gmailStatus: code });
        assert.deepEqual(s.wege(), [`${method} ${weg}`]);
        assert.equal(d.tokens.length, 1);
        const alles = r.text + JSON.stringify(r.headers) + JSON.stringify(d.audit);
        for (const x of [d.tokens[0], 'Bearer', 'fremd.example', raw, 'Geheimer']) assert.ok(!alles.includes(x), `„${x.slice(0, 8)}“ steht in Antwort oder Protokoll`);
        assert.deepEqual(d.audit.map((e) => [e.status, e.gmailStatus]), [[502, code]]);
      });
    }
  });

  test(`S569: Dienst, Gmail antwortet beim Lesen ${code}: 502 mit Status, ohne Gmails Text`, async (t) => {
    const fetchImpl = async () => ({ ok: false, status: code, json: async () => ({ error: { code, message: 'Echo https://fremd.example/ziel' } }) });
    const d = await dienst(t, { getToken: async () => 'T', fetchImpl });
    const r = await d.roh('GET', 'profile');
    assert.equal(r.status, 502, r.text);
    assert.deepEqual(JSON.parse(r.text).error, { code: 502, message: `Mail-Entwurfsdienst: Gmail antwortet ${code}; nichts gelesen`, mailService: { gmailStatus: code } });
  });

  test(`S569: access-mail über den Dienst, Gmail antwortet ${code}: genau eine Anfrage, Exit 1, Grund und „NICHT wiederholen“`, async (t) => {
    const grund = `API 502 \\(Gmail antwortete dem Mail-Entwurfsdienst mit ${code}\\); Entwurf evtl\\. `;
    await t.test('anlegen', async (t2) => {
      const s = await lokalesGoogle(t2, mitEcho(code));
      const { env } = await dienst(t2);
      const r = await call(runMail, NEU, { env });
      assert.equal(r.code, 1, r.err);
      assert.match(r.err, new RegExp(`${grund}angelegt.*NICHT wiederholen`));
      assert.equal(r.out, '');
      assert.deepEqual(s.wege(), ['POST drafts']);
    });
    await t.test('ersetzen mit --replace: Sicherung bleibt', async (t2) => {
      const s = await lokalesGoogle(t2, mitEcho(code));
      const { env } = await dienst(t2);
      const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'm1', '--replace', 'alt1', '--body', 'Neu'], { env });
      assert.deepEqual(s.wege(), ['PUT drafts/r-1'], r.err);
      assert.equal(r.code, 1, r.err);
      assert.match(r.err, new RegExp(`${grund}ersetzt.*NICHT wiederholen`));
      assert.ok(r.json.ersetzt.sicherung);
    });
    await t.test('ersetzen', async (t2) => {
      const s = await lokalesGoogle(t2, mitEcho(code));
      await dienst(t2);
      await assert.rejects(ersetzen(), (e) => new RegExp(`${grund}ersetzt.*NICHT wiederholen`).test(e.message) && e.nichtsGeschrieben === undefined);
      assert.deepEqual(s.wege(), ['PUT drafts/r-1']);
    });
    await t.test('löschen: nie „nichts gelöscht“', async (t2) => {
      const s = await lokalesGoogle(t2, mitEcho(code));
      await dienst(t2);
      const p = deleteCheckedDraft({ token: await token(), expectedMailbox: BOX, draftId: 'r-1', messageId: 'alt1', threadId: 't-1', previousRaw: ALT });
      await assert.rejects(p, (e) => new RegExp(`${grund}gelöscht.*NICHT wiederholen`).test(e.message) && e.nichtsGeschrieben === undefined);
      assert.deepEqual(s.wege(), ['DELETE drafts/r-1']);
    });
  });
}

test('S569 (Codex H1): Fehler beim Token-Abruf gilt nie als Antwort von Gmail, auch wenn er einen Status trägt', async (t) => {
  const s = await lokalesGoogle(t);
  const d = await dienst(t, { getToken: async () => { throw Object.assign(new Error('x'), { status: 421, gmailStatus: 421 }); } });
  const r = await d.roh('POST', 'drafts', { message: { raw: 'eA' } });
  assert.equal(r.status, 500);
  assert.deepEqual(JSON.parse(r.text).error.mailService, {});
  assert.deepEqual(s.wege(), []);
});

// S573: Unklar bleibt unklar. 421 beim Löschen ohne Dienst nie „nichts gelöscht“; der Dienst nennt Abbruch (502) und Zeitgrenze (504)
// zu Gmail beim Namen statt „500 interner Fehler“.
const loeschen = async (x = {}) => deleteCheckedDraft({ token: await token(), expectedMailbox: BOX, draftId: 'r-1', messageId: 'alt1', threadId: 't-1', previousRaw: ALT, ...x });
/** Zeitgrenzen beim Schreiben (30 s) verkürzen; `ab`: erst ab dem wievielten Aufruf (über den Dienst ist der erste der Client). */
function kurzeZeitgrenze(t, ab = 1) {
  const echt = AbortSignal.timeout.bind(AbortSignal);
  let n = 0;
  t.mock.method(AbortSignal, 'timeout', (ms) => echt(ms === 30_000 && ++n >= ab ? 300 : ms));
}
const ABBRUCH = {
  'Verbindung weg': [(req, res) => { res.destroy(); return true; }, 502, 'Verbindung zu Gmail abgebrochen'],
  'Antwort bricht ab': [(req, res) => { res.writeHead(200, { 'Content-Length': 100 }); res.write('{'); setImmediate(() => res.destroy()); return true; }, 502, 'Verbindung zu Gmail abgebrochen'],
  Zeitgrenze: [() => true, 504, 'Gmail antwortet nicht rechtzeitig'],
  'Zeitgrenze mitten in der Antwort': [(req, res) => { res.writeHead(200, { 'Content-Length': 100 }); res.write('{'); return true; }, 504, 'Gmail antwortet nicht rechtzeitig'],
};

test('S573: deleteCheckedDraft ohne Dienst, 421 mit Fehler-JSON in Gmails Form: evtl. gelöscht, eine Anfrage', async (t) => {
  const s = await lokalesGoogle(t, mitEcho(421));
  await assert.rejects(loeschen(), (e) => /API 421; Entwurf evtl\. gelöscht.*NICHT wiederholen/.test(e.message) && !/nichts gelöscht/.test(e.message) && !('nichtsGeschrieben' in e));
  assert.deepEqual(s.wege(), ['DELETE drafts/r-1']);
});

test('S573: deleteCheckedDraft, 403 mit Fehler-JSON bleibt sicher „nichts gelöscht“', async (t) => {
  await lokalesGoogle(t, mitEcho(403));
  await assert.rejects(loeschen(), (e) => /nichts gelöscht$/.test(e.message) && e.nichtsGeschrieben === true);
});

test('S573 (Codex B3): Zeitgrenze beim Löschen ohne Dienst: Meldung wie bisher, Ausgang unklar', async (t) => {
  const s = await lokalesGoogle(t, () => true);
  kurzeZeitgrenze(t);
  await assert.rejects(loeschen(), /Verbindung abgebrochen \(ABORT_ERR\); Entwurf evtl\. gelöscht.*NICHT wiederholen/);
  assert.deepEqual(s.wege(), ['DELETE drafts/r-1']);
});

for (const [name, [tu, code, grund]] of Object.entries(ABBRUCH)) {
  test(`S573: Dienst, ${name}: ${code} mit festem Text, genau eine Anfrage`, async (t) => {
    const raw = b64('Subject: Vertraulich\r\n\r\nGeheimer Text');
    for (const [method, weg, body, folge] of [
      ['POST', 'drafts', { message: { raw } }, 'angelegt'],
      ['PUT', 'drafts/r-1', { id: 'r-1', message: { raw } }, 'ersetzt'],
      ['DELETE', 'drafts/r-1', null, 'gelöscht'],
    ]) {
      await t.test(method, async (t2) => {
        const s = await lokalesGoogle(t2, tu);
        kurzeZeitgrenze(t2);
        const d = await dienst(t2);
        const r = await d.roh(method, weg, body);
        assert.equal(r.status, code, r.text);
        assert.deepEqual(JSON.parse(r.text), { error: { code, message: `Mail-Entwurfsdienst: ${grund}; Entwurf evtl. ${folge}, nicht wiederholen`, mailService: {} } });
        assert.deepEqual(s.wege(), [`${method} ${weg}`]);
        assert.deepEqual(d.audit.map((e) => e.status), [code]);
        const alles = r.text + JSON.stringify(r.headers) + JSON.stringify(d.audit);
        for (const x of [d.tokens[0], 'Bearer', '127.0.0.1', raw]) assert.ok(!alles.includes(x), `„${x.slice(0, 8)}“ steht in Antwort oder Protokoll`);
      });
    }
  });

  test(`S573: access-mail über den Dienst, ${name}: genau eine Anfrage, Exit 1, „NICHT wiederholen“`, async (t) => {
    await t.test('anlegen', async (t2) => {
      const s = await lokalesGoogle(t2, tu);
      kurzeZeitgrenze(t2, 2);
      const { env } = await dienst(t2);
      const r = await call(runMail, NEU, { env });
      assert.equal(r.code, 1, r.err);
      assert.match(r.err, new RegExp(`API ${code}; Entwurf evtl\\. angelegt.*NICHT wiederholen`));
      assert.deepEqual(s.wege(), ['POST drafts']);
    });
    await t.test('ersetzen', async (t2) => {
      const s = await lokalesGoogle(t2, tu);
      kurzeZeitgrenze(t2, 2);
      const { env } = await dienst(t2);
      const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'm1', '--replace', 'alt1', '--body', 'Neu'], { env });
      assert.equal(r.code, 1, r.err);
      assert.match(r.err, new RegExp(`API ${code}; Entwurf evtl\\. ersetzt.*NICHT wiederholen`));
      assert.ok(r.json.ersetzt.sicherung);
      assert.deepEqual(s.wege(), ['PUT drafts/r-1']);
    });
    await t.test('löschen', async (t2) => {
      const s = await lokalesGoogle(t2, tu);
      kurzeZeitgrenze(t2, 2);
      await dienst(t2);
      await assert.rejects(loeschen(), (e) => new RegExp(`API ${code}; Entwurf evtl\\. gelöscht.*NICHT wiederholen`).test(e.message) && !('nichtsGeschrieben' in e));
      assert.deepEqual(s.wege(), ['DELETE drafts/r-1']);
    });
    await t.test('draft-delete: unklar, Sicherung bleibt', async (t2) => {
      const s = await lokalesGoogle(t2, tu);
      kurzeZeitgrenze(t2, 2);
      const { env } = await dienst(t2);
      const abdruck = createHash('sha256').update(Buffer.from(ALT, 'base64url')).digest('hex').slice(0, 12);
      const r = await call(runMail, ['draft-delete', '--from', BOX, '--draft', `r-1@alt1.${abdruck}`, '--delete'], { env });
      assert.equal(r.code, 1, r.err);
      assert.deepEqual(r.json.entwuerfe.map((e) => e.status), ['unklar']);
      assert.match(r.json.entwuerfe[0].grund, new RegExp(`API ${code}; Entwurf evtl\\. gelöscht.*NICHT wiederholen`));
      assert.ok(r.json.entwuerfe[0].sicherung);
      assert.deepEqual(s.wege(), ['DELETE drafts/r-1']);
    });
  });
}

test('S573: Dienst, Abbruch und Zeitgrenze beim Lesen: 502 bzw. 504 mit festem Text, auch mitten in der Antwort', async (t) => {
  const weg = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect 10.9.8.7'), { code: 'ECONNREFUSED' }) });
  const zeit = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  const ohneAufbau = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('Connect Timeout Error'), { name: 'ConnectTimeoutError', code: 'UND_ERR_CONNECT_TIMEOUT' }) });
  const vomSystem = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ETIMEDOUT 10.9.8.7'), { code: 'ETIMEDOUT' }) });
  const mitten = (e, status = 200) => async () => ({ ok: status < 400, status, json: async () => { throw e; } });
  const wirft = (e) => async () => { throw e; };
  for (const [fetchImpl, code, grund] of [
    [wirft(weg), 502, 'Verbindung zu Gmail abgebrochen'], [mitten(weg), 502, 'Verbindung zu Gmail abgebrochen'],
    [wirft(zeit), 504, 'Gmail antwortet nicht rechtzeitig'], [mitten(zeit), 504, 'Gmail antwortet nicht rechtzeitig'],
    [mitten(weg, 503), 502, 'Verbindung zu Gmail abgebrochen'], [mitten(zeit, 503), 504, 'Gmail antwortet nicht rechtzeitig'], // Codex B1
    [wirft(ohneAufbau), 504, 'Gmail antwortet nicht rechtzeitig'], [wirft(vomSystem), 504, 'Gmail antwortet nicht rechtzeitig'], // Codex B2
  ]) {
    for (const pfad of ['profile', 'drafts']) {
      await t.test(`${pfad} ${code}`, async (t2) => {
        const d = await dienst(t2, { getToken: async () => 'T', fetchImpl });
        const r = await d.roh('GET', pfad);
        assert.equal(r.status, code, r.text);
        assert.deepEqual(JSON.parse(r.text).error, { code, message: `Mail-Entwurfsdienst: ${grund}; nichts gelesen`, mailService: {} });
      });
    }
  }
});

test('S573: Abbruch oder Zeitgrenze beim Token-Abruf gilt nicht als Antwort von Gmail; Fehler im Dienst selbst auch nicht', async (t) => {
  const s = await lokalesGoogle(t);
  const fehler = [
    Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }),
    new DOMException('The operation was aborted due to timeout', 'TimeoutError'),
  ];
  const intern = { getToken: async () => 'T', fetchImpl: async () => { throw new TypeError('x is not a function'); } };
  for (const extra of [...fehler.map((e) => ({ getToken: async () => { throw e; } })), intern]) {
    await t.test(async (t2) => {
      const d = await dienst(t2, extra);
      const r = await d.roh('POST', 'drafts', { message: { raw: 'eA' } });
      assert.equal(r.status, 500, r.text);
      assert.deepEqual(JSON.parse(r.text).error, { code: 500, message: 'Mail-Entwurfsdienst: interner Fehler', mailService: {} });
    });
  }
  assert.deepEqual(s.wege(), []);
});
