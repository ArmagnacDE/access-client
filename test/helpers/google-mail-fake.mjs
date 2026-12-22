// Attrappe von Google (Token-Endpunkt und Gmail) für die Tests von access-mail und dem Lesen über die Delegierung. Ohne
// Netz; der Dienstkonto-Schlüssel ist frisch erzeugt.
import fs from 'node:fs';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { tmpDir } from './tmpdir.mjs';

const A = 'https://www.googleapis.com/auth/';
export const COMPOSE = `${A}gmail.compose`;
export const READONLY = `${A}gmail.readonly`;
// Je Prozess eine eigene Domain: node --test startet die Testdateien nebeneinander, und die Sperre je Postfach und Verlauf
// (thread-lock.js) gilt rechnerweit. Mit gleichen Namen sperrten sich zwei Dateien gegenseitig aus (CI zu e1ff4bc).
export const DOM = `p${process.pid}.example.org`;
export const KONFIG = {
  accounts: { owner: { email: `owner@${DOM}`, token: 'token-read-owner.json' } },
  filesAccount: 'owner',
  gmailBlockedLabel: 'agent-no-read',
  mailDelegation: { key: 'sa-mail-test.json', domains: [DOM] },
};
const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const SA = { type: 'service_account', client_email: 'mail-test@p.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };

/** Der Schlüssel der Attrappe (für den Mail-Entwurfsdienst, der ihn als Objekt bekommt). */
export const SA_KEY = SA;

const claimsOf = (assertion) => JSON.parse(Buffer.from(String(assertion).split('.')[1], 'base64url').toString('utf8'));

const wort = (v) => v.replace(/=\?UTF-8\?B\?([^?]*)\?=/gi, (_, b) => Buffer.from(b, 'base64').toString('utf8'));
/** MIME → payload wie format=full: Kopfzeilen dekodiert, Teile, Dateinamen; ein Anhang nur mit attachmentId. */
function payloadOf(mime) {
  const i = mime.indexOf('\r\n\r\n');
  const headers = mime.slice(0, i).replace(/\r\n[ \t]+/g, ' ').split('\r\n').map((z) => ({ name: z.slice(0, z.indexOf(':')), value: wort(z.slice(z.indexOf(':') + 1).trim()) }));
  const h = (n) => headers.find((x) => x.name.toLowerCase() === n)?.value ?? '';
  const rest = mime.slice(i + 4);
  const mimeType = (/^[^;\s]+/.exec(h('content-type'))?.[0] ?? 'text/plain').toLowerCase();
  const grenze = /boundary="([^"]+)"/.exec(h('content-type'))?.[1];
  if (grenze) return { mimeType, filename: '', headers, body: { size: 0 }, parts: rest.split(`--${grenze}`).slice(1, -1).map((t) => payloadOf(t.replace(/^\r\n/, '').replace(/\r\n$/, ''))) };
  const filename = /filename="([^"]*)"/.exec(h('content-disposition'))?.[1] ?? '';
  const bytes = Buffer.from(rest, /base64/i.test(h('content-transfer-encoding')) ? 'base64' : 'utf8');
  return { mimeType, filename, headers, body: { size: bytes.length, ...(filename ? { attachmentId: `a-${filename}` } : { data: bytes.toString('base64url') }) } };
}
const betreffKern = (b) => String(b ?? '').replace(/^(\s*(re|aw|antw)\s*:)+/i, '').trim();

/**
 * Google-Attrappe: Token-Endpunkt (Dienstkonto, JWT), Gmail profile/labels/messages/threads/drafts. Echte Postfächer:
 * boxes. mails: { <id>: { labels, headers, body?, thread?, raw?, draftId?, internalDate? } }; ohne `thread` liegt jede Mail in
 * ihrem eigenen Verlauf `t-<id>`. Mit `draftId` steht sie in der Entwurfsliste; PUT drafts/<id> ersetzt sie (neue
 * Nachrichten-ID, wie am echten Gmail beobachtet), DELETE drafts/<id> entfernt sie, POST drafts legt eine an. PUT und POST
 * lesen das gesendete MIME samt Anhängen; ohne In-Reply-To oder mit fremdem Betreff landet der Entwurf wie laut API-Schema
 * in einem neuen Verlauf. Mit `keepThread` bleibt er im angegebenen Verlauf (so am
 * echten Gmail bei einem alleinstehenden Entwurf einmal beobachtet, 22.12.2026, nicht zugesichert). `f.mails`: der aktuelle Stand (eigene Kopie), änderbar.
 */
export function google({ boxes = [`sascha@${DOM}`, `hello@${DOM}`, `mail@${DOM}`, `warehouse@${DOM}`], mails: start = {}, keepThread = false } = {}) {
  const log = [];
  const mails = { ...start };
  /** Entwurf aus dem Rumpf eines POST/PUT unter `id` ablegen. */
  const ablegen = (id, draftId, { raw, threadId }) => {
    const { headers, ...body } = payloadOf(Buffer.from(raw, 'base64url').toString('utf8'));
    const kopf = Object.fromEntries(headers.map((h) => [h.name, h.value]));
    const passt = threadId && (keepThread || (kopf['In-Reply-To'] && Object.keys(mails).some((x) => verlaufOf(x) === threadId && betreffKern(mails[x].headers.Subject) === betreffKern(kopf.Subject))));
    mails[id] = { labels: ['DRAFT'], headers: kopf, body, raw, thread: passt ? threadId : `t-neu-${id}`, draftId };
    return { id: draftId, message: { id, threadId: mails[id].thread, labelIds: ['DRAFT'] } };
  };
  const verlaufOf = (id) => mails[id].thread ?? `t-${id}`;
  const nachricht = (id, format) => {
    const x = mails[id];
    const kopf = { id, threadId: verlaufOf(id), labelIds: x.labels, ...(x.internalDate ? { internalDate: x.internalDate } : {}) };
    if (format === 'raw') return { ...kopf, raw: x.raw };
    const voll = format === 'full';
    return { ...kopf, payload: { ...(voll ? x.body ?? {} : {}), headers: [...Object.entries(x.headers).map(([name, value]) => ({ name, value })), ...(voll ? x.body?.headers ?? [] : [])] } };
  };
  const tokens = new Map();
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? 'GET';
    log.push({ method, url: String(url), host: u.host, path: decodeURIComponent(u.pathname), q: Object.fromEntries(u.searchParams), body: init.body });
    // Fehler in der Form der Gmail-API; nur daran erkennt der Client „gibt es nicht“ und eine Absage von Gmail selbst
    const ok = (body, status = 200) => ({ ok: status < 400, status, json: async () => (typeof body.error === 'object' ? { error: { code: status, ...(status === 404 ? { status: 'NOT_FOUND', errors: [{ domain: 'global', reason: 'notFound' }] } : {}), ...body.error } } : body) });
    if (u.host === 'oauth2.googleapis.com') {
      const c = claimsOf(new URLSearchParams(String(init.body)).get('assertion'));
      if (!boxes.includes(c.sub)) return ok({ error: 'invalid_grant', error_description: 'Invalid email or User ID' }, 400);
      const at = `AT-${tokens.size + 1}`;
      tokens.set(at, { sub: c.sub, scope: c.scope });
      return ok({ access_token: at, expires_in: 3600, scope: c.scope, token_type: 'Bearer' });
    }
    const who = tokens.get(String(init.headers?.Authorization ?? '').replace('Bearer ', ''));
    if (!who) return ok({ error: { message: 'unauthenticated' } }, 401);
    if (u.host !== 'gmail.googleapis.com') return ok({ error: { message: 'unerwartet' } }, 500);
    const [box, ...rest] = decodeURIComponent(u.pathname).split('/').slice(4);
    if (box !== who.sub) return ok({ error: { message: 'Delegation denied' } }, 403);
    const p = rest.join('/');
    if (method === 'GET') {
      if (p === 'profile') return ok({ emailAddress: who.sub });
      if (p === 'drafts') {
        if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
        return ok({ drafts: Object.entries(mails).filter(([, x]) => x.draftId).map(([id, x]) => ({ id: x.draftId, message: { id, threadId: verlaufOf(id) } })) });
      }
      const e = Object.keys(mails).find((id) => mails[id].draftId && p === `drafts/${mails[id].draftId}`);
      if (e) {
        if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
        return ok({ id: mails[e].draftId, message: nachricht(e, u.searchParams.get('format')) });
      }
      if (p.startsWith('drafts/') && who.scope.includes('gmail.compose')) return ok({ error: { message: 'not found' } }, 404);
      if (!who.scope.includes('gmail.readonly')) return ok({ error: { message: 'Request had insufficient authentication scopes.' } }, 403);
      if (p === 'labels') return ok({ labels: [{ id: 'INBOX', name: 'INBOX' }, { id: 'Label_S', name: 'agent-no-read' }] });
      if (p === 'messages') return ok({ messages: Object.keys(mails).map((id) => ({ id, threadId: verlaufOf(id) })) });
      const m = /^messages\/([^/]+)$/.exec(p);
      if (m && mails[m[1]]) return ok(nachricht(m[1], u.searchParams.get('format')));
      const v = /^threads\/([^/]+)$/.exec(p);
      const ids = v ? Object.keys(mails).filter((id) => verlaufOf(id) === v[1]) : [];
      if (ids.length) return ok({ id: v[1], messages: ids.map((id) => nachricht(id, u.searchParams.get('format'))) });
      return ok({ error: { message: 'not found' } }, 404);
    }
    if (method === 'POST' && p === 'drafts') {
      if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
      const n = Object.keys(mails).filter((id) => /^m-new/.test(id)).length;
      return ok(ablegen(n ? `m-new${n}` : 'm-new', `r-${123 + n}`, JSON.parse(init.body).message));
    }
    const weg = method === 'DELETE' && Object.keys(mails).find((id) => mails[id].draftId && p === `drafts/${mails[id].draftId}`);
    if (weg) {
      if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
      delete mails[weg];
      return { ok: true, status: 204, json: async () => { throw new SyntaxError('leer'); } };
    }
    const alt = method === 'PUT' && Object.keys(mails).find((id) => mails[id].draftId && p === `drafts/${mails[id].draftId}`);
    if (alt) {
      if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
      const { draftId } = mails[alt];
      delete mails[alt];
      return ok(ablegen(`${alt}n`, draftId, JSON.parse(init.body).message));
    }
    return ok({ error: { message: `nicht in der Attrappe: ${method} ${p}` } }, 405);
  };
  f.log = log;
  f.mails = mails;
  /** Alle Entwürfe weg: für Tests mit mehreren Antworten auf dieselbe Mail. */
  f.leeren = () => { for (const id of Object.keys(mails)) if (mails[id].draftId) delete mails[id]; };
  return f;
}

export function setup(t, konfig = KONFIG) {
  const dir = tmpDir('access-mail-', t);
  const ablage = path.join(dir, 'ablage');
  fs.mkdirSync(ablage);
  fs.writeFileSync(path.join(dir, 'sa-mail-test.json'), JSON.stringify(SA), { mode: 0o600 });
  const cfg = path.join(dir, 'read.json');
  fs.writeFileSync(cfg, JSON.stringify({ downloadDirs: [ablage], ...konfig }));
  return { dir, ablage, env: { ...process.env, HOME: dir, GOOGLE_CONFIG_DIR: dir, ACCESS_READ_CONFIG: cfg } };
}

/** Das Löschen läuft im Paket nicht über fetchImpl; hier geht es, wenn nicht anders angegeben, an dieselbe Attrappe. */
export async function call(run, argv, deps) {
  let out = ''; let err = '';
  const code = await run(argv, { probeDelaysMs: [0], deleteImpl: deps.fetchImpl, ...deps, stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } } });
  return { code, out, err, json: code !== 2 && out.startsWith('{') ? JSON.parse(out) : null };
}
export const draftCalls = (f) => f.log.filter((c) => c.method !== 'GET' && c.host === 'gmail.googleapis.com');
export const rawOf = (c) => Buffer.from(JSON.parse(c.body).message.raw, 'base64url').toString('utf8');
export const scopesAngefragt = (f) => f.log.filter((c) => c.host === 'oauth2.googleapis.com').map((c) => {
  const k = claimsOf(new URLSearchParams(String(c.body)).get('assertion'));
  return [k.sub, k.scope];
});
