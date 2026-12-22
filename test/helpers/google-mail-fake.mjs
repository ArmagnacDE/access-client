// Attrappe von Google (Token-Endpunkt und Gmail) für die Tests von access-mail und dem Lesen über die Delegierung. Ohne
// Netz; der Dienstkonto-Schlüssel ist frisch erzeugt.
import fs from 'node:fs';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { tmpDir } from './tmpdir.mjs';

const A = 'https://www.googleapis.com/auth/';
export const COMPOSE = `${A}gmail.compose`;
export const READONLY = `${A}gmail.readonly`;
export const DOM = 'example.org';
export const KONFIG = {
  accounts: { owner: { email: `owner@${DOM}`, token: 'token-read-owner.json' } },
  filesAccount: 'owner',
  gmailBlockedLabel: 'agent-no-read',
  mailDelegation: { key: 'sa-mail-test.json', domains: [DOM] },
};
const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const SA = { type: 'service_account', client_email: 'mail-test@p.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };

const claimsOf = (assertion) => JSON.parse(Buffer.from(String(assertion).split('.')[1], 'base64url').toString('utf8'));

/**
 * Google-Attrappe: Token-Endpunkt (Dienstkonto, JWT), Gmail profile/labels/messages/threads/drafts. Echte Postfächer:
 * boxes. mails: { <id>: { labels, headers, body?, thread?, raw?, draftId?, internalDate? } }; ohne `thread` liegt jede Mail in ihrem
 * eigenen Verlauf `t-<id>`. Mit `draftId` steht sie in der Entwurfsliste; PUT drafts/<id> ersetzt sie und vergibt wie
 * Gmail eine neue Nachrichten-ID, DELETE drafts/<id> entfernt sie. POST drafts merkt sich nichts.
 */
export function google({ boxes = [`sascha@${DOM}`, `hello@${DOM}`, `mail@${DOM}`, `warehouse@${DOM}`], mails = {} } = {}) {
  const log = [];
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
    const ok = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });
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
      return ok({ id: 'r-123', message: { id: 'm-new', threadId: JSON.parse(init.body).message.threadId ?? 't-new' } });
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
      const { raw, threadId } = JSON.parse(init.body).message;
      const kopf = Object.fromEntries(Buffer.from(raw, 'base64url').toString('utf8').split('\r\n\r\n')[0].split('\r\n').map((z) => /^(To|Cc|Subject): (.*)$/.exec(z)).filter(Boolean).map((z) => [z[1], z[2]]));
      const neu = `${alt}n`;
      mails[neu] = { labels: ['DRAFT'], headers: kopf, raw, thread: threadId, draftId: mails[alt].draftId };
      delete mails[alt];
      return ok({ id: mails[neu].draftId, message: { id: neu, threadId } });
    }
    return ok({ error: { message: `nicht in der Attrappe: ${method} ${p}` } }, 405);
  };
  f.log = log;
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

export async function call(run, argv, deps) {
  let out = ''; let err = '';
  const code = await run(argv, { probeDelaysMs: [0], ...deps, stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } } });
  return { code, out, err, json: code !== 2 && out.startsWith('{') ? JSON.parse(out) : null };
}
export const draftCalls = (f) => f.log.filter((c) => c.method !== 'GET' && c.host === 'gmail.googleapis.com');
export const rawOf = (c) => Buffer.from(JSON.parse(c.body).message.raw, 'base64url').toString('utf8');
export const scopesAngefragt = (f) => f.log.filter((c) => c.host === 'oauth2.googleapis.com').map((c) => {
  const k = claimsOf(new URLSearchParams(String(c.body)).get('assertion'));
  return [k.sub, k.scope];
});
