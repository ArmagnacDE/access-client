// Mail-Entwurfsdienst (S560 „Mail-Entwurfsdienst ohne Senden“, Board F754 b).
//
// Hält als einziger Prozess den Schlüssel des delegierten Dienstkontos und beantwortet Gmail-Anfragen der Aufrufer über
// lokale Unix-Sockets (systemd-Socket-Units, je Aufrufergruppe einer). Er kann genau:
//   - lesen: profile, labels, history, messages (Suche), messages/<id>, messages/<id>/attachments/<id>, threads/<id>,
//     durch den Wächter aus src/gmail.js (Sperr-Label und Merkmale der Sicherheitsmails, im Dienst geprüft);
//   - Entwürfe: Liste nur als IDs, einen Entwurf als raw oder minimal, anlegen (POST drafts), ersetzen (PUT drafts/<id>),
//     löschen (DELETE drafts/<id>, höchstens draftDeletes.perMinute je Socket und Minute, perDay je Tag).
// Alles andere gibt es nicht, auch wenn der Aufrufer es wörtlich anfragt: kein Senden (messages.send, drafts.send), kein
// Einfügen oder Importieren, keine Label-Änderung an Mails, kein Papierkorb oder Löschen von Mails, keine Filter,
// Weiterleitungen, Absender-Adressen, Delegierungen oder anderen Einstellungen, kein watch, kein Batch oder Upload.
// Den Token holt der Dienst je Anfrage mit genau dem Scope, den der Weg braucht (Lesen gmail.readonly, Entwürfe
// gmail.compose). Den Authorization-Kopf des Aufrufers beachtet er nicht.
// Jede Anfrage steht im Protokoll (eine JSON-Zeile): Zeit, Socket, Aufrufer laut X-Caller (nicht geprüft), Methode,
// Weg, Postfach, Status, Dauer. Kein Inhalt, kein Suchtext, keine Empfänger.

import { URL } from 'node:url';
import { GmailReadError, assertNoSend, gmailGet, gmailPost, serviceDraftDelete, serviceDraftsGet, GMAIL_COMPOSE, GMAIL_READONLY, GmailSendBlockedError } from '../gmail.js';

const LABEL_RE = /^[a-z0-9-]{3,40}$/;
const DOMAIN_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const EMAIL_RE = /^[a-z0-9._%+-]{1,64}@([a-z0-9-]+(\.[a-z0-9-]+)+)$/;
const ID = '[A-Za-z0-9_-]{1,200}';
const READ_ROUTE = new RegExp(`^(profile|labels|history|messages|messages/${ID}|messages/${ID}/attachments/[A-Za-z0-9_-]{1,1000}|threads/${ID})$`);
const DRAFT_ROUTE = new RegExp(`^drafts(/(${ID}))?$`);
const RAW_MAX = 36 * 1024 * 1024;     // base64url eines Entwurfs mit 25 MB Anhang
const BODY_MAX = RAW_MAX + 4096;
const CALLER_RE = /[^A-Za-z0-9._:@-]/g;

/**
 * Konfiguration prüfen und mit Standardwerten ergänzen. Unbekannte Felder sind ein Fehler (kein stiller Schalter).
 * @returns {{ domains: string[], blockedLabel: string, requireLabel: boolean, blockSecurityContent: boolean, draftDeletes: { perMinute: number, perDay: number } }}
 */
export function validateServiceConfig(c) {
  const f = (t) => new Error(`Mail-Entwurfsdienst, Konfiguration: ${t}`);
  if (!c || typeof c !== 'object' || Array.isArray(c)) throw f('kein Objekt');
  const unbekannt = Object.keys(c).filter((k) => !['domains', 'blockedLabel', 'requireLabel', 'blockSecurityContent', 'draftDeletes', '_doc'].includes(k));
  if (unbekannt.length) throw f(`unbekannte Felder ${unbekannt.join(', ')}`);
  if (!Array.isArray(c.domains) || !c.domains.length || c.domains.length > 5) throw f('domains muss eine Liste mit 1 bis 5 Domains sein');
  const domains = c.domains.map((d) => String(d).toLowerCase());
  if (domains.some((d) => !DOMAIN_RE.test(d))) throw f('domains enthält eine ungültige Domain');
  if (typeof c.blockedLabel !== 'string' || !LABEL_RE.test(c.blockedLabel)) throw f('blockedLabel fehlt oder ist ungültig');
  for (const k of ['requireLabel', 'blockSecurityContent']) if (c[k] != null && typeof c[k] !== 'boolean') throw f(`${k} muss true oder false sein`);
  const dd = c.draftDeletes ?? {};
  const unbekanntDd = Object.keys(dd).filter((k) => !['perMinute', 'perDay'].includes(k));
  if (unbekanntDd.length) throw f(`draftDeletes: unbekannte Felder ${unbekanntDd.join(', ')}`);
  const perMinute = dd.perMinute ?? 5;
  const perDay = dd.perDay ?? 50;
  if (!Number.isInteger(perMinute) || perMinute < 1 || perMinute > 5) throw f('draftDeletes.perMinute 1–5 (Sascha 22.12., Telegram 437: höchstens 5 je Aufruf)');
  if (!Number.isInteger(perDay) || perDay < perMinute || perDay > 200) throw f('draftDeletes.perDay perMinute–200');
  return Object.freeze({
    domains: Object.freeze(domains), blockedLabel: c.blockedLabel,
    requireLabel: c.requireLabel ?? true, blockSecurityContent: c.blockSecurityContent ?? true,
    draftDeletes: Object.freeze({ perMinute, perDay }),
  });
}

class Absage extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Postfach aus dem Pfad: eine Adresse in den Domains der Konfiguration, nie „me“. */
function mailboxOf(raw, config) {
  let mb;
  try { mb = decodeURIComponent(raw).toLowerCase(); } catch { throw new Absage(400, 'Postfach nicht dekodierbar'); }
  const m = EMAIL_RE.exec(mb);
  if (!m || !config.domains.includes(m[1])) throw new Absage(403, 'Postfach nicht erlaubt (nur Adressen der konfigurierten Domains)');
  return mb;
}

/** Abfrageparameter als Objekt; wiederholte Schlüssel als Liste. */
function paramsOf(sp) {
  const out = {};
  for (const [k, v] of sp) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') throw new Absage(400, 'Parameter ungültig');
    if (Object.hasOwn(out, k)) out[k] = [].concat(out[k], v); else out[k] = v;
  }
  return out;
}

function readBody(req) {
  return new Promise((ok, fehler) => {
    const teile = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > BODY_MAX) { fehler(new Absage(413, 'Rumpf zu groß')); req.destroy(); } else teile.push(c); });
    req.on('end', () => ok(Buffer.concat(teile).toString('utf8')));
    req.on('error', fehler);
  });
}

/** Rumpf eines Entwurfs: genau { message: { raw, threadId? } } (PUT zusätzlich id = Entwurfs-ID). */
function draftBody(text, draftId) {
  let j;
  try { j = JSON.parse(text); } catch { throw new Absage(400, 'Rumpf ist kein JSON'); }
  if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Absage(400, 'Rumpf ist kein Objekt');
  const erlaubt = draftId ? ['id', 'message'] : ['message'];
  if (Object.keys(j).some((k) => !erlaubt.includes(k))) throw new Absage(400, `Rumpf: nur ${erlaubt.join(', ')}`);
  if (draftId && j.id !== draftId) throw new Absage(400, 'Rumpf: id passt nicht zum Pfad');
  const m = j.message;
  if (!m || typeof m !== 'object' || Array.isArray(m) || Object.keys(m).some((k) => !['raw', 'threadId'].includes(k))) throw new Absage(400, 'Rumpf: message nur mit raw und threadId');
  if (typeof m.raw !== 'string' || !m.raw || m.raw.length > RAW_MAX || !/^[A-Za-z0-9_=-]+$/.test(m.raw)) throw new Absage(400, 'Rumpf: message.raw fehlt oder ist kein base64url');
  if (m.threadId != null && (typeof m.threadId !== 'string' || !new RegExp(`^${ID}$`).test(m.threadId))) throw new Absage(400, 'Rumpf: threadId ungültig');
  return { ...(draftId ? { id: draftId } : {}), message: { raw: m.raw, ...(m.threadId ? { threadId: m.threadId } : {}) } };
}

/** Gleitende Grenze je Socket: höchstens perMinute in 60 s und perDay in 24 h. */
function deleteLimiter({ perMinute, perDay }, now) {
  const je = new Map();
  return (socket) => {
    const t = now();
    const liste = (je.get(socket) ?? []).filter((x) => t - x < 86_400_000);
    if (liste.filter((x) => t - x < 60_000).length >= perMinute || liste.length >= perDay) { je.set(socket, liste); return false; }
    liste.push(t); je.set(socket, liste);
    return true;
  };
}

const send = (res, status, body) => {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
};
const fehlerRumpf = (status, message) => ({ error: { code: status, message: `Mail-Entwurfsdienst: ${String(message).slice(0, 300)}` } });

/**
 * @param {{ config: ReturnType<typeof validateServiceConfig>, getToken: (mailbox: string, scope: string) => Promise<string>,
 *   fetchImpl?: typeof fetch, deleteImpl?: Function, audit?: (e: object) => void, now?: () => number }} o
 * @returns {{ handle: (req, res, ctx: { socket: string }) => Promise<void> }}
 */
export function createMailService({ config, getToken, fetchImpl = fetch, deleteImpl, audit = (e) => process.stdout.write(`${JSON.stringify(e)}\n`), now = Date.now }) {
  if (!config?.domains) throw new Error('createMailService: config fehlt (validateServiceConfig)');
  if (typeof getToken !== 'function') throw new Error('createMailService: getToken fehlt');
  const darfLoeschen = deleteLimiter(config.draftDeletes, now);

  async function route(req, ctx) {
    const method = String(req.method ?? '').toUpperCase();
    const u = new URL(req.url ?? '/', 'http://mail-service');
    const m = /^\/gmail\/v1\/users\/([^/]+)\/(.+)$/.exec(u.pathname);
    if (!m) throw new Absage(404, 'Weg unbekannt (nur /gmail/v1/users/<postfach>/…)');
    const rest = m[2];
    // Weg fürs Protokoll: IDs nach messages/threads/drafts/attachments als <id>, sonst nur unbedenkliche Zeichen
    const teile = rest.split('/');
    const info = { route: teile.map((x, i) => (i > 0 && /^(messages|threads|drafts|attachments)$/.test(teile[i - 1]) ? '<id>' : x.replace(/[^A-Za-z0-9_%.-]/g, '').slice(0, 40))).join('/'), mailbox: null };
    ctx.info = info;
    // Versand-Pfade in jeder Schreibweise zuerst (auch kodiert), dann die feste Liste
    try { assertNoSend(rest); assertNoSend(m[1]); } catch (e) { if (e instanceof GmailSendBlockedError) throw new Absage(403, 'Senden gibt es hier nicht'); throw e; }
    info.mailbox = mailboxOf(m[1], config);
    const params = paramsOf(u.searchParams);

    if (method === 'GET' && READ_ROUTE.test(rest)) {
      const token = await getToken(info.mailbox, GMAIL_READONLY);
      return { status: 200, body: await gmailGet({ token, mailbox: info.mailbox, path: rest, params, fetchImpl }) };
    }
    const d = DRAFT_ROUTE.exec(rest);
    if (!d) throw new Absage(403, `${method} ${info.route} gibt es hier nicht (nur Lesen und Entwürfe)`);
    const draftId = d[2] ?? null;
    if (method === 'GET') {
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      return { status: 200, body: await serviceDraftsGet({ token, mailbox: info.mailbox, draftId, params, fetchImpl }) };
    }
    if (Object.keys(params).length) throw new Absage(400, 'Entwürfe schreiben ohne Abfrageparameter');
    if ((method === 'POST' && !draftId) || (method === 'PUT' && draftId)) {
      const body = draftBody(await readBody(req), draftId);
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      const r = await gmailPost({ token, mailbox: info.mailbox, method, path: rest, body, fetchImpl });
      return { status: r.status, body: await r.json().catch(() => fehlerRumpf(502, 'Antwort von Gmail ohne JSON')) };
    }
    if (method === 'DELETE' && draftId) {
      if (!darfLoeschen(ctx.socket)) throw new Absage(429, `höchstens ${config.draftDeletes.perMinute} Entwürfe je Minute und ${config.draftDeletes.perDay} je Tag löschen; nichts gelöscht`);
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      const r = await serviceDraftDelete({ token, mailbox: info.mailbox, draftId, ...(deleteImpl ? { deleteImpl } : {}) });
      if (r.ok) return { status: 204, body: null };
      return { status: r.status, body: await r.json().catch(() => fehlerRumpf(502, `Gmail ${r.status} ohne JSON; Entwurf evtl. gelöscht`)) };
    }
    throw new Absage(405, `${method} auf ${info.route} gibt es hier nicht`);
  }

  async function handle(req, res, ctx = { socket: 'unbekannt' }) {
    const t0 = now();
    const c = { socket: String(ctx.socket), info: null };
    let status;
    try {
      const r = await route(req, c);
      status = r.status;
      if (r.body == null) { res.writeHead(status); res.end(); } else send(res, status, r.body);
    } catch (e) {
      if (e instanceof Absage) status = e.status;
      else if (e instanceof GmailReadError && e.status) status = e.status >= 400 && e.status < 600 ? e.status : 502;
      else status = e instanceof GmailReadError ? 502 : 500;
      send(res, status, fehlerRumpf(status, e instanceof Absage || e instanceof GmailReadError ? e.message : 'interner Fehler'));
    } finally {
      // Rest eines nicht gelesenen Rumpfs verwerfen, damit die Verbindung sauber endet
      req.resume?.();
      audit({
        time: new Date(t0).toISOString(), socket: c.socket,
        caller: String(req.headers?.['x-caller'] ?? '').replace(CALLER_RE, '').slice(0, 60) || null,
        method: String(req.method ?? '').slice(0, 10), route: c.info?.route?.slice(0, 120) ?? null, mailbox: c.info?.mailbox ?? null,
        status, ms: now() - t0,
      });
    }
  }
  return { handle };
}
