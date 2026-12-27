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
// Weg, Postfach, Status, Dauer, bei unklarer Antwort von Gmail (3xx, 421) deren Status. Kein Inhalt, kein Suchtext, keine Empfänger.

import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';
import { GmailBlockedError, GmailReadError, assertBalancedQuery, assertNoSend, checkServiceDraftsGet, gmailGet, historyParams, gmailPost, isUnclearStatus, networkFailure, serviceDraftDelete, serviceDraftsGet, GMAIL_COMPOSE, GMAIL_READONLY, GmailSendBlockedError } from '../gmail.js';

const LABEL_RE = /^[a-z0-9-]{3,40}$/;
const DOMAIN_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const EMAIL_RE = /^[a-z0-9._%+-]{1,64}@([a-z0-9-]+(\.[a-z0-9-]+)+)$/;
const ID = '[A-Za-z0-9_-]{1,200}';
const READ_ROUTE = new RegExp(`^(profile|labels|history|messages|messages/${ID}|messages/${ID}/attachments/[A-Za-z0-9_-]{1,1000}|threads/${ID})$`);
// Eine Entwurfs-ID „s:<Ziffern>“ (S582) kommt mit kodiertem Doppelpunkt an; keine andere Kodierung passt. Die dekodierte ID
// prüft gmail.js noch einmal
const DRAFT_ROUTE = new RegExp(`^drafts(/(${ID}|s(?::|%3[Aa])[0-9]{1,198}))?$`);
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
  if (!Number.isInteger(perDay) || perDay < perMinute || perDay > 50) throw f('draftDeletes.perDay perMinute–50');
  return Object.freeze({
    domains: Object.freeze(domains), blockedLabel: c.blockedLabel,
    requireLabel: c.requireLabel ?? true, blockSecurityContent: c.blockSecurityContent ?? true,
    draftDeletes: Object.freeze({ perMinute, perDay }),
  });
}

class Absage extends Error {
  constructor(status, message, gmailStatus = null) { super(message); this.status = status; this.gmailStatus = gmailStatus; }
}

/**
 * Aufruf an Gmail: 3xx und 421 werden 502 mit dem Status und fester Meldung (S569), eine abgebrochene Verbindung 502 und die
 * Zeitgrenze 504 (S573); nie Gmails Text, Zieladresse oder der Text des Fehlers. Nur um Gmail-Aufrufe legen, nicht um den
 * Token-Abruf: Dessen Fehler sagt nichts über den Entwurf.
 */
async function vonGmail(aufruf, folge) {
  const pruefen = (s) => { if (isUnclearStatus(s)) throw new Absage(502, `Gmail antwortet ${s}; ${folge}`, s); };
  let r;
  try { r = await aufruf; } catch (e) {
    pruefen(e?.status);
    const netz = networkFailure(e);
    if (netz === 'timeout') throw new Absage(504, `Gmail antwortet nicht rechtzeitig; ${folge}`);
    if (netz) throw new Absage(502, `Verbindung zu Gmail abgebrochen; ${folge}`);
    throw e;
  }
  pruefen(r?.status);
  return r;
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
    const teile = []; let n = 0; let zuGross = false;
    // Zu groß: weiterlesen und verwerfen statt die Verbindung zu kappen, damit die 413 beim Aufrufer ankommt (Codex S560 H3)
    req.on('data', (c) => { n += c.length; if (n > BODY_MAX) zuGross = true; else teile.push(c); });
    req.on('end', () => (zuGross ? fehler(new Absage(413, 'Rumpf zu groß; nichts angelegt')) : ok(Buffer.concat(teile).toString('utf8'))));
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

/**
 * Gleitende Grenze je Socket: höchstens perMinute in 60 s und perDay in 24 h. Mit statePath übersteht der Stand einen
 * Neustart (Codex S560 B4): eine JSON-Datei { <socket>: [Zeitpunkte] }, vor jedem Löschen geschrieben (tmp + rename).
 * Ist sie unlesbar, wird nichts gelöscht (fail-closed).
 */
function deleteLimiter({ perMinute, perDay }, now, statePath = null) {
  const je = new Map();
  let geladen = !statePath;
  const laden = () => {
    if (geladen) return;
    let roh = null;
    try { roh = fs.readFileSync(statePath, 'utf8'); } catch (e) { if (e?.code !== 'ENOENT') throw new Absage(503, 'Zähler für Löschungen nicht lesbar; nichts gelöscht'); }
    if (roh != null) {
      let j;
      try { j = JSON.parse(roh); } catch { throw new Absage(503, 'Zähler für Löschungen kaputt; nichts gelöscht'); }
      // falsche Form zählt wie kaputt, nie als leerer Zähler (Fable S560)
      if (!j || typeof j !== 'object' || Array.isArray(j) || Object.values(j).some((v) => !Array.isArray(v) || v.some((x) => !Number.isFinite(x)))) {
        throw new Absage(503, 'Zähler für Löschungen kaputt; nichts gelöscht');
      }
      for (const [k, v] of Object.entries(j)) je.set(k, v);
    }
    geladen = true;
  };
  const sichern = () => {
    if (!statePath) return;
    const tmp = `${statePath}.${process.pid}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(je)), { mode: 0o600 });
      fs.renameSync(tmp, statePath);
    } catch { throw new Absage(503, 'Zähler für Löschungen nicht schreibbar; nichts gelöscht'); }
  };
  return (socket) => {
    laden();
    const t = now();
    const liste = (je.get(socket) ?? []).filter((x) => t - x < 86_400_000);
    if (liste.filter((x) => t - x < 60_000).length >= perMinute || liste.length >= perDay) { je.set(socket, liste); return false; }
    liste.push(t); je.set(socket, liste);
    sichern();
    return true;
  };
}

const send = (res, status, body) => {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
};
/**
 * Fehler in Gmails Form ({ error: { code, message } }), dazu was der Dienst geprüft hat (Codex S560 B2): notFound als
 * Gmails eigenes NOT_FOUND (nur wenn Gmail es so gemeldet hat), blocked, code, scope und gmailStatus (S569) in error.mailService.
 */
const fehlerRumpf = (status, message, e = null) => ({
  error: {
    code: status, message: `Mail-Entwurfsdienst: ${String(message).slice(0, 300)}`,
    ...(e?.notFound === true && status === 404 ? { status: 'NOT_FOUND', errors: [{ domain: 'global', reason: 'notFound' }] } : {}),
    mailService: {
      ...(e instanceof GmailBlockedError || e?.blocked === true ? { blocked: true } : {}),
      ...(typeof e?.code === 'string' && /^GMAIL_[A-Z_]+$/.test(e.code) ? { code: e.code } : {}),
      ...(e?.scope === true ? { scope: true } : {}),
      ...(e instanceof Absage && e.gmailStatus ? { gmailStatus: e.gmailStatus } : {}),
    },
  },
});

/**
 * @param {{ config: ReturnType<typeof validateServiceConfig>, getToken: (mailbox: string, scope: string) => Promise<string>,
 *   fetchImpl?: typeof fetch, deleteImpl?: Function, audit?: (e: object) => void, now?: () => number }} o
 * @returns {{ handle: (req, res, ctx: { socket: string }) => Promise<void> }}
 */
export function createMailService({ config, getToken, fetchImpl = fetch, deleteImpl, audit = (e) => process.stdout.write(`${JSON.stringify(e)}\n`), now = Date.now, statePath = null }) {
  if (!config?.domains) throw new Error('createMailService: config fehlt (validateServiceConfig)');
  if (typeof getToken !== 'function') throw new Error('createMailService: getToken fehlt');
  if (statePath != null && !path.isAbsolute(statePath)) throw new Error('createMailService: statePath muss absolut sein');
  const darfLoeschen = deleteLimiter(config.draftDeletes, now, statePath);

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
      if (rest === 'messages') {                                // vor dem Token (Codex S560 B3)
        if (Array.isArray(params.q)) throw new Absage(400, 'q nur einmal');
        try { assertBalancedQuery(params.q); } catch (e) { throw new Absage(400, e.message); }
      }
      if (rest === 'history') {                                 // vor dem Token (Fable S560 B3)
        try { historyParams(params); } catch (e) { throw new Absage(400, e.message); }
      }
      const token = await getToken(info.mailbox, GMAIL_READONLY);
      return { status: 200, body: await vonGmail(gmailGet({ token, mailbox: info.mailbox, path: rest, params, fetchImpl }), 'nichts gelesen') };
    }
    const d = DRAFT_ROUTE.exec(rest);
    if (!d) throw new Absage(403, `${method} ${info.route} gibt es hier nicht (nur Lesen und Entwürfe)`);
    const draftId = d[2] == null ? null : decodeURIComponent(d[2]);
    if (method === 'GET') {
      checkServiceDraftsGet({ draftId, params });               // vor dem Token (Codex S560 B3)
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      // die Label-Liste braucht einen Lese-Scope (Codex S560 B1); nur geholt, wenn der Entwurf Labels trägt
      const labelToken = draftId == null ? token : await getToken(info.mailbox, GMAIL_READONLY);
      return { status: 200, body: await vonGmail(serviceDraftsGet({ token, labelToken, mailbox: info.mailbox, draftId, params, fetchImpl }), 'nichts gelesen') };
    }
    if (Object.keys(params).length) throw new Absage(400, 'Entwürfe schreiben ohne Abfrageparameter');
    if ((method === 'POST' && !draftId) || (method === 'PUT' && draftId)) {
      const body = draftBody(await readBody(req), draftId);
      // Ersetzen überschreibt einen Entwurf unwiederbringlich: zählt wie Löschen (Fable S560, Grenze 5/50 je Socket)
      if (method === 'PUT' && !darfLoeschen(ctx.socket)) throw new Absage(429, `höchstens ${config.draftDeletes.perMinute} Entwürfe je Minute und ${config.draftDeletes.perDay} je Tag löschen oder ersetzen; nichts geändert`);
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      const r = await vonGmail(gmailPost({ token, mailbox: info.mailbox, method, path: draftId ? `drafts/${draftId}` : 'drafts', body, fetchImpl }), `Entwurf evtl. ${draftId ? 'ersetzt' : 'angelegt'}, nicht wiederholen`);
      return { status: r.status, body: await r.json().catch(() => fehlerRumpf(502, 'Antwort von Gmail ohne JSON')) };
    }
    if (method === 'DELETE' && draftId) {
      if (!darfLoeschen(ctx.socket)) throw new Absage(429, `höchstens ${config.draftDeletes.perMinute} Entwürfe je Minute und ${config.draftDeletes.perDay} je Tag löschen; nichts gelöscht`);
      const token = await getToken(info.mailbox, GMAIL_COMPOSE);
      const r = await vonGmail(serviceDraftDelete({ token, mailbox: info.mailbox, draftId, ...(deleteImpl ? { deleteImpl } : {}) }), 'Entwurf evtl. gelöscht, nicht wiederholen');
      if (r.ok) return { status: 204, body: null };
      return { status: r.status, body: await r.json().catch(() => fehlerRumpf(502, `Gmail ${r.status} ohne JSON; Entwurf evtl. gelöscht`)) };
    }
    throw new Absage(405, `${method} auf ${info.route} gibt es hier nicht`);
  }

  async function handle(req, res, ctx = { socket: 'unbekannt' }) {
    const t0 = now();
    const c = { socket: String(ctx.socket), info: null };
    let status; let gmailStatus = null;
    try {
      const r = await route(req, c);
      status = r.status;
      if (r.body == null) { res.writeHead(status); res.end(); } else send(res, status, r.body);
    } catch (e) {
      if (e instanceof Absage) { status = e.status; gmailStatus = e.gmailStatus; }
      else if (e instanceof GmailReadError && e.status) status = e.status >= 400 && e.status < 600 ? e.status : 502;
      else status = e instanceof GmailReadError ? 502 : 500;
      if (!res.headersSent) send(res, status, fehlerRumpf(status, e instanceof Absage || e instanceof GmailReadError ? e.message : 'interner Fehler', e));
      else res.destroy();
    } finally {
      // Rest eines nicht gelesenen Rumpfs verwerfen, damit die Verbindung sauber endet
      req.resume?.();
      try { audit({
        time: new Date(t0).toISOString(), socket: c.socket,
        caller: String(req.headers?.['x-caller'] ?? '').replace(CALLER_RE, '').slice(0, 60) || null,
        method: String(req.method ?? '').slice(0, 10), route: c.info?.route?.slice(0, 120) ?? null, mailbox: c.info?.mailbox ?? null,
        status, ...(gmailStatus ? { gmailStatus } : {}), ms: now() - t0,
      }); } catch { /* Protokoll nicht schreibbar: Antwort ist schon raus, Dienst läuft weiter (Codex S560 H2) */ }
    }
  }
  return { handle };
}
