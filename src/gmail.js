// Gmail-Zugang mit Wächter (access-client). Legt nur ENTWÜRFE an und sendet nie: Senden macht ein Mensch in Gmail.
// Lesen nur über feste GET-Pfade; Sicherheitsmails (ein konfiguriertes Label, siehe configureGmailGuard) gesperrt.
// Keine Fremd-Abhängigkeiten (Node ≥ 22, natives fetch).

import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import https from 'node:https';
import { getAccessToken } from './google-auth.js';
import { isSecurityMail, securityExclusionQuery } from './security-mail.js';
import { isServiceToken, mailServiceFetch } from './mail-service/client.js';

// ---------------------------------------------------------------------------------------------
// Versand-Sperre: die Entwurfs-Regel im Code erzwingen.
//
// Scope für Entwürfe. Achtung: Laut Google-Doku (Authorization scopes, Stand 19.10.2026) erlaubt
// gmail.compose auch das Senden, über drafts.send und messages.send; dasselbe gilt für gmail.modify und
// https://mail.google.com/. Einen Scope „nur Entwürfe“ gibt es nicht. Gewählt ist er trotzdem, weil
// drafts.create und drafts.update ihn brauchen.
// Senden ist deshalb im Code gesperrt, nicht über den Scope: jeder Gmail-Aufruf aus diesem Modul läuft
// durch assertNoSend(), und test/gmail-send-guard.test.mjs verbietet Versand-Endpunkte im ganzen Paket.
// Versand nur per Klick eines Menschen in Gmail.
export const GMAIL_COMPOSE = 'https://www.googleapis.com/auth/gmail.compose';

const GMAIL_USERS = 'https://gmail.googleapis.com/gmail/v1/users/';
/** Text der Versand-Sperre, solange der Aufrufer keinen eigenen setzt (configureGmailGuard sendBlockedReason). */
export const SEND_BLOCKED_DEFAULT = 'Versand gesperrt, nur Entwürfe (Senden macht ein Mensch in Gmail)';

// Einmalige Konfiguration des Wächters je Prozess (Sperr-Label für Sicherheitsmails, Text der Versand-Sperre). Die
// Werte gehören dem nutzenden Repo, nicht dem Paket. Ein zweiter Aufruf mit anderen Werten wirft: Kein Modul kann
// die Sperre eines anderen still umstellen. Ohne Sperr-Label liest kein Inhaltspfad (fail-closed).
let guard = null;
const LABEL_RE = /^[a-z0-9-]{3,40}$/;

/**
 * @param {{ blockedLabel: string, sendBlockedReason?: string, requireLabel?: boolean }} cfg  blockedLabel normalisiert
 *   (klein, „-“ statt Leerzeichen), so wie Gmail es in der Suche schreibt (label:<name>). requireLabel: Fehlt das Label
 *   im Postfach, liest kein Inhaltspfad (sonst nur eine Warnung im Log und weiterlesen, wie bisher für Jobs).
 *   blockSecurityContent: zusätzlich Mails mit den Merkmalen der Sicherheits-Filter sperren, auch ohne Label (ältere
 *   Mails, die vor dem Filter kamen; Liste src/security-mail.js): Suche schließt sie aus, Mail/Verlauf/Anhang werden
 *   vor dem Inhalt an From und Subject geprüft.
 * @returns {{ blockedLabel: string, sendBlockedReason: string, requireLabel: boolean, blockSecurityContent: boolean }}
 */
export function configureGmailGuard({ blockedLabel, sendBlockedReason = SEND_BLOCKED_DEFAULT, requireLabel = false, blockSecurityContent = false } = {}) {
  if (typeof blockedLabel !== 'string' || !LABEL_RE.test(blockedLabel)) throw new Error('configureGmailGuard: blockedLabel fehlt oder ist ungültig (a–z, 0–9, „-“, 3–40 Zeichen)');
  if (typeof sendBlockedReason !== 'string' || sendBlockedReason.length < 5 || sendBlockedReason.length > 200 || /[\r\n]/.test(sendBlockedReason)) throw new Error('configureGmailGuard: sendBlockedReason muss eine Zeile mit 5–200 Zeichen sein');
  if (typeof requireLabel !== 'boolean') throw new Error('configureGmailGuard: requireLabel muss true oder false sein');
  if (typeof blockSecurityContent !== 'boolean') throw new Error('configureGmailGuard: blockSecurityContent muss true oder false sein');
  const neu = Object.freeze({ blockedLabel, sendBlockedReason, requireLabel, blockSecurityContent });
  if (guard && (guard.blockedLabel !== neu.blockedLabel || guard.sendBlockedReason !== neu.sendBlockedReason || guard.requireLabel !== neu.requireLabel || guard.blockSecurityContent !== neu.blockSecurityContent)) {
    throw new Error('configureGmailGuard: Wächter ist in diesem Prozess schon anders konfiguriert');
  }
  guard ??= neu;
  return guard;
}
/** Aktuelle Konfiguration oder null. */
export const gmailGuardConfig = () => guard;
function blockedLabel() {
  if (!guard) throw new GmailReadError('Gmail: Sperr-Label für Sicherheitsmails nicht konfiguriert (configureGmailGuard); nichts gelesen');
  return guard.blockedLabel;
}

export class GmailSendBlockedError extends Error {
  constructor(detail) { super(`Gmail: ${guard?.sendBlockedReason ?? SEND_BLOCKED_DEFAULT}. Abgelehnt: ${String(detail).slice(0, 120)}`); this.name = 'GmailSendBlockedError'; }
}

/**
 * Wirft, wenn ein Pfad (relativ zu users/<Postfach>/) zu einem Versand-Endpunkt führen könnte: ein Pfadteil
 * „send“ oder „sendAs“, auch URL-kodiert oder in anderer Schreibweise, Pfade mit „..“ oder eine volle URL.
 * Prüft den Pfad so, wie er gebaut wurde, damit auch dynamisch zusammengesetzte Pfade nicht durchrutschen.
 */
export function assertNoSend(path) {
  const raw = String(path ?? '');
  let decoded = raw;
  // Mehrfach kodiert (%252F) zählt auch: bis zu drei Runden dekodieren; was sich nicht dekodieren lässt, ist verdächtig.
  for (let i = 0; i < 3; i++) {
    let next;
    try { next = decodeURIComponent(decoded); } catch { throw new GmailSendBlockedError(`${raw} (nicht dekodierbar)`); }
    if (next === decoded) break;
    decoded = next;
  }
  const p = decoded.toLowerCase();
  if (/[a-z][a-z0-9+.-]*:\/\//.test(p) || p.startsWith('/') || /(^|[/\\])\.\.([/\\]|$)/.test(p)) throw new GmailSendBlockedError(`${raw} (nur relative Pfade)`);
  const segments = p.split(/[/\\?#:;]/);
  if (segments.some((s) => s === 'send' || s.startsWith('sendas'))) throw new GmailSendBlockedError(raw);
  return raw;
}

/**
 * Entwurfs-ID als Regex-Quelltext, ohne eigene Gruppe. Neben der üblichen Form nennt Gmail für manche Entwürfe „s:<Ziffern>“
 * (S582, am echten Postfach gemessen 27.12.2026; woher sie kommt, ist nicht belegt). Nur diese Form kommt dazu, und nur
 * für Entwürfe: Nachrichten- und Verlaufs-IDs prüft GMAIL_ID_RE.
 */
const DRAFT_ID = '(?:[A-Za-z0-9_-]{1,200}|s:[0-9]{1,198})';
const DRAFT_ID_RE = new RegExp(`^${DRAFT_ID}$`);

// Schreibende Pfade: nur Entwürfe anlegen (drafts) und ändern (drafts/<id>). Alles andere ist ein neuer
// Zweck und braucht eine bewusste Änderung hier, nicht nur einen neuen Aufruf.
const WRITE_PATH = new RegExp(`^drafts(?:/${DRAFT_ID})?$`);
/** Geprüfter Pfad für die Adresse, je Teil kodiert: „s:1“ geht als „s%3A1“ hinaus, wie bei Googles eigenem Client. */
const urlPath = (path) => String(path).split('/').map(encodeURIComponent).join('/');
const WRITE_METHODS = new Set(['POST', 'PUT']);

// Wer wissen muss, ob schon geschrieben wurde (access-mail, S361), hängt sich hier ein statt an fetchImpl: Mit
// ACCESS_MAIL_SERVICE geht der Aufruf an fetchImpl vorbei. Je Aufrufkette, nicht je Prozess.
const draftWrites = new AsyncLocalStorage();
/** `fn` ausführen; `onWrite` läuft darin direkt vor jedem Absenden an drafts (POST) bzw. drafts/<id> (PUT). */
export const watchDraftWrites = (onWrite, fn) => draftWrites.run(onWrite, fn);

// Ist f Nodes eigenes fetch? Dann schreibt sendDraftOnce. Jedes andere, auch ein ersetztes globales fetch, bleibt der Transport
// (Tests, eigene Hüllen). Erkannt am Quelltext, nicht durch Vergleich mit globalThis.fetch: Das kann beim Laden oder beim Aufruf
// eine Attrappe sein (Codex PR #29 B1). Den internen Pfad kann nur Node laden (gleich in v22, v24 und main, Stand 27.12.2026);
// ändert Node ihn, werden die Tests in test/draft-send-once.test.mjs rot.
const isNodeFetch = (f) => typeof f === 'function' && Function.prototype.toString.call(f).includes('internal/deps/undici');

/** Weiterleitung und 421 belegen nicht, dass nichts geschrieben ist (S566): Ausgang unklar. */
export const isUnclearStatus = (status) => (status >= 300 && status < 400) || status === 421;

/**
 * Hat ein Gmail-Aufruf keine (ganze) Antwort bekommen? 'timeout' (Zeitgrenze), 'connection' (Verbindung) oder null: anderer
 * Fehler, etwa im eigenen Code (S573, für den Mail-Entwurfsdienst). Der einzige Abbruchgrund hier ist die Zeitgrenze.
 */
export function networkFailure(e) {
  if (e instanceof GmailReadError) return e.network;
  const codes = [e?.code, e?.cause?.code].filter((c) => typeof c === 'string');
  // ETIMEDOUT meldet das System, UND_ERR_…_TIMEOUT Nodes fetch (eigene Grenze, etwa 10 s für den Verbindungsaufbau)
  if ([e?.name, e?.cause?.name].some((n) => n === 'TimeoutError' || n === 'AbortError') || codes.some((c) => /^(ETIMEDOUT|UND_ERR_\w+_TIMEOUT)$/.test(c))) return 'timeout';
  return codes.length ? 'connection' : null;
}

/**
 * Die gemeinsame Hülle für schreibende Gmail-Aufrufe (createDraft, createCheckedDraft; updateCheckedDraft mit PUT
 * drafts/<id>).
 * Lehnt Versand-Pfade ab, bevor irgendetwas gesendet wird, und erlaubt nur die Entwurfs-Pfade.
 * Genau eine Anfrage (S566): Der Standard-Transport ist sendDraftOnce, nicht fetch. Weiterleitung und 421 belegen nicht, dass
 * nichts geschrieben ist; sie werfen (`status`), weil Aufrufer jede andere Antwort unter 500 als „nicht angelegt“ werten.
 * Mit eigenem fetchImpl gehen Weiterleitungen über `redirect: 'manual'` aus; eine Wiederholung bei 421 darin nicht.
 * @returns {Promise<{ ok: boolean, status: number, json: () => Promise<any> }>} die Antwort (mit eigenem fetchImpl dessen
 *   Antwort); Fehlerbehandlung macht der Aufrufer.
 */
export async function gmailPost({ token, mailbox = 'me', path, body, method = 'POST', fetchImpl = fetch, timeoutMs = 30_000 }) {
  assertNoSend(path);
  assertNoSend(mailbox);
  const m = String(method).toUpperCase();
  if (!WRITE_METHODS.has(m)) throw new Error(`Gmail: Methode ${m} nicht erlaubt (nur POST/PUT für Entwürfe)`);
  if (!WRITE_PATH.test(String(path))) throw new Error(`Gmail: schreibender Pfad „${String(path).slice(0, 80)}“ nicht erlaubt (nur drafts, drafts/<id>)`);
  if (!token) throw new Error('Gmail: kein Zugangstoken');
  const url = `${GMAIL_USERS}${encodeURIComponent(mailbox)}/${urlPath(path)}`;
  draftWrites.getStore()?.();
  const senden = isServiceToken(token) ? mailServiceFetch : isNodeFetch(fetchImpl) ? sendDraftOnce : fetchImpl;
  const res = await senden(url, {
    method: m,
    redirect: 'manual',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (isUnclearStatus(res.status)) {
    throw Object.assign(new Error(`Gmail: API ${res.status}, Ausgang unklar`, { cause: { code: `HTTP_${res.status}` } }), { status: res.status });
  }
  return res;
}

// Löschen: einziger Weg, bewusst neben gmailPost und nicht exportiert. Der Pfad entsteht hier aus der Entwurfs-ID, eine
// Methode oder ein Pfad ist nicht übergebbar; Mails, Verläufe, Papierkorb und Sammel-Löschen sind damit unerreichbar.
// drafts.delete löscht sofort und endgültig (kein Papierkorb) und braucht nur gmail.compose.
const ANSWER_MAX = 64 * 1024; // so viel einer Antwort wird behalten; mehr ist keine Gmail-Antwort auf ein Löschen
const DRAFT_ANSWER_MAX = 16 * 1024 * 1024; // Antwort auf Anlegen/Ändern: nur gegen Unsinn, vorher (fetch) ohne Grenze

/**
 * Genau eine Anfrage an genau diese Adresse. Nicht fetch: Das folgt Weiterleitungen (307 → zweites Löschen auf einem anderen
 * Ziel, zweiter Entwurf) und wiederholt bei 421 von selbst, was sich nicht abschalten lässt (Codex PR #25). node:https tut
 * beides nie; `agent: false` nimmt dazu eine frische Verbindung. Eine abgebrochene Antwort ist ein Fehler, nie eine leere
 * Antwort.
 */
function requestOnce(url, { method, headers, signal, body, answerMax = ANSWER_MAX }) {
  return new Promise((ok, fehler) => {
    const req = https.request(url, { method, headers, signal, agent: false }, (res) => {
      const teile = [];
      let laenge = 0;
      res.on('data', (c) => { if (laenge < answerMax) teile.push(c); laenge += c.length; });
      res.on('error', fehler);
      res.on('end', () => ok({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, json: async () => JSON.parse(Buffer.concat(teile).toString('utf8')) }));
    });
    req.on('error', fehler);
    req.end(body);
  });
}

/** requestOnce für Entwürfe; Fehler in der Form von fetch (Aufrufer lesen e.cause.code bzw. bei Zeitüberschreitung e.name). */
async function sendDraftOnce(url, { method, headers, signal, body }) {
  try {
    return await requestOnce(url, { method, headers, signal, body, answerMax: DRAFT_ANSWER_MAX });
  } catch (e) {
    if (signal.aborted) throw signal.reason;
    throw new TypeError('fetch failed', { cause: e });
  }
}

function gmailDeleteDraft({ token, mailbox, draftId, deleteImpl, signal = AbortSignal.timeout(30_000) }) {
  if (!token) throw new Error('Gmail: kein Zugangstoken');
  if (typeof draftId !== 'string' || !DRAFT_ID_RE.test(draftId)) throw new Error('Gmail: Entwurfs-ID ungültig');
  const path = `drafts/${draftId}`;
  assertNoSend(path);
  assertNoSend(mailbox);
  return (isServiceToken(token) ? mailServiceFetch : deleteImpl)(`${GMAIL_USERS}${encodeURIComponent(mailbox)}/${urlPath(path)}`, {
    method: 'DELETE', headers: { Authorization: `Bearer ${token}` }, signal,
  });
}

// RFC 2047 encode a header value only if it contains non-ASCII.
function encodeHeader(value) {
  // eslint-disable-next-line no-control-regex
  if (/^[\x00-\x7F]*$/.test(value)) return value;
  return '=?UTF-8?B?' + Buffer.from(value, 'utf8').toString('base64') + '?=';
}

/** An Komma/Semikolon trennen, aber nicht in Anführungszeichen („"Doe, Jane" <j@x>“). */
function splitAddressList(t) {
  const out = []; let cur = ''; let quoted = false; let esc = false;
  for (const ch of String(t ?? '')) {
    // \" in einer quoted-string ist ein Zeichen, kein Ende (Codex S123 #2)
    if (esc) esc = false; else if (quoted && ch === '\\') esc = true; else if (ch === '"') quoted = !quoted;
    if (!quoted && (ch === ',' || ch === ';')) { out.push(cur); cur = ''; } else cur += ch;
  }
  out.push(cur);
  return out;
}

// RFC 2047 für Anzeigenamen (S123 „Mail-Weg Nacharbeiten“): „Jörg Müller <jm@x.de>“ stand roh als UTF-8 im To-Kopf.
// Kodiert wird nur der Name (ohne Anführungszeichen), die Adresse bleibt lesbar. Je encoded-word höchstens 45 Bytes
// (60 Zeichen Base64, unter der Grenze von 75), ohne ein Zeichen zu zerteilen.
function encodedWords(text) {
  const words = []; let cur = '';
  for (const ch of text) {
    if (cur && Buffer.byteLength(cur + ch, 'utf8') > 45) { words.push(cur); cur = ''; }
    cur += ch;
  }
  if (cur) words.push(cur);
  return words.map((w) => `=?UTF-8?B?${Buffer.from(w, 'utf8').toString('base64')}?=`).join(' ');
}
function encodeAddress(a) {
  const m = /^(.*?)\s*<([^<>]+)>$/.exec(a);
  // eslint-disable-next-line no-control-regex
  if (!m || /^[\x00-\x7F]*$/.test(m[1])) return a;
  const name = m[1].trim().replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1');
  return `${encodedWords(name)} <${m[2]}>`;
}
/** Adressliste für To/Cc: String (mit Komma/Semikolon) oder Array → kodierte, mit „, “ verbundene Liste. */
export function encodeAddressHeader(v) {
  return (Array.isArray(v) ? v : splitAddressList(v)).map((e) => String(e || '').trim()).filter(Boolean).map(encodeAddress).join(', ');
}

// cc: string oder Array; leere Werte werden verworfen, damit kein "Cc: " entsteht.
export function normalizeCc(cc) {
  const list = Array.isArray(cc) ? cc : splitAddressList(cc || '');
  return list.map((e) => String(e || '').trim()).filter(Boolean);
}

/** Message-ID-Liste für In-Reply-To/References: nur `<…>`-Werte ohne Zeilenumbruch (keine Kopfzeilen-Injektion). */
const MSGID_RE = /^<[^<>\s\r\n]{3,250}>$/;
export function msgIdList(v) {
  const ids = String(v ?? '').split(/\s+/).filter(Boolean);
  return ids.filter((x) => MSGID_RE.test(x)).slice(-20).join(' ');
}

/**
 * MIME einer HTML-Mail. `reply`: { inReplyTo, references } für eine Antwort im selben Gmail-Thread (RFC 2822
 * In-Reply-To/References); ungültige Werte fallen still weg.
 */
export function buildMime(to, subject, htmlBody, cc, reply = null) {
  const body64 = Buffer.from(htmlBody, 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n');
  const ccList = normalizeCc(cc);
  const headers = [`To: ${encodeAddressHeader(to)}`];
  if (ccList.length) headers.push(`Cc: ${encodeAddressHeader(ccList)}`);
  const irt = msgIdList(reply?.inReplyTo).split(' ').at(-1);
  if (irt) headers.push(`In-Reply-To: ${irt}`);
  const refs = msgIdList(reply?.references);
  if (refs) headers.push(`References: ${refs}`);
  headers.push(
    `Subject: ${encodeHeader(subject)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
  );
  return headers.join('\r\n') + '\r\n\r\n' + body64;
}

const b64Lines = (buf) => Buffer.from(buf).toString('base64').replace(/(.{76})/g, '$1\r\n');
// RFC 2231: Dateiname als UTF-8 mit Prozent-Kodierung (auch ' ( ) *), dazu eine ASCII-Fassung für alte Programme.
const rfc2231 = (n) => encodeURIComponent(n).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const asciiName = (n) => n.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
/** Höchstens so viele Bytes Anhänge je Entwurf (Gmail nimmt bis 25 MB je Mail, base64 macht ein Drittel mehr). */
export const DRAFT_ATTACH_MAX = 15 * 1024 * 1024;

/**
 * MIME eines Entwurfs: Text (text/plain) oder HTML, optional Anhänge (multipart/mixed). `attachments`:
 * [{ filename, mime, bytes }]. Kopfzeilen wie buildMime (To, Cc, In-Reply-To/References, Subject).
 */
export function buildDraftMime({ to, cc, subject, html = null, text = null, attachments = [], reply = null }) {
  if ((html == null) === (text == null)) throw new Error('Gmail-Entwurf: genau eins von html oder text');
  const ccList = normalizeCc(cc);
  const headers = [`To: ${encodeAddressHeader(to)}`];
  if (ccList.length) headers.push(`Cc: ${encodeAddressHeader(ccList)}`);
  const irt = msgIdList(reply?.inReplyTo).split(' ').at(-1);
  if (irt) headers.push(`In-Reply-To: ${irt}`);
  const refs = msgIdList(reply?.references);
  if (refs) headers.push(`References: ${refs}`);
  headers.push(`Subject: ${encodeHeader(subject)}`, 'MIME-Version: 1.0');
  const bodyType = `Content-Type: text/${html != null ? 'html' : 'plain'}; charset="UTF-8"`;
  const body = b64Lines(Buffer.from(html ?? text, 'utf8'));
  if (!attachments.length) return [...headers, bodyType, 'Content-Transfer-Encoding: base64'].join('\r\n') + '\r\n\r\n' + body;
  let summe = 0;
  for (const a of attachments) {
    if (!a || typeof a.filename !== 'string' || !a.filename || /[\r\n\0/\\]/.test(a.filename) || !Buffer.isBuffer(a.bytes)) throw new Error('Gmail-Entwurf: Anhang ungültig (Dateiname, Bytes)');
    if (!/^[a-z]+\/[a-z0-9.+-]+$/i.test(String(a.mime ?? ''))) throw new Error('Gmail-Entwurf: Anhang ohne gültigen MIME-Typ');
    summe += a.bytes.length;
  }
  if (summe > DRAFT_ATTACH_MAX) throw new Error(`Gmail-Entwurf: Anhänge zusammen über ${DRAFT_ATTACH_MAX / 1024 / 1024} MB; nichts angelegt`);
  const grenze = `dg-${randomBytes(12).toString('hex')}`;
  const teile = [
    `--${grenze}\r\n${bodyType}\r\nContent-Transfer-Encoding: base64\r\n\r\n${body}`,
    ...attachments.map((a) => `--${grenze}\r\nContent-Type: ${a.mime}; name="${asciiName(a.filename)}"\r\n`
      + `Content-Disposition: attachment; filename="${asciiName(a.filename)}"; filename*=UTF-8''${rfc2231(a.filename)}\r\n`
      + `Content-Transfer-Encoding: base64\r\n\r\n${b64Lines(a.bytes)}`),
  ];
  return [...headers, `Content-Type: multipart/mixed; boundary="${grenze}"`].join('\r\n') + '\r\n\r\n' + teile.join('\r\n') + `\r\n--${grenze}--\r\n`;
}

// base64url of the full raw MIME message
function toRaw(mime) {
  return Buffer.from(mime, 'utf8').toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Entwurf anlegen (nie senden), über die Hülle gmailPost. `opts` nur für Tests und eigene Tokens. */
export async function createDraft(to, subject, htmlBody, cc, { token, fetchImpl } = {}) {
  const at = token ?? await getAccessToken();
  const raw = toRaw(buildMime(to, subject, htmlBody, cc));
  const res = await gmailPost({ token: at, path: 'drafts', body: { message: { raw } }, fetchImpl });
  const json = await res.json();
  if (!res.ok) {
    throw new Error(`Gmail API ${res.status}: ${JSON.stringify(json.error || json)}`);
  }
  return json.id; // draft id
}

/** „API <status>“; bei 502 des Mail-Entwurfsdienstes dazu, womit Gmail ihm geantwortet hat (S569). Nur die Zahl, kein fremder Text. */
const apiReason = (token, status, json) => {
  const g = status === 502 && isServiceToken(token) ? json?.error?.mailService?.gmailStatus : null;
  return `API ${status}${Number.isInteger(g) ? ` (Gmail antwortete dem Mail-Entwurfsdienst mit ${g})` : ''}`;
};
/** Warum gmailPost geworfen hat, für „Entwurf evtl. …“: Antwort ohne Aussage (3xx, 421) oder Netzfehler. */
const abortReason = (e) => (e?.status ? `API ${e.status}` : `Verbindung abgebrochen (${e?.cause?.code ?? e?.name ?? 'Fehler'})`);

/** Volle Adresse des erwarteten Postfachs (klein), sonst Fehler. */
function wantedMailbox(expectedMailbox) {
  const want = String(expectedMailbox ?? '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/.test(want)) throw new Error('Gmail-Entwurf: expectedMailbox (volle Adresse des Postfachs) fehlt');
  return want;
}
/** Gehört der Token zu genau diesem Postfach? Sonst Fehler. */
async function assertProfile({ token, want, fetchImpl, nichts }) {
  const profil = await getProfile({ token, mailbox: want, fetchImpl });
  const ist = String(profil?.emailAddress ?? '').toLowerCase();
  if (ist !== want) throw new Error(`Gmail-Entwurf: Token gehört zu ${ist || 'unbekannt'}, erwartet ${want}; ${nichts}`);
}

/**
 * Gemeinsame Prüfung vor dem Anlegen und Ersetzen: Pflichtfelder, keine Zeilenumbrüche in Kopfzeilen, Token gehört zu
 * genau diesem Postfach. `nichts` = Ende der Meldung („nichts angelegt“ / „nichts geändert“). Schreibt nichts.
 * @returns {Promise<{ want: string, message: { raw: string, threadId?: string } }>}
 */
async function checkedDraftMessage({ token, expectedMailbox, to, subject, html, text, attachments, cc, reply, fetchImpl, nichts }) {
  const want = wantedMailbox(expectedMailbox);
  if (!to || !subject || (typeof html === 'string') === (typeof text === 'string')) throw new Error('Gmail-Entwurf: to, subject und genau eins von html oder text sind Pflicht');
  // Kein Zeilenumbruch in Kopfzeilen: sonst entstünden fremde Kopfzeilen im Entwurf (z. B. ein Bcc aus dem Betreff).
  for (const [feld, wert] of [['to', to], ['subject', subject], ...normalizeCc(cc).map((c) => ['cc', c])]) {
    if (/[\r\n]/.test(String(wert))) throw new Error(`Gmail-Entwurf: Zeilenumbruch in ${feld}; ${nichts}`);
  }
  await assertProfile({ token, want, fetchImpl, nichts });
  // Ohne Text und Anhänge bleibt die MIME wie bisher (buildMime), damit bestehende Aufrufer gleiche Entwürfe bekommen.
  const raw = toRaw(typeof text === 'string' || attachments.length
    ? buildDraftMime({ to, cc, subject, html: typeof html === 'string' ? html : null, text: typeof text === 'string' ? text : null, attachments, reply })
    : buildMime(to, subject, html, cc, reply));
  return { want, message: { raw, ...(reply?.threadId ? { threadId: String(reply.threadId) } : {}) } };
}

/**
 * Entwurf mit Profil-Prüfung (Weg für neue Aufrufer): Erst liest getProfile, zu welchem Postfach der Token gehört;
 * nur wenn das genau `expectedMailbox` ist, entsteht EIN Entwurf in genau diesem Postfach. Kein Senden, kein Retry:
 * Antwortet Gmail beim Anlegen mit 5xx oder bricht die Verbindung ab, kann der Entwurf trotzdem entstanden sein; ein
 * zweiter Versuch ergäbe dann zwei Entwürfe. Der Fehler sagt das, der Aufrufer prüft im Postfach statt zu wiederholen.
 * @returns {Promise<{ draftId: string, messageId: string|null, threadId: string|null, mailbox: string }>}
 */
export async function createCheckedDraft({ token, expectedMailbox, to, subject, html, text, attachments = [], cc, reply = null, fetchImpl = fetch }) {
  const { want, message } = await checkedDraftMessage({ token, expectedMailbox, to, subject, html, text, attachments, cc, reply, fetchImpl, nichts: 'nichts angelegt' });
  let res;
  try {
    res = await gmailPost({ token, mailbox: want, path: 'drafts', body: { message }, fetchImpl });
  } catch (e) {
    if (e instanceof GmailSendBlockedError) throw e;
    throw new Error(`Gmail-Entwurf: ${abortReason(e)}; Entwurf evtl. angelegt, im Postfach prüfen, NICHT wiederholen`);
  }
  const json = await res.json().catch(() => ({}));
  if (res.status >= 500) throw new Error(`Gmail-Entwurf: ${apiReason(token, res.status, json)}; Entwurf evtl. angelegt, im Postfach prüfen, NICHT wiederholen`);
  if (!res.ok) throw new Error(`Gmail-Entwurf: API ${res.status}: ${String(json?.error?.message ?? '').slice(0, 200)}`);
  if (typeof json?.id !== 'string') throw new Error('Gmail-Entwurf: Antwort ohne Entwurfs-ID; im Postfach prüfen, NICHT wiederholen');
  return { draftId: json.id, messageId: json.message?.id ?? null, threadId: json.message?.threadId ?? null, mailbox: want };
}

// Entwürfe eines Postfachs, NUR als IDs: Eine Nachrichten-ID wird zur Entwurfs-ID aufgelöst. gmailGet lässt drafts
// weiter nicht zu (drafts/<id> trüge Inhalte an der Sperre für Sicherheitsmails vorbei); hier ist `fields` fest, und
// zurück kommt nur id, message.id, message.threadId. drafts.list braucht nur gmail.compose.
const DRAFT_LIST_FIELDS = 'drafts(id,message(id,threadId)),nextPageToken';
const DRAFT_LIST_PAGES = 20; // je 500 Entwürfe; darüber Abbruch statt halber Suche

/** Alle Entwürfe des Postfachs, nur als IDs; eine kaputte oder zu lange Liste ist ein Fehler, nie eine halbe Liste. */
async function listDrafts({ token, mailbox, fetchImpl }) {
  const alle = [];
  let pageToken;
  let seiten = 0;
  do {
    if (++seiten > DRAFT_LIST_PAGES) throw new GmailReadError('Gmail-Entwürfe: zu viele Entwürfe im Postfach, Entwurf nicht sicher bestimmbar');
    const j = await rawGet({ token, mailbox, path: 'drafts', params: { maxResults: 500, pageToken, fields: DRAFT_LIST_FIELDS }, fetchImpl });
    if (j.drafts !== undefined && !Array.isArray(j.drafts)) throw new GmailReadError('Gmail-Entwürfe: Antwort ohne Liste');
    for (const d of j.drafts ?? []) {
      if (typeof d?.id !== 'string' || typeof d?.message?.id !== 'string') throw new GmailReadError('Gmail-Entwürfe: Eintrag ohne id');
      alle.push(d);
    }
    if (j.nextPageToken !== undefined && (typeof j.nextPageToken !== 'string' || !PAGE_TOKEN_RE.test(j.nextPageToken))) throw new GmailReadError('Gmail-Entwürfe: Seitentoken ungültig');
    pageToken = j.nextPageToken;
  } while (pageToken);
  return alle;
}

/** Wie resolveDraftId, dazu die ganze gelesene Liste. */
async function findDraft({ token, mailbox, messageId, threadId, fetchImpl }) {
  if (!GMAIL_ID_RE.test(String(messageId ?? '')) || !GMAIL_ID_RE.test(String(threadId ?? ''))) throw new Error('Gmail-Entwurf: Nachrichten-ID oder Verlaufs-ID ungültig');
  const liste = await listDrafts({ token, mailbox, fetchImpl });
  const treffer = liste.filter((d) => d.message.id === messageId);
  if (!treffer.length) throw new Error('Gmail-Entwurf: kein Entwurf mit dieser Nachrichten-ID (inzwischen bearbeitet, gesendet oder gelöscht)');
  if (treffer.length > 1) throw new Error(`Gmail-Entwurf: Nachrichten-ID passt zu ${treffer.length} Entwürfen, nicht eindeutig`);
  if (treffer[0].message.threadId !== threadId) throw new Error('Gmail-Entwurf: Entwurf liegt in einem anderen Verlauf');
  if (!DRAFT_ID_RE.test(treffer[0].id)) throw new Error('Gmail-Entwurf: Gmail nennt für diesen Entwurf eine Entwurfs-ID in unbekannter Form');
  return { id: treffer[0].id, liste };
}

/**
 * Entwurfs-ID zur Nachrichten-ID eines Entwurfs. Bei 0 oder mehr als 1 Treffer, einem anderen Verlauf oder einer
 * kaputten Antwort: Fehler. Schreibt nichts. Dass die Nachrichten-ID bei jeder Bearbeitung wechselt, ist am echten Gmail
 * beobachtet, im API-Schema aber nicht zugesichert; ob der Entwurf unverändert ist, prüft assertDraftUnchanged.
 * @returns {Promise<string>}
 */
export async function resolveDraftId({ token, mailbox, messageId, threadId, fetchImpl = fetch }) {
  return (await findDraft({ token, mailbox, messageId, threadId, fetchImpl })).id;
}

/** Nur für die Prüfung direkt vor dem Schreiben; der Inhalt verlässt die Funktion darunter nicht. */
const DRAFT_CHECK_FIELDS = 'id,message(id,threadId,labelIds,raw)';

/**
 * Letzte Prüfung vor einem schreibenden Aufruf auf drafts/<id>: Ist der Entwurf noch genau die Fassung `previousRaw`
 * (raw der gesicherten Nachricht)? Verglichen werden Entwurfs-ID, Nachrichten-ID, Verlauf, Label und die Bytes, in einem
 * Abruf. Gibt nichts zurück; `previousRaw` kam vorher durch den Wächter (gmailGet), Neues wird nicht herausgegeben.
 * Zwischen dieser Prüfung und dem Schreiben bleibt eine kleine Lücke: Die Gmail-API kennt keine Vorbedingung (etag).
 */
async function assertDraftUnchanged({ token, mailbox, draftId, messageId, threadId, previousRaw, fetchImpl, timeoutMs = 60_000 }) {
  const d = await rawGet({ token, mailbox, path: `drafts/${draftId}`, params: { format: 'raw', fields: DRAFT_CHECK_FIELDS }, fetchImpl, timeoutMs });
  const m = d.message;
  const labels = Array.isArray(m?.labelIds) ? m.labelIds : [];
  const gleich = d.id === draftId && m?.id === messageId && m.threadId === threadId && labels.includes('DRAFT') && !labels.includes('TRASH')
    && typeof m.raw === 'string' && Buffer.from(m.raw, 'base64url').equals(Buffer.from(previousRaw, 'base64url'));
  if (!gleich) throw new Error('Gmail-Entwurf: Entwurf wurde seit dem Lesen geändert, gesendet oder verschoben');
}

/**
 * Genau einen vorhandenen Entwurf ersetzen (drafts.update, PUT drafts/<id>), nie senden, nie löschen. `messageId` und
 * `previousRaw` (raw aus messages.get, die gesicherte Fassung) beschreiben, was ersetzt werden soll; direkt vor dem PUT
 * wird der Entwurf damit verglichen, damit eine von Hand weitergeschriebene Fassung nicht überschrieben wird (Restlücke
 * siehe assertDraftUnchanged). Prüfungen und Umgang mit unklarem Ausgang wie createCheckedDraft (kein zweiter Versuch).
 * Die alte Fassung ist danach weg: vorher sichern (Aufrufer). Die Antwort muss Entwurfs-ID, Verlauf und eine gültige
 * Nachrichten-ID bestätigen. Ist sicher nichts geschrieben (Fehler vor dem PUT oder Absage 4xx), trägt der Fehler
 * `nichtsGeschrieben: true`.
 * Der Verlauf kommt aus `reply.threadId`. Für einen Entwurf, der allein in seinem Verlauf liegt und keine Antwort ist,
 * stattdessen `standaloneThreadId` (ab v1.14.1, nie zusammen mit reply; dass er allein liegt, prüft der Aufrufer): Ob
 * Gmail dessen Verlauf behält, ist nicht belegt, darum darf die Antwort dann einen anderen nennen; `threadId` im Ergebnis
 * ist der aus der Antwort. `beforeCheck` (async, optional) läuft direkt vor dem letzten Vergleich; wirft es, wird nichts
 * geschrieben.
 * @returns {Promise<{ draftId: string, messageId: string, threadId: string, mailbox: string }>}
 */
export async function updateCheckedDraft({ token, expectedMailbox, messageId, previousRaw, to, subject, html, text, attachments = [], cc, reply = null, standaloneThreadId = null, beforeCheck = null, fetchImpl = fetch }) {
  const allein = standaloneThreadId != null;
  const threadId = allein ? standaloneThreadId : reply?.threadId;
  let want; let message; let draftId;
  try {
    if (typeof previousRaw !== 'string' || !previousRaw) throw new Error('Gmail-Entwurf: previousRaw (gesicherte Fassung) fehlt');
    if (allein && reply) throw new Error('Gmail-Entwurf: reply und standaloneThreadId schließen sich aus');
    ({ want, message } = await checkedDraftMessage({ token, expectedMailbox, to, subject, html, text, attachments, cc, reply, fetchImpl, nichts: 'nichts geändert' }));
    if (allein) message.threadId = String(threadId);
    draftId = await resolveDraftId({ token, mailbox: want, messageId, threadId, fetchImpl });
    if (beforeCheck) await beforeCheck();
    await assertDraftUnchanged({ token, mailbox: want, draftId, messageId, threadId, previousRaw, fetchImpl });
  } catch (e) {
    if (!/nichts geändert$/.test(e.message)) e.message = `${e.message}; nichts geändert`;
    throw Object.assign(e, { nichtsGeschrieben: true });
  }
  let res;
  try {
    res = await gmailPost({ token, mailbox: want, method: 'PUT', path: `drafts/${draftId}`, body: { id: draftId, message }, fetchImpl });
  } catch (e) {
    if (e instanceof GmailSendBlockedError) throw Object.assign(e, { nichtsGeschrieben: true });
    throw new Error(`Gmail-Entwurf: ${abortReason(e)}; Entwurf evtl. ersetzt, im Postfach prüfen, NICHT wiederholen`);
  }
  const json = await res.json().catch(() => ({}));
  if (res.status >= 500) throw new Error(`Gmail-Entwurf: ${apiReason(token, res.status, json)}; Entwurf evtl. ersetzt, im Postfach prüfen, NICHT wiederholen`);
  if (!res.ok) throw Object.assign(new Error(`Gmail-Entwurf: API ${res.status}: ${String(json?.error?.message ?? '').slice(0, 200)}; nichts geändert`), { nichtsGeschrieben: true });
  const neu = json?.message;
  if (json?.id !== draftId || !GMAIL_ID_RE.test(String(neu?.id ?? '')) || (allein ? typeof neu.threadId !== 'string' || !GMAIL_ID_RE.test(neu.threadId) : neu.threadId !== threadId)) {
    throw new Error('Gmail-Entwurf: Antwort ohne passende Entwurfs-ID, Nachrichten-ID oder Verlauf; Entwurf evtl. ersetzt, im Postfach prüfen, NICHT wiederholen');
  }
  return { draftId, messageId: neu.id, threadId: neu.threadId, mailbox: want };
}

async function checkedDraft({ token, expectedMailbox, messageId, threadId, draftId, fetchImpl }) {
  const want = wantedMailbox(expectedMailbox);
  if (typeof messageId !== 'string') throw new Error('Gmail-Entwurf: Nachrichten-ID ungültig');
  await assertProfile({ token, want, fetchImpl, nichts: 'nichts gelöscht' });
  const { id, liste } = await findDraft({ token, mailbox: want, messageId, threadId, fetchImpl });
  if (draftId != null && id !== draftId) throw new Error('Gmail-Entwurf: Nachrichten-ID gehört zu einem anderen Entwurf');
  return { id, liste };
}
/**
 * Entwurfs-ID zu einer Nachrichten-ID, mit Profil-Prüfung: gehört der Token zu genau diesem Postfach, gibt es genau einen
 * Entwurf dazu und ist es der erwartete (`draftId`, wenn angegeben)? Liest nur IDs, schreibt nichts.
 */
export async function checkedDraftId({ token, expectedMailbox, messageId, threadId, draftId = null, fetchImpl = fetch }) {
  return (await checkedDraft({ token, expectedMailbox, messageId, threadId, draftId, fetchImpl })).id;
}

/**
 * Gibt es den Entwurf noch? Nachlesen nach unklarem Löschen. false nur, wenn Gmail selbst „nicht gefunden“ meldet
 * (GmailReadError.notFound); jeder andere Fehler wirft, auch eine 404-Seite, die keine Gmail-Antwort ist.
 */
export async function draftExists({ token, mailbox, draftId, fetchImpl = fetch }) {
  if (typeof draftId !== 'string' || !DRAFT_ID_RE.test(draftId)) throw new Error('Gmail-Entwurf: Entwurfs-ID ungültig');
  try {
    const d = await rawGet({ token, mailbox, path: `drafts/${draftId}`, params: { format: 'minimal', fields: 'id' }, fetchImpl });
    if (d.id !== draftId) throw new GmailReadError('Gmail-Entwurf: Antwort ohne passende Entwurfs-ID');
    return true;
  } catch (e) {
    if (e?.notFound) return false;
    throw e;
  }
}

/**
 * Steht der Entwurf nachweislich noch genau als `previousRaw` im Postfach? false auch, wenn das nicht lesbar ist: Der
 * Aufrufer entfernt danach seine Sicherung, und die darf im Zweifel nicht fehlen. Liest nur.
 */
export async function draftUnchanged({ token, mailbox, draftId, messageId, threadId, previousRaw, fetchImpl = fetch }) {
  try {
    await assertDraftUnchanged({ token, mailbox, draftId, messageId, threadId, previousRaw, fetchImpl, timeoutMs: 20_000 });
    return true;
  } catch { return false; }
}

/**
 * Genau einen Entwurf endgültig löschen (drafts.delete, kein Papierkorb). `draftId`, `messageId`, `threadId` und
 * `previousRaw` (raw aus messages.get, die gesicherte Fassung) beschreiben, was gelöscht werden soll; direkt vor dem
 * Löschen wird der Entwurf damit verglichen, eine inzwischen bearbeitete Fassung bleibt stehen (Restlücke siehe
 * assertDraftUnchanged). `pending`: weitere Entwürfe { draftId, messageId, threadId }, die danach gelöscht werden sollen;
 * fehlt einer in der Liste, die hier ohnehin neu gelesen wird, wird nichts gelöscht, und der Fehler nennt ihn in `fehlend`.
 * Höchstens eine Anfrage, ohne Weiterleitung und Wiederholung (requestOnce); `fetchImpl` gilt nur fürs Lesen, `deleteImpl`
 * ist für Tests. Vorher sichern muss der Aufrufer. Ist sicher nichts gelöscht (Fehler vor dem Aufruf oder Absage 4xx außer 421
 * von Gmail selbst), trägt der Fehler `nichtsGeschrieben: true`; jede andere Antwort ist unklar.
 * @returns {Promise<{ draftId: string, mailbox: string }>}
 */
export async function deleteCheckedDraft({ token, expectedMailbox, draftId, messageId, threadId, previousRaw, pending = [], fetchImpl = fetch, deleteImpl = requestOnce }) {
  let want;
  try {
    if (typeof draftId !== 'string' || !DRAFT_ID_RE.test(draftId)) throw new Error('Gmail-Entwurf: Entwurfs-ID fehlt oder ist ungültig');
    if (typeof previousRaw !== 'string' || !previousRaw) throw new Error('Gmail-Entwurf: previousRaw (gesicherte Fassung) fehlt');
    want = wantedMailbox(expectedMailbox);
    const { liste } = await checkedDraft({ token, expectedMailbox: want, messageId, threadId, draftId, fetchImpl });
    const fehlend = pending.filter((p) => !liste.some((d) => d.id === p.draftId && d.message.id === p.messageId && d.message.threadId === p.threadId)).map((p) => p.draftId);
    if (fehlend.length) throw Object.assign(new Error(`Gmail-Entwurf: nicht mehr so in der Entwurfsliste: ${fehlend.join(', ')}`), { fehlend });
    await assertDraftUnchanged({ token, mailbox: want, draftId, messageId, threadId, previousRaw, fetchImpl });
  } catch (e) {
    if (!/nichts gelöscht$/.test(e.message)) e.message = `${e.message}; nichts gelöscht`;
    throw Object.assign(e, { nichtsGeschrieben: true });
  }
  const unklar = (was) => new Error(`Gmail-Entwurf: ${was}; Entwurf evtl. gelöscht, im Postfach prüfen, NICHT wiederholen`);
  let res;
  try {
    res = await gmailDeleteDraft({ token, mailbox: want, draftId, deleteImpl });
  } catch (e) {
    throw unklar(`Verbindung abgebrochen (${[e?.code, e?.cause?.code].find((c) => typeof c === 'string') ?? e?.name ?? 'Fehler'})`);
  }
  if (res.ok) return { draftId, mailbox: want };
  const json = await res.json().catch(() => null);
  // Nur eine Absage, die erkennbar von Gmail kommt, belegt „nichts gelöscht“; Weiterleitung, 421 (auch mit Fehler-JSON, S573)
  // oder eine HTML-Seite nicht
  if (isUnclearStatus(res.status) || res.status < 400 || res.status >= 500 || !isGmailError(json, res.status)) throw unklar(apiReason(token, res.status, json));
  throw Object.assign(new Error(`Gmail-Entwurf: API ${res.status}: ${json.error.message.slice(0, 200)}; nichts gelöscht`), { nichtsGeschrieben: true });
}

// ---------------------------------------------------------------------------------------------
// Lesen. NUR GET-Aufrufe: Profil, Labels, Nachrichtenliste, eine Nachricht, ein Verlauf, ein Anhang.
// Der Token wird übergeben (Inhaber-Token, eigene Token-Datei oder delegiertes Dienstkonto); hier wird nichts
// gesendet, verschoben, gelabelt oder gelöscht.
// Mailinhalte sind fremder Text: diese Funktionen liefern sie nur als Daten zurück.

// ---------------------------------------------------------------------------------------------
// Für den Mail-Entwurfsdienst (src/mail-service/server.js, S560): die Entwurfs-Abrufe genau in den Formen, die diese
// Hülle selbst braucht (Liste nur als IDs, ein Entwurf als raw zur Prüfung vor dem Ersetzen oder minimal), und ein
// einzelnes Löschen. Der Dienst prüft vorher Postfach, Pfad und Grenzen; diese Funktionen setzen `fields` selbst.
const DRAFT_GET_FIELDS = Object.freeze({ raw: 'id,message(id,threadId,labelIds,raw)', minimal: 'id' });
/**
 * Parameter für GET drafts bzw. drafts/<id> prüfen, ohne Netz (der Dienst ruft das vor dem Token-Abruf, Codex S560 B3).
 * @returns {{ path: string, params: object }} was an Gmail geht; `fields` setzt immer diese Funktion. Sonst GmailReadError 400.
 */
export function checkServiceDraftsGet({ draftId = null, params = {} }) {
  const bad = (t) => new GmailReadError(`Gmail-Entwürfe: ${t}`, { status: 400, code: GMAIL_PARAM_NOT_ALLOWED });
  if (draftId == null) {
    const extra = Object.keys(params).filter((k) => !['maxResults', 'pageToken', 'fields'].includes(k));
    if (extra.length) throw bad(`Parameter ${extra.join(', ').slice(0, 60)} nicht erlaubt`);
    const max = params.maxResults == null ? 100 : Number(params.maxResults);
    if (!Number.isInteger(max) || max < 1 || max > 500) throw bad('maxResults 1–500');
    if (params.pageToken != null && (typeof params.pageToken !== 'string' || !PAGE_TOKEN_RE.test(params.pageToken))) throw bad('pageToken ungültig');
    return { path: 'drafts', params: { maxResults: max, pageToken: params.pageToken, fields: DRAFT_LIST_FIELDS } };
  }
  if (!DRAFT_ID_RE.test(String(draftId))) throw bad('Entwurfs-ID ungültig');
  const extra = Object.keys(params).filter((k) => !['format', 'fields'].includes(k));
  if (extra.length) throw bad(`Parameter ${extra.join(', ').slice(0, 60)} nicht erlaubt`);
  const fields = typeof params.format === 'string' && Object.hasOwn(DRAFT_GET_FIELDS, params.format) ? DRAFT_GET_FIELDS[params.format] : null;
  if (!fields) throw bad('format nur raw oder minimal');
  return { path: `drafts/${draftId}`, params: { format: params.format, fields } };
}
/**
 * GET drafts (nur IDs) oder drafts/<id> (raw oder minimal) für den Dienst. `token` mit gmail.compose für die Entwürfe,
 * `labelToken` mit einem Lese-Scope für die Label-Liste (gmail.compose darf sie nicht lesen, Codex S560 B1).
 */
export async function serviceDraftsGet({ token, labelToken = token, mailbox, draftId = null, params = {}, fetchImpl = fetch }) {
  const q = checkServiceDraftsGet({ draftId, params });
  const j = await rawGet({ token, mailbox, path: q.path, params: q.params, fetchImpl });
  // raw trägt Inhalt: die Nachricht des Entwurfs vorher durch den Wächter (Label und Merkmale der Sicherheitsmails),
  // wie messages/<id> (Fable S560: ein Entwurf zu einer Code-Mail kam sonst über drafts/<id> heraus)
  if (draftId != null && params.format === 'raw') {
    const mid = j?.message?.id;
    if (typeof mid !== 'string' || !/^[A-Za-z0-9_-]{1,200}$/.test(mid)) throw new GmailReadError('Gmail-Entwurf: Antwort ohne Nachrichten-ID; nichts gelesen');
    await gmailGet({ token: labelToken, mailbox, path: `messages/${mid}`, params: { format: 'metadata', metadataHeaders: ['From', 'Subject'] }, fetchImpl });
  }
  // Ein Entwurf mit Sperr-Label ist kein Entwurf mehr im Sinne der Hülle: nicht herausgeben
  if (draftId != null && guard && Array.isArray(j?.message?.labelIds) && j.message.labelIds.length) {
    const st = await labelState({ token: labelToken, mailbox, fetchImpl, timeoutMs: 20_000 });
    if (j.message.labelIds.some((l) => st.ids.includes(l))) throw new GmailBlockedError('Gmail: Entwurf trägt das Sperr-Label; nichts gelesen');
  }
  return j;
}
/**
 * Genau ein drafts.delete (eine Anfrage, keine Weiterleitung); Antwort roh wie bei deleteCheckedDraft. Nach der Zeitgrenze
 * wirft es immer deren Fehler: Mitten in der Antwort meldet node:http sie sonst als ECONNRESET (S573).
 */
export async function serviceDraftDelete({ token, mailbox, draftId, deleteImpl = requestOnce }) {
  const signal = AbortSignal.timeout(30_000);
  try {
    return await gmailDeleteDraft({ token, mailbox, draftId, deleteImpl, signal });
  } catch (e) { throw signal.aborted ? signal.reason : e; }
}

export const GMAIL_READONLY = 'https://www.googleapis.com/auth/gmail.readonly';
/** Scopes, mit denen Inhalte lesbar sind (gmail.metadata reicht nicht: keine Texte, keine Suche). */
export const GMAIL_READ_SCOPES = Object.freeze([GMAIL_READONLY, 'https://www.googleapis.com/auth/gmail.modify', 'https://mail.google.com/']);

/** Fester Fehlercode (GmailReadError.code): der Wächter lässt diesen Lesepfad nicht zu; kein Abruf erfolgt (ab v1.9.0). */
export const GMAIL_PATH_NOT_ALLOWED = 'GMAIL_PATH_NOT_ALLOWED';
/** Fester Fehlercode: ein Parameter oder Wert ist für diesen Lesepfad nicht freigegeben; kein Abruf erfolgt (ab v1.9.0). */
export const GMAIL_PARAM_NOT_ALLOWED = 'GMAIL_PARAM_NOT_ALLOWED';
/** Fester Fehlercode: die Verlaufsliste (history) hat eine unerwartete Form; nichts davon zurückgegeben (ab v1.9.0). */
export const GMAIL_HISTORY_INVALID = 'GMAIL_HISTORY_INVALID';

/**
 * `notFound`: Gmail selbst meldet, dass es das Objekt nicht gibt (JSON-Fehler 404 „notFound“). `status` 404 allein kann auch
 * die Seite eines Proxys oder eine unlesbare Antwort sein. `network`: keine ganze Antwort bekommen (networkFailure), sonst null.
 */
export class GmailReadError extends Error {
  constructor(message, { status = null, scope = false, code = null, notFound = false, network = null } = {}) { super(message); this.status = status; this.scope = scope; this.code = code; this.notFound = notFound; this.network = network; }
}
/** Fehlerantwort in Gmails Form ({ error: { code, message, … } }), passend zum HTTP-Status? */
const isGmailError = (json, status) => json?.error?.code === status && typeof json.error.message === 'string';
const isNotFound = (json, status) => status === 404 && isGmailError(json, status)
  && (json.error.status === 'NOT_FOUND' || (Array.isArray(json.error.errors) && json.error.errors.some((x) => x?.reason === 'notFound')));

// ---------------------------------------------------------------------------------------------
// Sicherheitsmails gesperrt. Mails mit dem konfigurierten Sperr-Label (Passwort-Reset, Login-Codes, 2FA; gesetzt von
// einem Gmail-Filter im Postfach) liest kein Lesepfad dieses Moduls:
// - nur feste Lesepfade (profile, labels, messages, messages/<id>, messages/<id>/attachments/<id>, threads/<id>,
//   ab v1.9.0 history), nichts mit ?/# im Pfad; die Thread-Liste (sie trägt Auszüge) gibt es nicht;
// - history (users.history.list) nur als reine IDs: feste Parameter, `fields` vom Wächter erzwungen, die Antwort neu
//   aufgebaut (siehe historyList); IDs gesperrter Mails sind kein Inhalt, deren Abruf bleibt gesperrt;
// - VOR jedem Inhaltsabruf prüft ein eigener Abruf mit format=minimal die Labels der Mail bzw. aller Mails des
//   Verlaufs (vom Aufrufer nicht beschränkbar, `fields` wirkt dort nicht); fehlen die Labels in der Antwort: Fehler;
// - jede Suche bekommt `-label:<name>` (Anfrage geklammert); die Liste trägt nur IDs, deren Inhalt wieder geprüft wird;
// - gesperrt sind ALLE Labels, deren Name normalisiert gleich ist (Gmail sucht „No Read“ wie „no-read“);
// - sind die Labels des Postfachs nicht lesbar: nichts gelesen. Fehlt das Label: WARNUNG im Log, nicht gecacht
//   (ein neu angelegtes Label wirkt sofort); gefundene IDs gelten 60 s, je Postfach UND Token (Kontoinhaber).
// Labelname und die Absenderliste der einen Ausnahme (readPortalCodeMails) gehören dem Aufrufer: das Label über
// configureGmailGuard, die Absender als Pflichtparameter codeMailSenders.
const BLOCKED_TTL_MS = 60_000;
// So weit wie die Gmail-Suche selbst: Groß-/Kleinschreibung egal, Leerzeichen im Labelnamen sucht Gmail als Bindestrich
// („No Read“ ⇔ label:no-read). Nicht weiter, sonst sperrte die ID-Prüfung, was die Suche nicht ausschließt, und ein
// Job scheiterte an einer Mail aus der eigenen Trefferliste.
export const labelKey = (n) => String(n ?? '').trim().toLowerCase().replace(/\s+/g, '-');
const blockedCache = new WeakMap(); // fetchImpl → Map(`${mailbox}\0${token}` → { ids, until })
const warnedMissing = new Set();
const READ_PATH = /^(profile|labels|history|messages|messages\/[A-Za-z0-9_-]+|messages\/[A-Za-z0-9_-]+\/attachments\/[A-Za-z0-9_-]+|threads\/[A-Za-z0-9_-]+)$/;
const MISSING_TTL_MS = 20_000; // „Label fehlt“ nur kurz merken (spart Abrufe, ein neues Label wirkt nach höchstens 20 s)

/** Suchanfrage mit unausgeglichenen Klammern oder Anführungszeichen könnte den Ausschluss aus der Klammer lösen. */
export function assertBalancedQuery(q) {
  // Klammern zählen auch in Anführungszeichen: Ob Gmail ein " mitten im Wort als Zitat liest, ist nicht
  // belegt. So hält die Prüfung unter beiden Annahmen; der Preis ist, dass `subject:"a (b"` abgelehnt wird.
  let rund = 0; let geschweift = 0; let quotes = 0;
  for (const ch of String(q ?? '')) {
    if (ch === '"') quotes++;
    else if (ch === '(') rund++; else if (ch === ')') rund--; else if (ch === '{') geschweift++; else if (ch === '}') geschweift--;
    if (rund < 0 || geschweift < 0) break;
  }
  if (quotes % 2 || rund !== 0 || geschweift !== 0) throw new GmailReadError('Gmail-Suche: Klammern oder Anführungszeichen nicht ausgeglichen (Sperre für Sicherheitsmails)');
}

export class GmailBlockedError extends GmailReadError {
  constructor(message) { super(message, { status: 403 }); this.blocked = true; }
}

/**
 * Label-Stand des Postfachs: IDs aller Sperr-Labels (leer = Label fehlt) und alle bekannten Label-IDs. Nicht lesbar →
 * Fehler, nie „keine Sperre“. force: Cache übergehen (eine Mail trägt eine Label-ID, die der Cache nicht kennt, z. B.
 * weil das Sperr-Label gelöscht und neu angelegt wurde oder während des 20-s-Fensters „fehlt“ entstand).
 */
async function labelState({ token, mailbox, fetchImpl, timeoutMs, force = false }) {
  const label = blockedLabel();
  let m = blockedCache.get(fetchImpl);
  if (!m) { m = new Map(); blockedCache.set(fetchImpl, m); }
  const key = `${label}\0${mailbox}\0${token}`;
  const c = m.get(key);
  const streng = (st) => {
    if (!st.ids.length && guard.requireLabel) {
      throw new GmailReadError(`Gmail: Sperr-Label ${label} fehlt im Postfach ${mailbox}; Sicherheitsmails nicht ausschließbar, nichts gelesen (Gmail-Filter anlegen)`);
    }
    return st;
  };
  if (!force && c && Date.now() < c.until) return streng(c);
  const l = await rawGet({ token, mailbox, path: 'labels', fetchImpl, timeoutMs });
  if (!Array.isArray(l.labels)) throw new GmailReadError('Gmail: Labels nicht lesbar; Sperre für Sicherheitsmails nicht prüfbar, nichts gelesen');
  const ids = l.labels.filter((x) => labelKey(x?.name) === label && typeof x?.id === 'string' && x.id).map((x) => x.id);
  const known = new Set(l.labels.map((x) => x?.id).filter((x) => typeof x === 'string'));
  const state = { ids, known, until: Date.now() + (ids.length ? BLOCKED_TTL_MS : MISSING_TTL_MS) };
  m.set(key, state);
  streng(state);
  if (!ids.length && !warnedMissing.has(mailbox)) {
    warnedMissing.add(mailbox);
    console.warn(`WARNUNG Gmail: Label ${label} fehlt im Postfach ${mailbox}; Sicherheitsmails sind NICHT ausgeschlossen (Gmail-Filter anlegen)`);
  }
  return state;
}
/** Labels einer Mail bzw. aller Mails eines Verlaufs aus einer minimal-Antwort; fehlt etwas: Fehler (fail-closed). */
function labelsOfMinimal(j, what) {
  const msgs = what === 'thread' ? j?.messages : [j];
  if (!Array.isArray(msgs) || !msgs.length || msgs.some((x) => !Array.isArray(x?.labelIds) && x?.labelIds !== undefined)) {
    throw new GmailReadError(`Gmail: Labels ${what === 'thread' ? 'des Verlaufs' : 'der Mail'} nicht lesbar; nichts gelesen`);
  }
  // Gmail lässt labelIds weg, wenn eine Mail gar kein Label trägt; das ist „keins“, nicht „unbekannt“
  return msgs.flatMap((x) => x.labelIds ?? []);
}
/** Prüft Label-IDs gegen den Stand; kennt der Stand eine ID nicht, wird er frisch geholt. Gibt den Stand zurück. */
async function checkLabels(labels, state, o, what) {
  let st = state;
  if (labels.some((l) => !st.known.has(l))) {
    st = await labelState({ ...o, force: true });
    // Was auch der frische Stand nicht kennt, ist belegt kein Sperr-Label: merken, sonst holte jede Mail mit einer
    // solchen ID den Stand erneut (zwei Abrufe mehr je Inhaltsabruf).
    for (const l of labels) st.known.add(l);
  }
  if (labels.some((l) => st.ids.includes(l))) {
    throw new GmailBlockedError(`Gmail: ${what === 'thread' ? 'Verlauf enthält eine Mail' : 'Mail'} mit Label ${blockedLabel()} (Sicherheitsmail); gesperrt`);
  }
  return st;
}
/**
 * Merkmale der Sicherheits-Filter an From/Subject prüfen (nur mit blockSecurityContent). strict: Kopfzeilen müssen
 * vorhanden sein (Prüfabruf); sonst nur prüfen, was die Antwort trägt (Ergebnis mit format=full/metadata).
 */
function checkContent(j, kind, { strict = false } = {}) {
  if (!guard?.blockSecurityContent) return;
  const msgs = kind === 'thread' ? (Array.isArray(j?.messages) ? j.messages : []) : [j];
  for (const m of msgs) {
    const hs = m?.payload?.headers;
    if (!Array.isArray(hs)) { if (strict) throw new GmailReadError('Gmail: Kopfzeilen für die Prüfung auf Sicherheitsmails fehlen; nichts gelesen'); continue; }
    if (isSecurityMail({ from: headerOf(m, 'From'), subject: headerOf(m, 'Subject') })) {
      throw new GmailBlockedError(`Gmail: ${kind === 'thread' ? 'Verlauf enthält eine Mail' : 'Mail'} mit Merkmal einer Sicherheitsmail (Absender oder Betreff); gesperrt`);
    }
  }
}
async function assertNotBlocked({ token, mailbox, fetchImpl, timeoutMs, state, kind, id }) {
  // Auch ohne gefundenes Sperr-Label: Der Prüfabruf zeigt, ob die Mail ein Label trägt, das der Stand nicht kennt.
  // Mit blockSecurityContent: metadata mit From/Subject statt minimal (trägt die Labels ebenso).
  const params = guard.blockSecurityContent ? { format: 'metadata', metadataHeaders: ['From', 'Subject'] } : { format: 'minimal' };
  const j = await rawGet({ token, mailbox, path: `${kind === 'thread' ? 'threads' : 'messages'}/${id}`, params, fetchImpl, timeoutMs });
  if (String(j?.id) !== decodeURIComponent(id)) throw new GmailReadError(`Gmail: Prüfabruf ${kind === 'thread' ? 'Verlauf' : 'Mail'} unvollständig; nichts gelesen`);
  const st = await checkLabels(labelsOfMinimal(j, kind), state, { token, mailbox, fetchImpl, timeoutMs }, kind);
  checkContent(j, kind, { strict: true });
  return st;
}

/**
 * GET auf die Gmail-API für genau ein Postfach. `params` als Objekt; Listenwerte werden wiederholt angehängt.
 * Nur feste Lesepfade, mit Sperre für Sicherheitsmails (oben); `labels` und `profile` gehen unverändert durch.
 */
export async function gmailGet({ token, mailbox, path, params = {}, fetchImpl = fetch, timeoutMs = 20_000 }) {
  if (!token) throw new GmailReadError('Gmail: kein Zugangstoken');
  assertNoSend(path);
  assertNoSend(mailbox);
  const p = String(path);
  if (!READ_PATH.test(p)) throw new GmailReadError(`Gmail: Lesepfad ${p.replace(/[^A-Za-z0-9/_-]/g, '').slice(0, 60)} nicht erlaubt`, { code: GMAIL_PATH_NOT_ALLOWED });
  if (p === 'labels' || p === 'profile') return rawGet({ token, mailbox, path: p, params, fetchImpl, timeoutMs });
  if (p === 'history') return historyList({ token, mailbox, params, fetchImpl, timeoutMs });
  let state = await labelState({ token, mailbox, fetchImpl, timeoutMs });
  if (p === 'messages') {
    assertBalancedQuery(params.q);
    const inhalt = guard.blockSecurityContent ? ` ${securityExclusionQuery()}` : '';
    return rawGet({ token, mailbox, path, params: { ...params, q: `${params.q ? `(${params.q}) ` : ''}-label:${blockedLabel()}${inhalt}` }, fetchImpl, timeoutMs });
  }
  const [, kind, id] = /^(messages|threads)\/([^/]+)/.exec(p);
  const what = kind === 'threads' ? 'thread' : 'message';
  state = await assertNotBlocked({ token, mailbox, fetchImpl, timeoutMs, state, kind: what, id });
  const j = await rawGet({ token, mailbox, path, params, fetchImpl, timeoutMs });
  // zweite Prüfung am Ergebnis (falls die Labels sich dazwischen geändert haben), soweit die Antwort sie trägt
  if (!p.includes('/attachments/')) {
    const ls = [...(Array.isArray(j?.labelIds) ? j.labelIds : []), ...(Array.isArray(j?.messages) ? j.messages.flatMap((x) => (Array.isArray(x?.labelIds) ? x.labelIds : [])) : [])];
    await checkLabels(ls, state, { token, mailbox, fetchImpl, timeoutMs }, what);
    checkContent(j, what);
  }
  return j;
}

// ---------------------------------------------------------------------------------------------
// Verlaufsliste (users.history.list, ab v1.9.0, S43): Änderungen seit einer historyId, NUR als IDs. Grund: Ein
// Teilabgleich (Support-App, S41) soll nachträglich gesperrte oder gelöschte Verläufe sofort bemerken, ohne Suche.
// - Parameter fest: startHistoryId (Pflicht, Zahl), historyTypes (nur die vier Arten unten), maxResults (1–500),
//   pageToken; alles andere (labelId, format, q, alt, key, …) wird vor jedem Abruf abgelehnt (GMAIL_PARAM_NOT_ALLOWED);
// - `fields` setzt der Wächter selbst (HISTORY_FIELDS), ein Wert des Aufrufers zählt nicht;
// - die Antwort wird neu aufgebaut: je Eintrag seine id und je Art nur message.id und message.threadId, dazu historyId
//   und nextPageToken. snippet, payload, labelIds, raw, headers und alles Unbekannte fallen weg, auch wenn Google sie
//   trotz `fields` liefert. Eine kaputte Antwort ist ein Fehler, nie „keine Änderung“ (sonst rückte ein Abgleich die
//   historyId über Änderungen hinweg vor);
// - IDs gesperrter Mails sind kein Inhalt (sie stehen auch in der Suche nicht als Inhalt); messages/<id> und
//   threads/<id> prüfen beim Abruf wie bisher;
// - wie die Inhaltspfade nur mit konfiguriertem Wächter (fail-closed).
const HISTORY_KINDS = Object.freeze(['messagesAdded', 'messagesDeleted', 'labelsAdded', 'labelsRemoved']);
const HISTORY_TYPES = new Set(['messageAdded', 'messageDeleted', 'labelAdded', 'labelRemoved']);
/** `fields` für history.list, vom Wächter erzwungen: nur IDs. */
export const HISTORY_FIELDS = `history(id,${HISTORY_KINDS.map((k) => `${k}/message(id,threadId)`).join(',')}),historyId,nextPageToken`;
const HISTORY_ID_RE = /^\d{1,30}$/;
const GMAIL_ID_RE = /^[A-Za-z0-9_-]{1,200}$/;
const PAGE_TOKEN_RE = /^[A-Za-z0-9_.~+/=-]{1,512}$/;
const HISTORY_PARAMS = new Set(['startHistoryId', 'historyTypes', 'maxResults', 'pageToken', 'fields']);

const paramError = (detail) => new GmailReadError(`Gmail: Parameter für history nicht erlaubt (${detail})`, { code: GMAIL_PARAM_NOT_ALLOWED });
const idOf = (v) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? String(v) : typeof v === 'string' ? v : null);

/** Parameter von history.list prüfen, ohne Netz (der Dienst ruft das vor dem Token-Abruf, Fable S560 B3). */
export function historyParams(params) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) throw paramError('kein Objekt');
  const out = {};
  for (const [k, v] of Object.entries(params)) {
    if (!HISTORY_PARAMS.has(k)) throw paramError(k.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || '?');
    if (v == null || k === 'fields') continue; // fields setzt der Wächter
    if (k === 'historyTypes') {
      // dichte Kopie zuerst: some() überspränge Löcher eines Arrays (new Array(1)), der Abruf hängte dann „undefined“ an
      const list = Array.isArray(v) ? Array.from(v) : [v];
      if (!list.length || list.some((t) => typeof t !== 'string' || !HISTORY_TYPES.has(t))) throw paramError('historyTypes');
      out.historyTypes = list;
      continue;
    }
    if (Array.isArray(v)) throw paramError(`${k} mehrfach`);
    if (k === 'startHistoryId') {
      const s = idOf(v);
      if (s === null || !HISTORY_ID_RE.test(s)) throw paramError('startHistoryId');
      out.startHistoryId = s;
    } else if (k === 'maxResults') {
      const s = typeof v === 'number' ? String(v) : typeof v === 'string' ? v : '';
      if (!/^\d{1,3}$/.test(s) || Number(s) < 1 || Number(s) > 500) throw paramError('maxResults');
      out.maxResults = String(Number(s));
    } else if (k === 'pageToken') {
      if (typeof v !== 'string' || !PAGE_TOKEN_RE.test(v)) throw paramError('pageToken');
      out.pageToken = v;
    }
  }
  if (!out.startHistoryId) throw paramError('startHistoryId fehlt');
  out.fields = HISTORY_FIELDS;
  return out;
}

/** Baut die Antwort von history.list aus den erlaubten IDs neu auf; jede Abweichung im Aufbau ist ein Fehler. */
function historyOnlyIds(j) {
  const kaputt = (was) => new GmailReadError(`Gmail-Verlaufsliste (history): ${was}`, { code: GMAIL_HISTORY_INVALID });
  const hid = idOf(j.historyId);
  if (hid === null || !HISTORY_ID_RE.test(hid)) throw kaputt('ohne historyId');
  const out = {};
  if (j.history !== undefined) {
    if (!Array.isArray(j.history)) throw kaputt('ohne Liste');
    out.history = j.history.map((h) => {
      if (!h || typeof h !== 'object' || Array.isArray(h)) throw kaputt('Eintrag ungültig');
      // Jeder Eintrag trägt seine id (Gmail: Pflichtfeld). Ein Eintrag ohne eine der vier Arten ist kein Fehler: Er
      // betrifft nichts Angefragtes (die Feldmaske lässt nur diese vier durch); eine vorhandene Art muss vollständig sein.
      const id = idOf(h.id);
      if (id === null || !HISTORY_ID_RE.test(id)) throw kaputt('Eintrag ohne gültige id');
      const e = { id };
      for (const kind of HISTORY_KINDS) {
        if (h[kind] === undefined) continue;
        if (!Array.isArray(h[kind])) throw kaputt('Eintrag ohne Liste');
        e[kind] = h[kind].map((x) => {
          const id = x?.message?.id;
          const threadId = x?.message?.threadId;
          if (typeof id !== 'string' || typeof threadId !== 'string' || !GMAIL_ID_RE.test(id) || !GMAIL_ID_RE.test(threadId)) throw kaputt('Eintrag ohne gültige id/threadId');
          return { message: { id, threadId } };
        });
      }
      return e;
    });
  }
  out.historyId = hid;
  if (j.nextPageToken !== undefined) {
    if (typeof j.nextPageToken !== 'string' || !PAGE_TOKEN_RE.test(j.nextPageToken)) throw kaputt('Seitentoken ungültig');
    out.nextPageToken = j.nextPageToken;
  }
  return out;
}

async function historyList({ token, mailbox, params, fetchImpl, timeoutMs }) {
  blockedLabel(); // fail-closed wie die Inhaltspfade
  const q = historyParams(params);
  return historyOnlyIds(await rawGet({ token, mailbox, path: 'history', params: q, fetchImpl, timeoutMs }));
}

// ---------------------------------------------------------------------------------------------
// AUSNAHME zur Sperre, genau eine: Ein Portal-Login, der Einmal-Codes per Mail bekommt, liest diese Codes gerade aus
// Sicherheitsmails. Er darf das nur hierüber:
// - Absender fest aus der Konfiguration des Aufrufers (codeMailSenders; Domain, genau oder Subdomain; geprüft am
//   From-Kopf, nicht nur an der Suche);
// - nur Mails der letzten 20 Minuten (internalDate), höchstens 10;
// - Inhalt nur für Mails, die beides erfüllen; alle anderen werden nicht geöffnet;
// - der Wert bleibt im Prozess (der Aufrufer loggt ihn nicht, er geht nicht ans Modell).
// Dass kein anderer Aufrufer sie nutzt, prüft der Test des aufrufenden Repos.
export const CODE_MAIL_WINDOW_MS = 20 * 60_000;
const hostOfFrom = (from) => {
  if ((String(from ?? '').match(/@/g) ?? []).length !== 1) return null; // mehrere Adressen: nie raten
  const m = /<([^<>\s]+@[^<>\s]+)>\s*$/.exec(String(from ?? '')) ?? /^\s*([^<>\s]+@[^<>\s]+)\s*$/.exec(String(from ?? ''));
  return m ? m[1].split('@').pop().toLowerCase() : null;
};
export async function readPortalCodeMails({ token, mailbox, senderDomain, codeMailSenders, fetchImpl = fetch, timeoutMs = 20_000 }) {
  if (!token) throw new GmailReadError('Gmail: kein Zugangstoken');
  assertNoSend(mailbox);
  if (!Array.isArray(codeMailSenders) || !codeMailSenders.length || codeMailSenders.some((d) => typeof d !== 'string' || !d)) {
    throw new GmailReadError('Code-Mail: codeMailSenders (Liste der erlaubten Absender-Domains aus der Konfiguration des Aufrufers) fehlt');
  }
  const dom = String(senderDomain ?? '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(dom)) throw new GmailReadError('Code-Mail: Absender-Domain aus der Portal-Konfiguration fehlt oder ist ungültig');
  if (!codeMailSenders.map((d) => d.toLowerCase()).includes(dom)) throw new GmailReadError('Code-Mail: Absender-Domain steht nicht in codeMailSenders (Konfiguration des Aufrufers)');
  const page = await rawGet({ token, mailbox, path: 'messages', params: { q: `from:${dom} newer_than:1d`, maxResults: 10 }, fetchImpl, timeoutMs });
  if (page.messages !== undefined && !Array.isArray(page.messages)) throw new GmailReadError('Gmail-Nachrichtenliste ohne Liste');
  const grenze = Date.now() - CODE_MAIL_WINDOW_MS;
  const out = [];
  for (const m of page.messages ?? []) {
    if (typeof m?.id !== 'string' || !/^[A-Za-z0-9_-]+$/.test(m.id)) continue;
    const meta = await rawGet({ token, mailbox, path: `messages/${m.id}`, params: { format: 'metadata', metadataHeaders: ['From'] }, fetchImpl, timeoutMs });
    const host = hostOfFrom(headerOf(meta, 'From'));
    if (meta.id !== m.id || !(Number(meta.internalDate) >= grenze) || !host || !(host === dom || host.endsWith(`.${dom}`))) continue;
    const full = await rawGet({ token, mailbox, path: `messages/${m.id}`, params: { format: 'full' }, fetchImpl, timeoutMs });
    if (full.id !== m.id || typeof full.payload !== 'object' || full.payload === null) throw new GmailReadError('Code-Mail: Antwort unvollständig');
    out.push(full);
  }
  return { messages: out, truncated: Boolean(page.nextPageToken) };
}

async function rawGet({ token, mailbox, path, params = {}, fetchImpl = fetch, timeoutMs = 20_000 }) {
  if (!token) throw new GmailReadError('Gmail: kein Zugangstoken');
  assertNoSend(path);
  assertNoSend(mailbox);
  const u = new URL(`https://gmail.googleapis.com/gmail/v1/users/${encodeURIComponent(mailbox)}/${urlPath(path)}`);
  for (const [k, v] of Object.entries(params)) {
    if (v == null) continue;
    for (const x of Array.isArray(v) ? v : [v]) u.searchParams.append(k, String(x));
  }
  let res;
  try {
    res = await (isServiceToken(token) ? mailServiceFetch : fetchImpl)(u.href, { method: 'GET', headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    throw new GmailReadError(`Gmail nicht erreichbar: ${e?.cause?.code ?? e?.name ?? 'Fehler'}`, { network: networkFailure(e) });
  }
  // Ein Abbruch NACH den Kopfzeilen (Timeout, Verbindung) ist ein Fehler, nie eine leere Antwort:
  // sonst sähe eine abgebrochene Liste aus wie „keine neuen Mails“ und die Zeitgrenze rückte vor.
  let json = null;
  let bodyError = null;
  let network = null;
  try { json = await res.json(); } catch (e) { network = networkFailure(e); bodyError = e?.name === 'SyntaxError' ? 'kein JSON' : (e?.cause?.code ?? e?.name ?? 'Abbruch'); }
  if (!res.ok) {
    const msg = String(json?.error?.message ?? res.status).slice(0, 200);
    const scope = res.status === 403 && /insufficient|scope|permission/i.test(msg);
    // Mail-Entwurfsdienst (S560): Merkmale, die der Dienst geprüft hat, kommen in error.mailService mit (Codex S560 B2)
    const ms = isServiceToken(token) && json?.error?.mailService && typeof json.error.mailService === 'object' ? json.error.mailService : null;
    if (ms?.blocked === true) throw new GmailBlockedError(`Gmail: ${msg}`);
    const code = ms && [GMAIL_PATH_NOT_ALLOWED, GMAIL_PARAM_NOT_ALLOWED, GMAIL_HISTORY_INVALID].includes(ms.code) ? ms.code : null;
    throw new GmailReadError(`Gmail API ${res.status}: ${msg}`, { status: res.status, scope: scope || ms?.scope === true, code, notFound: isNotFound(json, res.status), network });
  }
  if (bodyError || !json || typeof json !== 'object' || Array.isArray(json)) {
    throw new GmailReadError(`Gmail-Antwort unvollständig (${bodyError ?? 'kein Objekt'})`, { status: res.status, network });
  }
  return json;
}

/** Profil des Postfachs (emailAddress, historyId): prüft, dass der Token wirklich zu diesem Postfach gehört. */
export const getProfile = ({ token, mailbox, fetchImpl }) => gmailGet({ token, mailbox, path: 'profile', fetchImpl });

/** Nachrichten-IDs zur Suche `q`, höchstens `max` (neueste zuerst, wie Gmail sie liefert). */
export async function listMessageIds({ token, mailbox, q, max = 300, fetchImpl }) {
  const ids = [];
  let pageToken;
  do {
    const page = await gmailGet({ token, mailbox, path: 'messages', params: { q, maxResults: Math.min(100, max - ids.length), pageToken }, fetchImpl });
    if (page.messages !== undefined && !Array.isArray(page.messages)) throw new GmailReadError('Gmail-Nachrichtenliste ohne Liste');
    const msgs = page.messages ?? [];
    if (msgs.some((m) => typeof m?.id !== 'string' || typeof m?.threadId !== 'string')) throw new GmailReadError('Gmail-Nachrichtenliste: Eintrag ohne id/threadId');
    for (let i = 0; i < msgs.length; i++) {
      ids.push({ id: msgs[i].id, threadId: msgs[i].threadId });
      if (ids.length >= max) return { ids, truncated: Boolean(page.nextPageToken) || i < msgs.length - 1 };
    }
    pageToken = page.nextPageToken;
  } while (pageToken);
  return { ids, truncated: false };
}

export const READ_METADATA_HEADERS = Object.freeze(['From', 'To', 'Subject', 'Date', 'List-Unsubscribe', 'List-Id', 'Auto-Submitted', 'Precedence']);

/** Eine Nachricht: format 'metadata' (nur Kopfzeilen) oder 'full' (mit Text). Prüft den Aufbau grob. */
export async function getMessage({ token, mailbox, id, format = 'metadata', fetchImpl }) {
  const params = { format, ...(format === 'metadata' ? { metadataHeaders: READ_METADATA_HEADERS } : {}) };
  const msg = await gmailGet({ token, mailbox, path: `messages/${encodeURIComponent(id)}`, params, fetchImpl });
  if (msg.id !== id || typeof msg.payload !== 'object' || msg.payload === null) throw new GmailReadError(`Gmail-Nachricht ${String(id).slice(0, 40)}: Antwort unvollständig`);
  return msg;
}

/**
 * Kopfzeilen aller Nachrichten eines Threads (z. B. für einen Antwort-Entwurf im selben Thread). Nur lesend;
 * braucht einen Lese-Scope (gmail.readonly/modify), gmail.compose allein reicht nicht.
 * @returns {{ id, messages: [{ id, labelIds, headers }] }}
 */
export async function getThreadMeta({ token, mailbox, threadId, fetchImpl }) {
  const t = await gmailGet({ token, mailbox, path: `threads/${encodeURIComponent(threadId)}`, params: { format: 'metadata', metadataHeaders: ['Message-ID', 'References', 'Subject', 'From', 'To'] }, fetchImpl });
  if (t.id !== threadId || !Array.isArray(t.messages)) throw new GmailReadError(`Gmail-Thread ${String(threadId).slice(0, 40)}: Antwort unvollständig`);
  return t;
}

/** Wert einer Kopfzeile (erste Fundstelle, Groß-/Kleinschreibung egal). */
export const headerOf = (msg, name) => msg?.payload?.headers?.find((h) => String(h.name).toLowerCase() === name.toLowerCase())?.value ?? '';

/** Reine Mail-Adresse aus „Name <a@b>“ (Anzeigenamen in Anführungszeichen zuerst weg), klein geschrieben. */
export function emailOf(value) {
  const t = String(value ?? '').replace(/"[^"]*"/g, '');
  return (t.match(/<([^>]+)>/)?.[1] ?? t).trim().toLowerCase();
}

/** Teil mit „Content-Disposition: attachment“ (Groß-/Kleinschreibung egal), auch ohne Dateinamen. */
const isAttachment = (part) => /^\s*attachment\b/i.test((part?.headers ?? []).find((h) => String(h.name).toLowerCase() === 'content-disposition')?.value ?? '');

function decodePart(part) {
  const data = part?.body?.data;
  if (!data) return '';
  // Base64 ist ~4/3 so lang wie der Text: vor dem Dekodieren begrenzen.
  const buf = Buffer.from(String(data).slice(0, Math.ceil(PART_MAX * 4 / 3) + 4).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const ct = (part.headers ?? []).find((h) => String(h.name).toLowerCase() === 'content-type')?.value ?? part.mimeType ?? '';
  // auch „charset = "x"“ (Leerzeichen um das „=“, PR #22)
  const charset = /charset\s*=\s*"?([^";\s]+)"?/i.exec(ct)?.[1] ?? 'utf-8';
  try { return new TextDecoder(charset.toLowerCase()).decode(buf); } catch { return buf.toString('utf8'); }
}

/** Obergrenze für dekodierte Teile vor jeder Verarbeitung (Laufzeit). */
export const PART_MAX = 200_000;

const ENTITIES = { nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'" };
const BLOCK_END = new Set(['p', 'div', 'li', 'tr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const DROP = ['script', 'style', 'head', 'blockquote'];

/**
 * HTML grob zu Text, in EINEM Durchlauf ohne Rückverfolgung (/<[^>]*>/g war bei vielen „<“ ohne „>“
 * quadratisch). Zitatblöcke (blockquote, ab gmail_quote) und script/style/head fallen weg, Zeilenumbrüche bleiben.
 * Fehlt ein schließendes „>“ oder Ende-Tag, endet der Text dort.
 */
export function htmlToText(html) {
  const src = String(html ?? '').slice(0, PART_MAX);
  const lower = src.toLowerCase();
  let out = '';
  let i = 0;
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt === -1) { out += src.slice(i); break; }
    out += src.slice(i, lt);
    const gt = src.indexOf('>', lt + 1);
    if (gt === -1) break;
    const tag = lower.slice(lt + 1, gt);
    const name = /^\/?([a-z0-9]+)/.exec(tag)?.[1] ?? '';
    i = gt + 1;
    if (!tag.startsWith('/') && /class\s*=\s*"?[^">]*gmail_quote/.test(tag)) break;
    if (!tag.startsWith('/') && DROP.includes(name)) {
      const end = lower.indexOf(`</${name}`, i);
      if (end === -1) break;
      const close = src.indexOf('>', end);
      if (close === -1) break;
      i = close + 1;
      out += '\n';
      continue;
    }
    if (name === 'br' || (tag.startsWith('/') && BLOCK_END.has(name))) out += '\n';
    else out += ' ';
  }
  return out
    .replace(/&(nbsp|amp|lt|gt|quot|apos|#39);/gi, (_, e) => ENTITIES[e.toLowerCase()])
    .replace(/&#(\d{1,7});/g, (_, n) => { const c = Number(n); return c > 31 && c < 0x110000 ? String.fromCodePoint(c) : ' '; })
    .replace(/[ \t]+/g, ' ').replace(/\n\s*\n+/g, '\n');
}

/**
 * Text einer Nachricht (format 'full'): erster text/plain-Teil, sonst text/html als Text. Anhänge werden nie gelesen.
 * html = roher HTML-Teil (falls vorhanden, auch neben text/plain), z. B. für Link-Ziele, die der Text verliert.
 * Teile mit Content-Disposition attachment fallen weg, auch ohne Dateinamen.
 * @returns {{ text: string, source: 'plain'|'html'|'none', html: string|null, truncated: boolean, htmlTruncated: boolean }}
 */
export function messageText(msg) {
  const parts = [];
  const walk = (p, depth = 0, parent = null) => {
    if (!p || depth > 8) return;
    if (p.filename || isAttachment(p)) return; // Anhang (auch ohne Dateinamen, PR #22)
    if (Array.isArray(p.parts)) { for (const c of p.parts) walk(c, depth + 1, p); return; }
    parts.push({ p, parent });
  };
  walk(msg?.payload);
  const typ = (p) => String(p.mimeType).toLowerCase();
  // Leerer text/plain-Teil (manche Programme) → auf HTML zurückfallen.
  const plain = parts.find(({ p }) => typ(p) === 'text/plain' && decodePart(p).trim())?.p;
  const erstes = parts.find(({ p }) => typ(p) === 'text/html');
  // Apple Mail mit Foto: multipart/mixed [text/html, image, text/html] — der Body sind alle HTML-Teile dieses Knotens
  // in Reihenfolge (PR #22); sonst nur der erste.
  const htmlTeile = !erstes ? []
    : String(erstes.parent?.mimeType).toLowerCase() === 'multipart/mixed'
      ? parts.filter(({ p, parent }) => parent === erstes.parent && typ(p) === 'text/html').map(({ p }) => p)
      : [erstes.p];
  const html = htmlTeile[0];
  const raw = html ? htmlTeile.map(decodePart).join('') : null;
  // truncated: der gewählte Teil war länger als PART_MAX und ist schon beim Dekodieren gekürzt
  const gekuerzt = (p) => String(p?.body?.data ?? '').length > Math.ceil(PART_MAX * 4 / 3) + 4;
  const htmlTruncated = htmlTeile.some(gekuerzt);
  if (plain) return { text: decodePart(plain), source: 'plain', html: raw, truncated: gekuerzt(plain), htmlTruncated };
  if (html) return { text: htmlToText(raw), source: 'html', html: raw, truncated: htmlTruncated, htmlTruncated };
  return { text: '', source: 'none', html: null, truncated: false, htmlTruncated: false };
}
