// Vorhandene Entwürfe eines Verlaufs: finden, vor dem Ersetzen oder Löschen prüfen, sichern, danach gegenprüfen (Sascha
// 22.12.2026, Thema 139: „exakt eine email pro kunde“ in den Entwürfen). Gelesen wird nur über den Gmail-Wächter
// (Sicherheitsmails gesperrt) mit gmail.readonly; geschrieben wird hier nur die lokale Sicherung.

import { closeSync, constants as FS, existsSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, realpathSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { gmailGet, headerOf, htmlToText, messageText } from '../gmail.js';
import { getDelegatedToken } from '../google-auth.js';
import { AccessReadError, delegationHint } from '../read/accounts.js';
import { insideGitRepo } from '../read/cli.js';

/** Token des delegierten Dienstkontos für genau einen Scope. */
export async function mailToken(keyFile, mailbox, scope, fetchImpl) {
  try {
    return await getDelegatedToken({ datei: keyFile, sub: mailbox, scopes: [scope], allowedScopes: [scope], fetchImpl });
  } catch (e) {
    if (/nicht lesbar \(ENOENT\)/.test(String(e?.message))) throw new AccessReadError('Schlüssel der Mail-Delegierung fehlt');
    throw delegationHint(e, mailbox);
  }
}

/** Nachrichten-ID eines Entwurfs, wie sie access-read und die Meldungen hier nennen. */
export const MESSAGE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** Im Verlauf liegt schon ein Entwurf; nichts angelegt (Exit 3). `entwuerfe` trägt die Angaben je Entwurf. */
export class DraftExistsError extends Error {
  constructor({ postfach, verlauf, entwuerfe }) {
    super(`Im Verlauf ${entwuerfe.length === 1 ? 'liegt schon ein Entwurf' : `liegen schon ${entwuerfe.length} Entwürfe`}; nichts angelegt. `
      + `Ersetzen mit --replace <nachrichten-id>: ${entwuerfe.map((e) => e.nachrichtId).join(', ')}`);
    this.name = 'DraftExistsError';
    this.postfach = postfach;
    this.verlauf = verlauf;
    this.entwuerfe = entwuerfe;
  }
}

/**
 * Der alte Entwurf trägt Empfänger, Kopien oder einen Absender, die der neue still verlöre; nichts geändert (Exit 1).
 * `abweichungen`: [{ feld: 'to'|'cc'|'bcc'|'from', alt, neu }]. Die Meldung nennt nur die Felder, keine Adressen.
 */
export class ReplaceMismatchError extends Error {
  constructor({ postfach, verlauf, nachrichtId, abweichungen }) {
    const wie = { to: 'An (mit --to angeben)', cc: "Cc (mit --cc angeben, --cc '' für bewusst ohne)", bcc: 'Bcc (geht hier nicht, in Gmail bearbeiten)', from: 'Absender (geht hier nicht, in Gmail bearbeiten)' };
    super(`replace: Der alte Entwurf weicht ab in ${abweichungen.map((a) => wie[a.feld]).join(', ')}; nichts geändert`);
    this.name = 'ReplaceMismatchError';
    Object.assign(this, { postfach, verlauf, nachrichtId, abweichungen });
  }
}

/**
 * Nach dem PUT ist nicht belegt, dass der Entwurf richtig ersetzt ist: unklare Antwort oder Gegenprobe nicht bestanden
 * bzw. nicht lesbar (Exit 1). Nie wiederholen; `sicherung` ist der Pfad der alten Fassung. entwurfId, nachrichtId und
 * gegenprobe fehlen, wenn schon die Antwort des PUT unklar war.
 */
export class ReplaceUnverifiedError extends Error {
  constructor(meldung, angaben) {
    super(`${meldung}. Sicherung des alten Entwurfs: ${angaben.ersetzt.sicherung}`);
    this.name = 'ReplaceUnverifiedError';
    Object.assign(this, angaben);
  }
}

// Ein Entwurf im Papierkorb liegt nicht mehr „in den Entwürfen“ und zählt nicht.
export const isDraft = (m) => (m?.labelIds ?? []).includes('DRAFT') && !m.labelIds.includes('TRASH');

/** Labels lesbar? Gmail lässt labelIds weg, wenn eine Nachricht keins trägt; jeder andere Wert ist unklar, nicht „kein Entwurf“. */
const labelsKlar = (m) => m?.labelIds === undefined || Array.isArray(m.labelIds);

const datumOf = (m) => headerOf(m, 'Date') || (Number(m?.internalDate) > 0 ? new Date(Number(m.internalDate)).toISOString() : null);
/** Kurzangaben eines Entwurfs, ohne Text. */
export const draftSummary = (m) => ({ nachrichtId: m.id, an: headerOf(m, 'To') || null, cc: headerOf(m, 'Cc') || null, betreff: headerOf(m, 'Subject'), datum: datumOf(m) });

/** Nachricht mit Kopfzeilen und jedem Textteil samt Inhalt? Große Teile liefert Gmail als Verweis (attachmentId), das ist kein Lesefehler. */
const ganz = (m) => {
  const teil = (p, d = 0) => (Array.isArray(p?.parts) ? d > 40 || p.parts.every((c) => teil(c, d + 1))
    : !TEXT_TYPES.has(String(p?.mimeType).toLowerCase()) || !(p.body?.size > 0) || Boolean(p.body.data || p.body.attachmentId));
  return Array.isArray(m.payload?.headers) && (isDraft(m) || teil(m.payload));
};

/**
 * Alle Nachrichten eines Verlaufs (nur Kopfzeilen, mit `voll` samt Text) und die Entwürfe darin. `enthaelt`: ID einer
 * Nachricht, die darin liegen muss; fehlt sie, ist die Antwort unvollständig und „kein Entwurf“ nicht belegt.
 */
export async function threadDrafts({ token, mailbox, threadId, enthaelt = null, voll = false, fetchImpl }) {
  const params = voll ? { format: 'full' } : { format: 'metadata', metadataHeaders: ['From', 'To', 'Cc', 'Subject', 'Date'] };
  const t = await gmailGet({ token, mailbox, path: `threads/${threadId}`, params, fetchImpl, ...(voll ? { timeoutMs: 60_000 } : {}) });
  if (t.id !== threadId || !Array.isArray(t.messages) || t.messages.some((m) => typeof m?.id !== 'string' || !labelsKlar(m) || (voll && !ganz(m)))
    || (enthaelt != null && !t.messages.some((m) => m.id === enthaelt))) throw new AccessReadError('Verlauf: Antwort unvollständig');
  return { messages: t.messages, entwuerfe: t.messages.filter(isDraft).map(draftSummary) };
}

/**
 * Verlauf eines Entwurfs, der ohne Ausgangsmail ersetzt werden soll: gelesen aus dem Entwurf selbst (nur Kopfzeilen, über
 * den Wächter). Fehlt er oder ist er kein Entwurf (mehr): Fehler, nichts geändert.
 * @returns {Promise<string>}
 */
export async function draftThreadId({ token, mailbox, id, fetchImpl }) {
  const m = await messageOrNull({ token, mailbox, id, fetchImpl });
  if (!m) throw new AccessReadError(`replace: Nachricht ${id} gibt es im Postfach nicht oder sie wurde inzwischen bearbeitet (neue ID); nichts geändert`);
  if (!isDraft(m)) throw new AccessReadError(`replace: Nachricht ${id} ist kein Entwurf oder liegt im Papierkorb; nichts geändert`);
  return m.threadId;
}

/** Nachricht (nur Kopfzeilen) oder null, wenn Gmail sie nicht kennt (404); jeder andere Fehler wirft. */
export async function messageOrNull({ token, mailbox, id, fetchImpl }) {
  let m;
  try { m = await gmailGet({ token, mailbox, path: `messages/${id}`, params: { format: 'metadata', metadataHeaders: ['From', 'Subject'] }, fetchImpl }); } catch (e) {
    if (e?.status === 404) return null;
    throw e;
  }
  if (m.id !== id || typeof m.threadId !== 'string' || !labelsKlar(m)) throw new AccessReadError('Nachricht: Antwort unvollständig');
  return m;
}

/**
 * Ist der Entwurf erkennbar eine Antwort? Geprüft an den Bytes `raw`, die gesichert und vor dem PUT verglichen werden
 * (Antwort-Kopfzeilen), und an `voll` (format full): Betreff mit Re/Aw, Zitat im HTML oder „> “ im Klartext. Eine Antwort
 * auf eine Mail ohne Message-ID trägt keine Antwort-Kopfzeilen, darum reichen die allein nicht.
 */
export function looksLikeReply(raw, voll) {
  const kopf = Buffer.from(String(raw ?? ''), 'base64url').toString('latin1').split(/\r?\n\r?\n/, 1)[0];
  if (/^(in-reply-to|references)[ \t]*:/im.test(kopf) || headerOf(voll, 'In-Reply-To') || headerOf(voll, 'References')) return true;
  if (/^\s*(re|aw|antw)\s*:/i.test(headerOf(voll, 'Subject'))) return true;
  const { text, html } = messageText(voll);
  return /gmail_quote|<blockquote/i.test(html ?? '') || /^>/m.test(text ?? '');
}

const TEXT_TYPES = new Set(['text/plain', 'text/html']);
/**
 * Dateinamen aller Teile, die nicht Text der Mail sind: Anhänge, eingebettete Bilder (inline, Content-ID), Teile mit
 * attachmentId oder fremdem Typ, auch ohne Namen. Zu tief verschachtelt: Fehler statt stilles Ende.
 */
export function attachmentNames(msg) {
  const out = [];
  const walk = (p, d = 0) => {
    if (!p) return;
    if (d > 20) throw new AccessReadError('Entwurf ist zu tief verschachtelt; nichts geändert');
    const typ = String(p.mimeType ?? '').toLowerCase();
    const cd = (p.headers ?? []).find((h) => String(h.name).toLowerCase() === 'content-disposition')?.value ?? '';
    const parts = Array.isArray(p.parts) ? p.parts : [];
    const fremd = !parts.length && typ && !TEXT_TYPES.has(typ) && !typ.startsWith('multipart/');
    if (p.filename || /^\s*attachment\b/i.test(cd) || p.body?.attachmentId || fremd) { out.push(p.filename || '(ohne Namen)'); return; }
    for (const c of parts) walk(c, d + 1);
  };
  walk(msg?.payload);
  return out;
}

/**
 * Alle Adressen einer Liste (Kopfzeile oder Array) zum Vergleich: ohne Namen, klein, sortiert. Nicht an Kommas getrennt:
 * Gmail liefert Namen dekodiert, „Müller, Jörg <a@b>“ kann dann ohne Anführungszeichen dastehen.
 */
export const addressesOf = (v) => [...new Set((Array.isArray(v) ? v.join(', ') : String(v ?? '')).replace(/"[^"]*"/g, ' ').toLowerCase().match(/[^\s<>(),;:"]+@[^\s<>(),;:"]+/g) ?? [])].sort().join(', ');

const glatt = (t) => String(t ?? '').replace(/\s+/g, ' ').trim();
/**
 * Trägt die Nachricht `m` (format full) den gesendeten Entwurf? Verglichen: Betreff, An, Cc, Text (Leerraum egal, HTML
 * als Text bis zum Zitat, wie messageText gekürzt) und Zahl der Anhänge. Bei gleicher Nachrichten-ID wie vorher
 * (`streng`) auch das HTML selbst, denn dann ist der Inhalt der einzige Beleg.
 */
export function sameDraft(m, { to, cc, subject, html, text, attachments }, { streng = false } = {}) {
  const istHtml = typeof html === 'string';
  // Erwartung durch dieselbe Dekodierung und Kürzung schicken wie die gelesene Nachricht
  const soll = messageText({ payload: { mimeType: istHtml ? 'text/html' : 'text/plain', headers: [{ name: 'Content-Type', value: 'text/plain; charset="UTF-8"' }], body: { data: Buffer.from(istHtml ? html : text, 'utf8').toString('base64url') } } });
  const ist = messageText(m);
  return glatt(headerOf(m, 'Subject')) === glatt(subject) && addressesOf(headerOf(m, 'To')) === addressesOf(to) && addressesOf(headerOf(m, 'Cc')) === addressesOf(cc)
    && glatt(istHtml ? htmlToText(ist.html) : ist.text) === glatt(soll.text) && (!streng || !istHtml || glatt(ist.html) === glatt(soll.html))
    && attachmentNames(m).length === attachments.length;
}

/** Eine Nachricht vollständig (format full oder raw) lesen und gegen ID und Verlauf prüfen. */
export async function readDraftMessage({ token, mailbox, id, threadId = null, format, fetchImpl }) {
  const m = await gmailGet({ token, mailbox, path: `messages/${id}`, params: { format }, fetchImpl, timeoutMs: 60_000 });
  if (m?.id !== id || typeof m.threadId !== 'string' || (threadId != null && m.threadId !== threadId)) throw new AccessReadError('Entwurf: Antwort unvollständig oder anderer Verlauf');
  if (!isDraft(m)) throw new AccessReadError('Nachricht ist kein Entwurf (Label DRAFT fehlt)');
  return m;
}

export const draftBackupDir = (env = process.env) => join(env.HOME || homedir(), '.local', 'state', 'access-mail', 'draft-backup');

/**
 * raw (base64url) streng dekodieren und auf erkennbare Lücken prüfen: Kopfzeilen, Leerzeile, bei multipart die
 * Schlussgrenze, bei base64-Text ganze Vierergruppen. null, wenn etwas fehlt. Ein Schnitt mitten im Klartext ist so nicht
 * erkennbar; davor schützt nur, dass rawGet eine abgebrochene Antwort ablehnt.
 */
export function completeMime(raw) {
  if (typeof raw !== 'string' || !/^[A-Za-z0-9_-]+={0,2}$/.test(raw)) return null;
  const ohne = raw.replace(/=+$/, '');
  const bytes = Buffer.from(ohne, 'base64url');
  if (bytes.toString('base64url') !== ohne) return null;
  const mime = bytes.toString('latin1');
  const ende = /\r?\n\r?\n/.exec(mime);
  if (!ende) return null;
  const kopf = mime.slice(0, ende.index).replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/);
  if (!kopf.every((z) => /^[!-9;-~]+[ \t]*:/.test(z))) return null;
  const wert = (n) => kopf.find((z) => z.toLowerCase().startsWith(`${n}:`))?.slice(n.length + 1).trim() ?? '';
  const rumpf = mime.slice(ende.index + ende[0].length);
  if (/^multipart\//i.test(wert('content-type'))) {
    const g = /boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i.exec(wert('content-type'));
    return g && rumpf.includes(`--${g[1] ?? g[2]}--`) ? bytes : null;
  }
  if (/^base64$/i.test(wert('content-transfer-encoding')) && rumpf.replace(/\s+/g, '').length % 4) return null;
  return bytes;
}

/** Liegt `dir` (muss noch nicht existieren) aufgelöst in einem Git-Repo? */
function dirInGitRepo(dir) {
  const ganz = resolve(dir);
  let da = ganz;
  while (!existsSync(da)) da = dirname(da);
  return insideGitRepo(join(realpathSync(da), relative(da, ganz), 'x'));
}

/**
 * Entwurf vollständig (raw) lokal sichern, bevor er ersetzt oder gelöscht wird: neue Datei 600, nie in einem Git-Repo. Einen fehlenden
 * Ordner legt sie mit 700 an; an einem vorhandenen ändert sie nichts, lehnt ihn aber ab, wenn andere darin schreiben dürfen.
 * Jeder Fehler wirft; der Aufrufer schreibt dann nichts in Gmail. `nichts`: Ende der Meldung („nichts geändert“).
 * @returns {string} Pfad der Sicherung (.eml)
 */
export function saveDraftBackup({ dir, mailbox, messageId, raw, nichts }) {
  const fehler = (t) => new AccessReadError(`Sicherung des alten Entwurfs: ${t}; ${nichts}`);
  const grund = (code) => Object.assign(new Error(), { code });
  const bytes = completeMime(raw);
  if (!bytes) throw fehler('Gmail lieferte keinen vollständigen Entwurf');
  let ziel;
  let fd = null;
  try {
    if (dirInGitRepo(dir)) throw grund('Ordner liegt in einem Git-Repo');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = lstatSync(dir);
    if (!st.isDirectory() || st.uid !== process.getuid()) throw grund('Ordner gehört nicht diesem Benutzer oder ist ein Link');
    if (st.mode & 0o022) throw grund('Ordner ist für andere beschreibbar');
    ziel = join(realpathSync(dir), `${new Date().toISOString().replace(/[:.]/g, '-')}_${mailbox.replace(/[^a-z0-9@.-]/gi, '_')}_${messageId}.eml`);
    fd = openSync(ziel, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
    writeFileSync(fd, bytes);
    fsyncSync(fd);
    if (fstatSync(fd).size !== bytes.length) throw grund('Datei unvollständig');
    return ziel;
  } catch (e) {
    if (fd != null) removeBackup(ziel);
    throw fehler(e?.code ?? 'Fehler');
  } finally { if (fd != null) closeSync(fd); }
}

/** Unbenutzte Sicherung entfernen: In Gmail ist nichts geschrieben worden, der Entwurf steht dort unverändert. */
export function removeBackup(p) { try { unlinkSync(p); } catch { /* bleibt liegen, 600 */ } }

/** Pausen zwischen den Versuchen der Gegenprobe (nur Lesen; Gmail zeigt eine Änderung evtl. verzögert). */
export const PROBE_DELAYS_MS = Object.freeze([1000, 2000]);

/**
 * Gegenprobe nach dem Schreiben: `lesen` liefert { ok, … }. Wirft nie, ein Lesefehler steht in `fehler`; was ein
 * Ergebnis mit ok: false bedeutet, entscheidet der Aufrufer (ReplaceUnverifiedError).
 */
export async function probe(lesen, delays = PROBE_DELAYS_MS) {
  for (let i = 0; ; i++) {
    let r;
    try { r = await lesen(); } catch (e) { r = { ok: false, fehler: String(e?.message ?? e).slice(0, 200) }; }
    if (r.ok || i >= delays.length) return r;
    await new Promise((f) => { setTimeout(f, delays[i]); });
  }
}
