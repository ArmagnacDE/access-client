// Vorhandene Entwürfe eines Verlaufs: finden, vor dem Ersetzen oder Löschen prüfen, sichern, danach gegenprüfen (Sascha
// 22.12.2026, Thema 139: „exakt eine email pro kunde“ in den Entwürfen). Gelesen wird nur über den Gmail-Wächter
// (Sicherheitsmails gesperrt) mit gmail.readonly; geschrieben wird hier nur die lokale Sicherung.

import { chmodSync, closeSync, constants as FS, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, realpathSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { gmailGet, headerOf } from '../gmail.js';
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

// Ein Entwurf im Papierkorb liegt nicht mehr „in den Entwürfen“ und zählt nicht.
export const isDraft = (m) => (m?.labelIds ?? []).includes('DRAFT') && !m.labelIds.includes('TRASH');

const datumOf = (m) => headerOf(m, 'Date') || (Number(m?.internalDate) > 0 ? new Date(Number(m.internalDate)).toISOString() : null);
/** Kurzangaben eines Entwurfs, ohne Text. */
export const draftSummary = (m) => ({ nachrichtId: m.id, an: headerOf(m, 'To') || null, cc: headerOf(m, 'Cc') || null, betreff: headerOf(m, 'Subject'), datum: datumOf(m) });

/** Alle Nachrichten eines Verlaufs (nur Kopfzeilen) und die Entwürfe darin. */
export async function threadDrafts({ token, mailbox, threadId, fetchImpl }) {
  const t = await gmailGet({ token, mailbox, path: `threads/${threadId}`, params: { format: 'metadata', metadataHeaders: ['From', 'To', 'Cc', 'Subject', 'Date'] }, fetchImpl });
  if (t.id !== threadId || !Array.isArray(t.messages) || t.messages.some((m) => typeof m?.id !== 'string')) throw new AccessReadError('Verlauf: Antwort unvollständig');
  return { messages: t.messages, entwuerfe: t.messages.filter(isDraft).map(draftSummary) };
}

/** Dateinamen aller Anhänge (auch eingebettete Bilder und Teile ohne Namen). */
export function attachmentNames(msg) {
  const out = [];
  const walk = (p, d = 0) => {
    if (!p || d > 20) return;
    const cd = (p.headers ?? []).find((h) => String(h.name).toLowerCase() === 'content-disposition')?.value ?? '';
    if (p.filename || /^\s*attachment\b/i.test(cd)) { out.push(p.filename || '(ohne Namen)'); return; }
    for (const c of Array.isArray(p.parts) ? p.parts : []) walk(c, d + 1);
  };
  walk(msg?.payload);
  return out;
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
 * Entwurf vollständig (raw) lokal sichern, bevor er ersetzt oder gelöscht wird: Ordner 700, neue Datei 600, nie in einem Git-Repo.
 * Jeder Fehler wirft; der Aufrufer schreibt dann nichts in Gmail. `nichts`: Ende der Meldung („nichts geändert“).
 * @returns {string} Pfad der Sicherung (.eml)
 */
export function saveDraftBackup({ dir, mailbox, messageId, raw, nichts }) {
  const fehler = (t) => new AccessReadError(`Sicherung des alten Entwurfs: ${t}; ${nichts}`);
  const bytes = typeof raw === 'string' && /^[A-Za-z0-9_+/=-]+$/.test(raw) ? Buffer.from(raw, 'base64url') : null;
  if (!bytes?.length) throw fehler('Gmail lieferte keinen vollständigen Entwurf');
  let ziel;
  let fd = null;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = lstatSync(dir);
    if (!st.isDirectory() || st.uid !== process.getuid()) throw Object.assign(new Error(), { code: 'Ordner gehört nicht diesem Benutzer oder ist ein Link' });
    if (st.mode & 0o077) chmodSync(dir, 0o700);
    ziel = join(realpathSync(dir), `${new Date().toISOString().replace(/[:.]/g, '-')}_${mailbox.replace(/[^a-z0-9@.-]/gi, '_')}_${messageId}.eml`);
    if (insideGitRepo(ziel)) throw Object.assign(new Error(), { code: 'Ordner liegt in einem Git-Repo' });
    fd = openSync(ziel, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
    writeFileSync(fd, bytes);
    fsyncSync(fd);
    if (fstatSync(fd).size !== bytes.length) throw Object.assign(new Error(), { code: 'Datei unvollständig' });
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
 * Gegenprobe nach dem Schreiben: `lesen` liefert { ok, … }. Wirft nie: Der schreibende Aufruf hat gewirkt, eine
 * gescheiterte Prüfung ist ein Befund in der Ausgabe, kein Fehler des Aufrufs.
 */
export async function probe(lesen, delays = PROBE_DELAYS_MS) {
  for (let i = 0; ; i++) {
    let r;
    try { r = await lesen(); } catch (e) { r = { ok: false, fehler: String(e?.message ?? e).slice(0, 200) }; }
    if (r.ok || i >= delays.length) return r;
    await new Promise((f) => { setTimeout(f, delays[i]); });
  }
}
