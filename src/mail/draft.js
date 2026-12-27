// Kern von access-mail als Funktion (S112 „Ein Mail-Weg für Sessions und Agenten“): EIN Entwurf in einem Postfach über
// das delegierte Dienstkonto, optional als Antwort in den Verlauf einer Mail. Nutzen: der Befehl access-mail und
// Werkzeuge, die ihren Schlüssel selbst tragen (OpenClaw mail_draft). Kein Senden: Schreibwege sind nur
// createCheckedDraft (drafts.create) und mit `replace` updateCheckedDraft (drafts.update). Der Aufrufer konfiguriert den
// Gmail-Wächter (configureGmailGuard) vorher; Ausgangsmail und Verlauf gehen durch ihn (Sicherheitsmails gesperrt).

import { createCheckedDraft, emailOf, GMAIL_COMPOSE, GMAIL_READONLY, gmailGet, headerOf, msgIdList, updateCheckedDraft } from '../gmail.js';
import { AccessReadError } from '../read/accounts.js';
import { draftLink } from './draft-link.js';
import {
  addressesOf, attachmentNames, draftBackupDir, DraftExistsError, draftSummary, draftThreadId, isDraft, looksLikeReply, mailToken, MESSAGE_ID_RE, messageOrNull,
  probe, readDraftMessage, removeBackup, ReplaceMismatchError, ReplaceUnverifiedError, sameDraft, saveDraftBackup, threadDrafts,
} from './existing-draft.js';
import { buildThreadQuote } from './history.js';
import { withQuote } from './quote.js';
import { lockThread } from './thread-lock.js';

export { DraftExistsError, ReplaceMismatchError, ReplaceUnverifiedError };

// Prüfung je Eintrag (S112 N2, S244, S245 „Mail-Adressprüfung härten“). Ziel: was der Entwurf anzeigt, ist der echte
// Empfänger. Eine Adresse mit Anzeigenamen „Name <adresse>“ bleibt nur, wenn der Name nichts vortäuschen kann; sonst
// wird sie auf die nackte Adresse reduziert (zeigt nur den echten Empfänger) oder abgelehnt (Täuschungsversuch).
// Ohne , ; : [ ]: als Array-Eintrag ginge „Name <a,b@x>“ am Splitter vorbei und wäre für Mailprogramme zwei Empfänger,
// „a:b@x“ eine Gruppe (Codex PR #19).
const ADDR = '[^\\s@<>"(),;:[\\]]+@[^\\s@<>"(),;:[\\]]+\\.[A-Za-z]{2,}';
const NACKT = new RegExp(`^${ADDR}$`);
const MIT_NAME = new RegExp(`^([^<>]*?)[ \\t]*<(${ADDR})>$`);
// Nur schlichte ASCII-Adressen dürfen im Namen stehen (Codex PR #18): keine Unicode-Faltung (U+212A wird per
// toLowerCase zu „k“, ist aber eine andere Mailbox).
const SCHLICHT = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/;
/** An Komma/Semikolon trennen, aber nicht in Anführungszeichen („"Doe, Jane" <j@x>“, Codex S112 #4). */
function splitAddresses(t) {
  const out = []; let cur = ''; let quoted = false;
  for (const ch of t) {
    if (ch === '"') quoted = !quoted;
    if (!quoted && (ch === ',' || ch === ';')) { out.push(cur); cur = ''; } else cur += ch;
  }
  out.push(cur);
  return out;
}
const QUOTES_OK = (a) => (a.match(/"/g) ?? []).length % 2 === 0;
const asciiLower = (x) => x.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
const ats = (x) => (x.match(/@/g) ?? []).length;

/** Ein Eintrag → geprüfte Form (unverändert oder nackte Adresse) oder null (abgelehnt). */
function checkAddress(a) {
  // Backslash: splitAddresses kennt kein \", Mailprogramme schon („"a\" <kunde@x>, \"" <angreifer@y>“, reviewer PR #18)
  // Länge vor den Regexen (MIT_NAME ist bei langen Leerzeichen-Läufen quadratisch, Fable PR #19); Steuer- und
  // Formatzeichen (Bidi U+202E dreht die Anzeige um) außer Tab gesperrt
  if (a.length > 500 || /[\r\n\\]/.test(a) || /[\p{Cc}\p{Cf}]/u.test(a.replace(/\t/g, '')) || !QUOTES_OK(a)) return null;
  // Homoglyph-@ (U+FF20 ＠, U+FE6B ﹫ …): NFKC macht daraus „@“, die Prüfungen unten sähen es nicht (S245)
  if (ats(a.normalize('NFKC')) !== ats(a)) return null;
  const ohneQuotes = a.replace(/"[^"]*"/g, '');
  // , ; außerhalb von Anführungszeichen: als Array-Eintrag (kein Splitter) für Mailprogramme zwei Einträge (Fable PR #19)
  if (/[,;]/.test(ohneQuotes)) return null;
  // Klammern außerhalb von Anführungszeichen sind RFC-Kommentare: „(a <kunde@x>, b) <angreifer@y>“ ist EIN Empfänger
  // angreifer@, splitAddresses sähe zwei; „kunde(x)@firma“ ist kunde@firma (S245, Codex PR #18). Kein Parser: nur
  // ausgeglichene, nicht verschachtelte Kommentare im Namen (vor <>), dann fällt der Name weg; sonst gesperrt.
  const kommentar = /[()]/.test(ohneQuotes);
  if (kommentar && !/^[^()<>]*(?:\([^()<>]*\)[^()<>]*)*<[^()]*>$/.test(ohneQuotes)) return null;
  if (NACKT.test(a)) return a.includes('=?') ? null : a;
  const m = MIT_NAME.exec(a);
  if (!m) return null;
  const [, name, addr] = m;
  // Encoded-Word im Adressteil („=?…?=@evil“ zeigen manche Programme dekodiert, Mailsploit-Muster; Fable PR #19)
  if (addr.includes('=?')) return null;
  if (name.includes('@')) {
    // @ im Namen nur als die Adresse selbst („"x@y" <x@y>“, „'x@y' <x@y>“, „"Florian (florian@x)" <florian@x>“, S244/
    // S245); jede andere Adresse im Namen sähe im Entwurf aus wie der Empfänger (S112 N2) → ablehnen.
    const tokens = name.match(/[^\s"'()<>,;:[\]]+@[^\s"'()<>,;:[\]]+/g) ?? [];
    const ok = SCHLICHT.test(addr) && tokens.length === ats(name)
      && tokens.every((x) => SCHLICHT.test(x) && asciiLower(x) === asciiLower(addr));
    return ok ? addr : null;
  }
  // Encoded-Word (RFC 2047) zeigen Mailprogramme dekodiert, auch wo es nicht stehen dürfte („=?UTF-8?B?…?=“ kann
  // „kunde@firma“ sein). Die Gmail-API liefert Kopfzeilen schon dekodiert (gemessen 07.12.); kommt es trotzdem an
  // (Aufrufer, Anführungszeichen), wird der Name weggelassen (S245).
  if (name.includes('=?') || kommentar) return addr;
  return a;
}

/**
 * Adressliste aus „a@b, c@d“ oder Array → geprüfte Einträge (je unverändert oder auf die nackte Adresse reduziert);
 * wirft bei Zeilenumbruch, Backslash, Kommentar oder ungültiger bzw. täuschender Adresse.
 */
export function addressList(v, feld) {
  const roh = (Array.isArray(v) ? v : splitAddresses(String(v ?? ''))).map((x) => String(x));
  // Zeilenumbruch vor dem Trimmen prüfen, sonst fiele er am Rand still weg (Codex PR #19)
  const umbruch = roh.find((x) => /[\r\n]/.test(x));
  if (umbruch != null) throw new AccessReadError(`${feld}: „${umbruch.trim().slice(0, 60).replace(/[\r\n]/g, '⏎')}“ ist keine Adresse`, { usage: true });
  return roh.map((x) => x.trim()).filter(Boolean).map((a) => {
    const r = checkAddress(a);
    if (r == null) throw new AccessReadError(`${feld}: „${a.slice(0, 60).replace(/[\r\n]/g, '⏎')}“ ist keine Adresse`, { usage: true });
    return r;
  });
}

/** Kopfzeilen der Ausgangsmail für eine Antwort (über den Wächter, Scope gmail.readonly). */
async function replyBase(keyFile, mailbox, id, fetchImpl) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(String(id))) throw new AccessReadError('replyTo braucht eine Mail-ID (aus der Suche)', { usage: true });
  const m = await gmailGet({
    token: await mailToken(keyFile, mailbox, GMAIL_READONLY, fetchImpl), mailbox, path: `messages/${id}`, fetchImpl,
    params: { format: 'metadata', metadataHeaders: ['From', 'To', 'Reply-To', 'Subject', 'Message-ID', 'References'] },
  });
  if (m?.id !== id || typeof m.threadId !== 'string') throw new AccessReadError('Ausgangsmail: Antwort unvollständig');
  const messageId = msgIdList(headerOf(m, 'Message-ID'));
  return {
    // Antwort auf die eigene Mail (letzte im Verlauf von diesem Postfach): an deren Empfänger, nicht an sich selbst (N1)
    an: emailOf(headerOf(m, 'From')) === mailbox ? headerOf(m, 'To') : (headerOf(m, 'Reply-To') || headerOf(m, 'From')), betreff: headerOf(m, 'Subject'),
    reply: { inReplyTo: messageId, references: `${msgIdList(headerOf(m, 'References'))} ${messageId}`.trim(), threadId: m.threadId },
  };
}

const betreffKern = (b) => String(b ?? '').replace(/^(\s*(re|aw|antw)\s*:)+/i, '').replace(/\s+/g, ' ').trim();
/**
 * Bleibt der Ersatz im Verlauf? Laut API-Schema (users.drafts/messages, threadId) müssen In-Reply-To/References stimmen
 * und der Betreff passen; sonst geriete der Entwurf des Kunden aus seinem Verlauf. Nur für replace.
 */
function assertStaysInThread(base, betreff) {
  if (!base.reply.inReplyTo) throw new AccessReadError('replace: Die Ausgangsmail hat keine verwertbare Message-ID, der Entwurf fiele aus dem Verlauf; nichts geändert');
  if (betreffKern(betreff) !== betreffKern(base.betreff)) throw new AccessReadError('replace: Der Betreff passt nicht zur Ausgangsmail, der Entwurf fiele aus dem Verlauf; nichts geändert');
}

/** Was der alte Entwurf an Empfängern und Absender trägt und der neue still verlöre. `toGegeben`/`ccGegeben`: ausdrücklich angegeben. */
function mismatches(voll, { mailbox, an, kopie, toGegeben, ccGegeben }) {
  const out = [];
  const [to, cc, bcc, from] = ['To', 'Cc', 'Bcc', 'From'].map((n) => headerOf(voll, n));
  if (!toGegeben && addressesOf(to) && addressesOf(to) !== addressesOf(an)) out.push({ feld: 'to', alt: to, neu: an.join(', ') });
  if (!ccGegeben && addressesOf(cc) && addressesOf(cc) !== addressesOf(kopie)) out.push({ feld: 'cc', alt: cc, neu: kopie.join(', ') || null });
  if (addressesOf(bcc)) out.push({ feld: 'bcc', alt: bcc, neu: null });
  if (addressesOf(from) && addressesOf(from) !== mailbox.toLowerCase()) out.push({ feld: 'from', alt: from, neu: mailbox });
  return out;
}

/**
 * Ohne Ausgangsmail wird nur ein Entwurf ersetzt, der allein in seinem Verlauf liegt. Jede andere Nachricht zählt, auch
 * im Papierkorb: Der Entwurf kann dann eine Antwort sein und verlöre Zitat und Antwort-Kopfzeilen.
 */
function assertAlone(messages, id) {
  const andere = messages.filter((m) => m.id !== id);
  if (!andere.length) return;
  const istEntwurf = (m) => (m.labelIds ?? []).includes('DRAFT');
  const [entwuerfe, mails] = [andere.filter(istEntwurf), andere.filter((m) => !istEntwurf(m))].map((l) => l.map((m) => m.id).join(', '));
  throw new AccessReadError(`replace: Entwurf ${id} liegt nicht allein im Verlauf; nichts geändert.`
    + (mails ? ` Für eine Antwort die Ausgangsmail mit --reply-to angeben, im Verlauf liegen: ${mails}.` : '')
    + (entwuerfe ? ` Dort liegt ein weiterer Entwurf (evtl. im Papierkorb), erst in Gmail klären: ${entwuerfe}.` : ''));
}

/**
 * Alten Entwurf `id` vor dem Ersetzen prüfen: liegt im Verlauf der Ausgangsmail (`allein`: ohne Ausgangsmail und als
 * einzige Nachricht in seinem), trägt DRAFT, hat genau diese Nachrichten-ID, und weder Anhang noch Empfänger noch
 * Absender gingen unbemerkt verloren. Schreibt nichts.
 */
async function checkReplace({ readToken, mailbox, threadId, verlauf, id, allein, attachments, empfaenger, fetchImpl }) {
  const vorhanden = verlauf.entwuerfe.map((e) => e.nachrichtId).join(', ') || 'keine';
  const m = verlauf.messages.find((x) => x.id === id);
  if (!m) throw new AccessReadError(`replace: Nachricht ${id} liegt nicht im Verlauf${allein ? '' : ' der Ausgangsmail'} oder wurde inzwischen bearbeitet (neue ID); nichts geändert. Entwürfe im Verlauf: ${vorhanden}`);
  if (!verlauf.entwuerfe.some((e) => e.nachrichtId === id)) throw new AccessReadError(`replace: Nachricht ${id} ist kein Entwurf; nichts geändert. Entwürfe im Verlauf: ${vorhanden}`);
  if (allein) assertAlone(verlauf.messages, id);
  // raw zuerst: Genau diese Bytes werden gesichert und vor dem PUT verglichen; was danach geprüft wird, ist nie älter.
  const { raw } = await readDraftMessage({ token: readToken, mailbox, id, threadId, format: 'raw', fetchImpl });
  const voll = await readDraftMessage({ token: readToken, mailbox, id, threadId, format: 'full', fetchImpl });
  if (!voll.payload) throw new AccessReadError('replace: Gmail lieferte den alten Entwurf unvollständig; nichts geändert');
  // Ausgangsmail gelöscht oder ohne Message-ID: Der Entwurf liegt allein, ist aber eine Antwort und verlöre Bezug und Zitat.
  if (allein && looksLikeReply(raw, voll)) {
    throw new AccessReadError(`replace: Entwurf ${id} ist eine Antwort, deren Ausgangsmail nicht im Verlauf liegt; nichts geändert. Bitte in Gmail bearbeiten`);
  }
  const anhaenge = attachmentNames(voll);
  if (anhaenge.length && !attachments.length) {
    throw new AccessReadError(`replace: Der alte Entwurf hat Anhänge, die beim Ersetzen verloren gingen; nichts geändert. Mit --attach neu angeben: ${anhaenge.map((n) => n.slice(0, 80)).join(', ')}`);
  }
  const abweichungen = mismatches(voll, { mailbox, ...empfaenger });
  if (abweichungen.length) throw new ReplaceMismatchError({ postfach: mailbox, verlauf: threadId, nachrichtId: id, abweichungen });
  return { alt: { ...draftSummary(voll), anhaenge }, raw };
}

/**
 * Sichern, ersetzen, gegenprüfen. Ohne Sicherung kein schreibender Aufruf; ohne bestandene Gegenprobe kein Erfolg.
 * Ohne Ausgangsmail (draft.reply null) darf Gmail den Entwurf in einen anderen Verlauf legen: Dann gilt die Gegenprobe
 * dort, und die alte Nachricht darf nicht mehr als Entwurf daliegen (`alterEntwurfWeg`).
 */
async function replaceDraft({ readToken, mailbox, threadId, alt, raw, backupDir, probeDelaysMs, fetchImpl, ...draft }) {
  const sicherung = saveDraftBackup({ dir: backupDir, mailbox, messageId: alt.nachrichtId, raw, nichts: 'nichts geändert' });
  const ersetzt = { ...alt, sicherung };
  const ort = { postfach: mailbox, verlauf: threadId, ersetzt };
  // Seit der ersten Prüfung kann eine Mail in den Verlauf gekommen sein; der Vergleich des Entwurfs selbst sähe das nicht.
  const nochAllein = async () => assertAlone((await threadDrafts({ token: readToken, mailbox, threadId, enthaelt: alt.nachrichtId, fetchImpl })).messages, alt.nachrichtId);
  let r;
  try {
    r = await updateCheckedDraft({ ...draft, messageId: alt.nachrichtId, previousRaw: raw, ...(draft.reply ? {} : { standaloneThreadId: threadId, beforeCheck: nochAllein }), fetchImpl });
  } catch (e) {
    if (!e?.nichtsGeschrieben) throw new ReplaceUnverifiedError(e.message, ort);
    removeBackup(sicherung);
    throw e;
  }
  const gegenprobe = await probe(async () => {
    const { entwuerfe } = await threadDrafts({ token: readToken, mailbox, threadId: r.threadId, fetchImpl });
    const einer = entwuerfe.length === 1 && entwuerfe[0].nachrichtId === r.messageId;
    // Der Wechsel der Nachrichten-ID ist nicht zugesichert: Der Inhalt belegt, dass die neue Fassung im Postfach liegt.
    const inhaltGleich = einer && sameDraft(await readDraftMessage({ token: readToken, mailbox, id: r.messageId, threadId: r.threadId, format: 'full', fetchImpl }), draft, { streng: r.messageId === alt.nachrichtId });
    const ergebnis = { ok: einer && inhaltGleich, entwuerfeImVerlauf: entwuerfe.map((e) => e.nachrichtId), inhaltGleich };
    // Anderer Verlauf: Ein liegengebliebener alter Entwurf fiele dort nicht auf. Bei gleicher Nachrichten-ID ist es derselbe.
    if (r.threadId === threadId || r.messageId === alt.nachrichtId) return ergebnis;
    const alte = await messageOrNull({ token: readToken, mailbox, id: alt.nachrichtId, fetchImpl });
    const alterEntwurfWeg = !alte || !isDraft(alte);
    return { ...ergebnis, ok: ergebnis.ok && alterEntwurfWeg, alterEntwurfWeg };
  }, probeDelaysMs);
  if (!gegenprobe.ok) {
    const einer = gegenprobe.entwuerfeImVerlauf?.length === 1 && gegenprobe.entwuerfeImVerlauf[0] === r.messageId;
    let grund = 'im Verlauf liegt nicht genau dieser eine Entwurf';
    if (gegenprobe.fehler) grund = `nicht lesbar: ${gegenprobe.fehler}`;
    else if (einer) grund = gegenprobe.inhaltGleich ? 'die alte Fassung liegt noch als Entwurf im alten Verlauf' : 'der Inhalt im Postfach weicht ab';
    throw new ReplaceUnverifiedError(`Entwurf ${r.draftId} ersetzt (NICHT gesendet), aber die Gegenprobe ist nicht bestanden (${grund}); NICHT wiederholen, erst im Postfach nachsehen`,
      { ...ort, verlauf: r.threadId, entwurfId: r.draftId, nachrichtId: r.messageId, gegenprobe });
  }
  return { ...r, ersetzt, gegenprobe };
}

/**
 * @param {{ keyFile: string, mailbox: string, to?: string|string[]|null, cc?: string|string[]|null, subject?: string|null,
 *   text?: string, html?: string, replyTo?: string|null, quote?: boolean, attachments?: Array<{ filename, mime, bytes: Buffer }>,
 *   replace?: string|null, backupDir?: string, probeDelaysMs?: number[], draftLinks?: Object<string, string>, fetchImpl?: typeof fetch }} o
 *   quote (Standard true): bei replyTo unten den bisherigen Verlauf anhängen (history.js), frisch gelesen
 *   zitat in der Antwort: true, wenn der Verlauf im Entwurf steht. false mit zitatGrund, wenn nur sein Bau scheitert, keine
 *   Nachricht allen Empfängern bekannt ist oder daneben kein Platz ist; zitatHinweis sagt, was im Verlauf fehlt.
 *   draftLinks (ab v1.16.0): je Postfach (klein geschrieben) der Anfang des Links auf einen Entwurf, siehe draft-link.js;
 *   ohne Eintrag zeigt `link` wie bisher auf die Entwürfe in Gmail.
 *   quoteBuilder nur für Tests (Standard buildThreadQuote).
 *   replace: Nachrichten-ID des alten Entwurfs im selben Verlauf, den dieser hier ersetzt; der alte wird vorher nach
 *   backupDir gesichert. Ohne replyTo (ab v1.14.1) nur für eine neue Mail, die allein in ihrem Verlauf liegt; to und
 *   subject sind dann Pflicht, und `verlauf` im Ergebnis kann ein anderer sein als vorher. Ohne replace wirft draftMail bei replyTo DraftExistsError, wenn im Verlauf schon
 *   ein Entwurf liegt (nichts angelegt).
 *   Mit replace: Weicht der alte Entwurf in An, Cc, Bcc oder Absender ab, wirft draftMail ReplaceMismatchError (nichts
 *   geändert); ein übergebenes to bzw. cc (auch [] = bewusst ohne) gilt als Entscheidung. Ist nach dem PUT nicht belegt,
 *   dass richtig ersetzt ist: ReplaceUnverifiedError, nicht wiederholen.
 * @returns {Promise<{ postfach, entwurfId, nachrichtId, verlauf, an, cc, betreff, anhaenge, zitat, zitatGrund?, zitatHinweis?, ersetzt?, gegenprobe?, link }>}
 */
export async function draftMail({ keyFile, mailbox, to = null, cc = null, subject = null, text, html, replyTo = null, quote = true, attachments = [], replace = null, backupDir = draftBackupDir(), probeDelaysMs, draftLinks = {}, fetchImpl = fetch, quoteBuilder = buildThreadQuote }) {
  if (!keyFile || !mailbox) throw new Error('draftMail: keyFile und mailbox sind Pflicht');
  if ((typeof text === 'string') === (typeof html === 'string')) throw new AccessReadError('genau eins von text oder html', { usage: true });
  if (!replyTo && (!to || !subject)) throw new AccessReadError('to und subject sind Pflicht (oder replyTo)', { usage: true });
  if (subject != null && /[\r\n]/.test(subject)) throw new AccessReadError('subject: Zeilenumbruch nicht erlaubt', { usage: true });
  if (replace != null) {
    if (!MESSAGE_ID_RE.test(String(replace))) throw new AccessReadError('replace braucht genau eine Nachrichten-ID (die des alten Entwurfs)', { usage: true });
    if (replace === replyTo) throw new AccessReadError('replace und replyTo nennen dieselbe Nachricht; einen Entwurf ohne Ausgangsmail ohne replyTo ersetzen (mit to und subject)', { usage: true });
  }
  let an = to != null ? addressList(to, 'to') : null;
  const kopie = addressList(cc ?? [], 'cc');
  let betreff = subject;
  let reply = null;
  let basis = null;
  const inhalt = typeof html === 'string' ? { html } : { text };
  const mitVerlauf = Boolean(replyTo) && quote !== false;
  let zitat = { zitat: false };
  if (replyTo) {
    basis = await replyBase(keyFile, mailbox, replyTo, fetchImpl);
    reply = basis.reply;
    if (!an) an = addressList(basis.an.replace(/[\r\n]/g, ' '), 'to');
    if (betreff == null) betreff = /^\s*(re|aw|antw)\s*:/i.test(basis.betreff) ? basis.betreff : `Re: ${basis.betreff}`;
  }
  // auch ohne replyTo: „--to ,“ ergäbe sonst einen Entwurf ohne Empfänger (das Array ist truthy, Fable PR #19)
  if (!an.length) throw new AccessReadError(reply ? 'Ausgangsmail ohne Absender; to angeben' : 'to: keine Adresse', { usage: true });
  if (replace != null && reply) assertStaysInThread(basis, betreff);
  const draft = {
    expectedMailbox: mailbox, to: an, cc: kopie, subject: String(betreff).replace(/[\r\n]+/g, ' '), ...inhalt, attachments, reply, fetchImpl,
  };
  const composeToken = () => mailToken(keyFile, mailbox, GMAIL_COMPOSE, fetchImpl);
  const fertig = (r) => ({
    postfach: r.mailbox, entwurfId: r.draftId, nachrichtId: r.messageId, verlauf: r.threadId, an, cc: kopie, betreff,
    anhaenge: attachments.map((a) => ({ datei: a.filename, bytes: a.bytes.length })),
    ...zitat,
    ...(r.ersetzt ? { ersetzt: r.ersetzt, gegenprobe: r.gegenprobe } : {}),
    link: draftLink({ mailbox: r.mailbox, threadId: r.threadId, draftLinks }),
  });
  if (!reply && replace == null) return fertig(await createCheckedDraft({ ...draft, token: await composeToken() }));
  // Je Verlauf ein Entwurf: Liegt schon einer da, wird er mit replace ersetzt, sonst nichts angelegt. Die Sperre hält
  // andere Aufrufe auf diesem Rechner von der Prüfung bis nach dem Schreiben fern.
  const threadId = reply?.threadId ?? await draftThreadId({ token: await mailToken(keyFile, mailbox, GMAIL_READONLY, fetchImpl), mailbox, id: replace, fetchImpl });
  const freigeben = await lockThread({ mailbox, threadId });
  try {
    const readToken = await mailToken(keyFile, mailbox, GMAIL_READONLY, fetchImpl);
    const verlauf = await threadDrafts({ token: readToken, mailbox, threadId, enthaelt: replyTo, voll: mitVerlauf, fetchImpl });
    if (replace == null && verlauf.entwuerfe.length) throw new DraftExistsError({ postfach: mailbox, verlauf: threadId, entwuerfe: verlauf.entwuerfe });
    // Ein Lesefehler oben bricht ab. Scheitert nur der Bau des Verlaufs, entsteht der Entwurf ohne ihn, und die Ausgabe nennt den
    // Grund (PR #22): Die Antwort ist wichtiger als der Verlauf darunter.
    if (mitVerlauf) {
      try {
        const z = quoteBuilder(verlauf.messages, { mailbox, recipients: [...an, ...kopie], own: inhalt, replyTo, replace });
        if (z.quote) Object.assign(draft, withQuote(inhalt, z.quote));
        zitat = z.quote ? { zitat: true, ...(z.note ? { zitatHinweis: z.note } : {}) } : { zitat: false, zitatGrund: z.note };
      } catch (e) { zitat = { zitat: false, zitatGrund: `Zitat nicht gebaut: ${String(e?.message ?? e).slice(0, 200)}` }; }
    }
    if (replace == null) {
      return fertig(await createCheckedDraft({ ...draft, token: await composeToken() }));
    }
    const { alt, raw } = await checkReplace({ readToken, mailbox, threadId, verlauf, id: replace, allein: !reply, attachments, empfaenger: { an, kopie, toGegeben: to != null, ccGegeben: cc != null }, fetchImpl });
    return fertig(await replaceDraft({ ...draft, token: await composeToken(), readToken, mailbox, threadId, alt, raw, backupDir, probeDelaysMs }));
  } finally { await freigeben(); }
}
