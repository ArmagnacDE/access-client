// Kern von access-mail als Funktion (S112 „Ein Mail-Weg für Sessions und Agenten“): EIN Entwurf in einem Postfach über
// das delegierte Dienstkonto, optional als Antwort in den Verlauf einer Mail. Nutzen: der Befehl access-mail und
// Werkzeuge, die ihren Schlüssel selbst tragen (OpenClaw mail_draft). Kein Senden: einziger Schreibweg ist
// createCheckedDraft (drafts.create). Der Aufrufer konfiguriert den Gmail-Wächter (configureGmailGuard) vorher; die
// Ausgangsmail einer Antwort geht durch ihn (Sicherheitsmails gesperrt).

import { getDelegatedToken } from '../google-auth.js';
import { createCheckedDraft, emailOf, GMAIL_COMPOSE, GMAIL_READONLY, gmailGet, headerOf, msgIdList } from '../gmail.js';
import { AccessReadError, delegationHint } from '../read/accounts.js';
import { buildQuote, withQuote } from './quote.js';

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

async function token(keyFile, mailbox, scope, fetchImpl) {
  try {
    return await getDelegatedToken({ datei: keyFile, sub: mailbox, scopes: [scope], allowedScopes: [scope], fetchImpl });
  } catch (e) {
    if (/nicht lesbar \(ENOENT\)/.test(String(e?.message))) throw new AccessReadError('Schlüssel der Mail-Delegierung fehlt');
    throw delegationHint(e, mailbox);
  }
}

/**
 * Kopfzeilen der Ausgangsmail für eine Antwort (über den Wächter, Scope gmail.readonly). Mit `quote` liest sie die
 * Mail mit format=full und liefert das Zitat ihres Bodys (src/mail/quote.js), sonst nur die Kopfzeilen (metadata).
 */
async function replyBase(keyFile, mailbox, id, fetchImpl, quote, quoteBuilder) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(String(id))) throw new AccessReadError('replyTo braucht eine Mail-ID (aus der Suche)', { usage: true });
  const m = await gmailGet({
    token: await token(keyFile, mailbox, GMAIL_READONLY, fetchImpl), mailbox, path: `messages/${id}`, fetchImpl,
    params: quote ? { format: 'full' } : { format: 'metadata', metadataHeaders: ['From', 'To', 'Reply-To', 'Subject', 'Message-ID', 'References'] },
  });
  if (m?.id !== id || typeof m.threadId !== 'string') throw new AccessReadError('Ausgangsmail: Antwort unvollständig');
  const messageId = msgIdList(headerOf(m, 'Message-ID'));
  // Ein Lesefehler oben bricht ab (Exit 1). Scheitert nur das Zitat selbst, entsteht der Entwurf ohne Zitat und die
  // Ausgabe nennt den Grund (PR #22), denn die Antwort ist wichtiger als der Verlauf darunter.
  let zitat = null;
  let zitatGrund = null;
  if (quote) {
    try { zitat = quoteBuilder(m); } catch (e) { zitatGrund = `Zitat nicht gebaut: ${String(e?.message ?? e).slice(0, 200)}`; }
  }
  return {
    zitat, zitatGrund,
    // Antwort auf die eigene Mail (letzte im Verlauf von diesem Postfach): an deren Empfänger, nicht an sich selbst (N1)
    an: emailOf(headerOf(m, 'From')) === mailbox ? headerOf(m, 'To') : (headerOf(m, 'Reply-To') || headerOf(m, 'From')), betreff: headerOf(m, 'Subject'),
    reply: { inReplyTo: messageId, references: `${msgIdList(headerOf(m, 'References'))} ${messageId}`.trim(), threadId: m.threadId },
  };
}

/**
 * @param {{ keyFile: string, mailbox: string, to?: string|string[]|null, cc?: string|string[], subject?: string|null,
 *   text?: string, html?: string, replyTo?: string|null, quote?: boolean, attachments?: Array<{ filename, mime, bytes: Buffer }>,
 *   fetchImpl?: typeof fetch }} o  quote (Standard true): bei replyTo den Body der Ausgangsmail unten zitieren wie Gmail
 *   zitat in der Antwort: true, wenn das Zitat im Entwurf steht; scheitert nur sein Bau, false mit zitatGrund.
 *   quoteBuilder nur für Tests (Standard buildQuote).
 * @returns {Promise<{ postfach, entwurfId, verlauf, an, cc, betreff, anhaenge, zitat, zitatGrund?, link }>}
 */
export async function draftMail({ keyFile, mailbox, to = null, cc = [], subject = null, text, html, replyTo = null, quote = true, attachments = [], fetchImpl = fetch, quoteBuilder = buildQuote }) {
  if (!keyFile || !mailbox) throw new Error('draftMail: keyFile und mailbox sind Pflicht');
  if ((typeof text === 'string') === (typeof html === 'string')) throw new AccessReadError('genau eins von text oder html', { usage: true });
  if (!replyTo && (!to || !subject)) throw new AccessReadError('to und subject sind Pflicht (oder replyTo)', { usage: true });
  if (subject != null && /[\r\n]/.test(subject)) throw new AccessReadError('subject: Zeilenumbruch nicht erlaubt', { usage: true });
  let an = to != null ? addressList(to, 'to') : null;
  const kopie = addressList(cc ?? [], 'cc');
  let betreff = subject;
  let reply = null;
  let inhalt = typeof html === 'string' ? { html } : { text };
  let zitatGrund = null;
  let zitat = false;
  if (replyTo) {
    const b = await replyBase(keyFile, mailbox, replyTo, fetchImpl, quote !== false, quoteBuilder);
    reply = b.reply;
    zitatGrund = b.zitatGrund;
    if (b.zitat) { inhalt = withQuote(inhalt, b.zitat); zitat = true; }
    if (!an) an = addressList(b.an.replace(/[\r\n]/g, ' '), 'to');
    if (betreff == null) betreff = /^\s*(re|aw|antw)\s*:/i.test(b.betreff) ? b.betreff : `Re: ${b.betreff}`;
  }
  // auch ohne replyTo: „--to ,“ ergäbe sonst einen Entwurf ohne Empfänger (das Array ist truthy, Fable PR #19)
  if (!an.length) throw new AccessReadError(reply ? 'Ausgangsmail ohne Absender; to angeben' : 'to: keine Adresse', { usage: true });
  const r = await createCheckedDraft({
    token: await token(keyFile, mailbox, GMAIL_COMPOSE, fetchImpl), expectedMailbox: mailbox, to: an, cc: kopie,
    subject: String(betreff).replace(/[\r\n]+/g, ' '), ...inhalt, attachments, reply, fetchImpl,
  });
  return {
    postfach: r.mailbox, entwurfId: r.draftId, verlauf: r.threadId, an, cc: kopie, betreff,
    anhaenge: attachments.map((a) => ({ datei: a.filename, bytes: a.bytes.length })),
    zitat, ...(zitatGrund ? { zitatGrund } : {}),
    link: `https://mail.google.com/mail/?authuser=${encodeURIComponent(r.mailbox)}#drafts`,
  };
}
