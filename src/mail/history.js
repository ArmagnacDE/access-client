// Bisheriger Verlauf unter einem Antwort-Entwurf (S578, Sascha 27.12.2026: „alle entwürfe den vollen antwortverlauf unten“):
// alle früheren Nachrichten, neueste zuerst, jede einmal, im Aufbau der Support-App (support lib/history-quote.mjs, Stand
// f33737c). Der Aufbau ist ein Vertrag: Die App vergleicht das Zitat jedes Entwurfs wörtlich mit dem Gespräch und warnt bei
// jeder Abweichung; geprüft von test/support-app-contract.test.mjs. Reine Logik ohne Netz.
//
// Alles aus fremden Mails ist Klartext und wird maskiert. Bilder und Anhänge gehen nicht mit.

import { headerOf, PART_MAX } from '../gmail.js';
import { addressesOf } from './existing-draft.js';
import { buildQuote } from './quote.js';
import { BIDI, FORWARD, HISTORY_NOTE, isOutlookHead, ORIGINAL_REPLY, OUTLOOK_FROM, OUTLOOK_NEXT, ownPart, quoteWords, REPLY_HEAD } from './support-quotes.js';
import { dateOf, headerAddresses, mailText, senderOf } from './support-text.js';

/** Zeichen des Verlaufs samt Köpfen, wie in der App. */
export const HISTORY_MAX = 100_000;
const HISTORY_MIN = 2_000;
/** So viele Bytes liest die App von einem Entwurf; darüber gälte er als unvollständig. */
const TEXT_BYTES = PART_MAX - 1_000;
const HTML_BYTES = 1_400_000;
const QUOTE_STYLE = 'margin:0 0 0 .8ex;border-left:1px solid #ccc;padding-left:1ex';

const clean = (s) => String(s ?? '').replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '');
const WHEN = new Intl.DateTimeFormat('de-DE', { timeZone: 'Europe/Berlin', day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const escText = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const asHtml = (text) => escText(text).replace(/ {2}/g, ' \u00a0').replace(/\n/g, '<br>');
const quoteLines = (text, mark) => text.split('\n').map((l) => (l.trim() ? `${mark} ${l}` : mark)).join('\n');

/** „Am 24.11.2026 um 10:00 Uhr schrieb Erika Beispiel <erika@example.test>:“ */
function headOf(m, text, mailbox) {
  const { name: raw, address } = senderOf(m, text, mailbox);
  const name = clean(raw).replace(/[\s:,;!?<>"]+/g, ' ').trim().split(' ').slice(0, 6).join(' ').slice(0, 60);
  const who = !address ? name || 'unbekannt' : name && name !== address ? `${name} <${address}>` : `<${address}>`;
  const at = dateOf(m);
  const p = at ? Object.fromEntries(WHEN.formatToParts(at).map((x) => [x.type, x.value])) : null;
  return `${p ? `Am ${p.day}.${p.month}.${p.year} um ${p.hour}:${p.minute} Uhr schrieb` : 'Ohne Datum schrieb'} ${who}:`;
}

/** Je Nachricht { m, head, body }, älteste zuerst; body ohne das Zitat am Ende, wenn es ganz in älteren Nachrichten steht. */
function blocksOf(messages, mailbox) {
  const words = [];
  return messages.map((m) => {
    const text = mailText(m);
    const own = ownPart(clean(text), () => words).replace(/^(?:[ \t]*\n)+/, '').trimEnd();
    words.push(quoteWords(own));
    return { m, head: headOf(m, text, mailbox), body: own || HISTORY_NOTE.empty };
  });
}

/**
 * Adressen einer Kopfzeile für „war beteiligt“. Gmail liefert Namen dekodiert, „Müller, Jörg <a@b>“ steht dann ohne
 * Anführungszeichen da: Steht jedes @ in spitzen Klammern, sind diese Adressen eindeutig. Sonst zählt niemand.
 */
function involvedIn(value) {
  const strict = headerAddresses(value);
  if (strict) return strict;
  const v = String(value).normalize('NFKC');
  const found = [...v.matchAll(/<([^<>]*)>/g)].map(([, a]) => headerAddresses(a));
  return /[@<>"\\():;]|=\?/.test(v.replace(/<[^<>]*>/g, '')) || found.some((a) => a?.length !== 1) ? [] : found.flat();
}

// ---------- Fremdes, das über das Zitat in einer anderen Nachricht käme ----------

const RUN = 6;
const plainWords = (text) => text.toLowerCase().replace(BIDI, '').match(/[\p{L}\p{N}]+/gu) ?? [];
const runsOf = (w) => (w.length <= RUN ? [w.join(' ')] : w.slice(RUN - 1).map((_, i) => w.slice(i, i + RUN).join(' ')));
const isHead = (l) => FORWARD.test(l) || ORIGINAL_REPLY.test(l) || OUTLOOK_FROM.test(l) || OUTLOOK_NEXT.test(l) || (REPLY_HEAD.test(l) && /\d/.test(l));
/** Wortfolgen eines Texts, nie über eine Kopfzeile („Von: …“, „Am … schrieb …:“) hinweg: Die steht vor jedem Zitat anders. */
function runsWithin(body) {
  const pieces = [[]];
  for (const l of body.split('\n').map((x) => x.replace(/^[\s>]+/, ''))) if (isHead(l)) pieces.push([]); else pieces.at(-1).push(l);
  return pieces.map((p) => plainWords(p.join('\n'))).filter((w) => w.length > 1).flatMap(runsOf);
}
/** Selbst Geschriebenes und Zitiertes (auch Weitergeleitetes) einer Nachricht. */
function splitQuotedLines(body) {
  const lines = body.split('\n');
  const from = lines.findIndex((l, i) => FORWARD.test(l) || ORIGINAL_REPLY.test(l) || isOutlookHead(lines, i) || (REPLY_HEAD.test(l) && /\d/.test(l)));
  const quoted = lines.map((l, i) => /^\s*>/.test(l) || (from >= 0 && i >= from));
  const pick = (want) => plainWords(lines.filter((_, i) => quoted[i] === want).join('\n'));
  return { own: pick(false), quoted: pick(true) };
}
/**
 * Blöcke ohne die, die in ihrem Zitat etwas aus einer nicht geteilten Nachricht wiederholen (sechs Wörter am Stück, kürzere
 * Nachrichten ganz), das in keiner geteilten selbst geschrieben steht. ownPart nimmt nur wörtliche Zitate heraus; ein
 * verändertes oder weitergeleitetes bliebe sonst stehen. Der ganze Block fällt weg, denn einen gekürzten hielte die App für geändert.
 */
function withoutLeaks(shared, hidden) {
  if (!hidden.length) return shared;
  const split = new Map(shared.map((b) => [b, splitQuotedLines(b.body)]));
  const known = new Set([...split.values()].flatMap(({ own }) => runsOf(own)));
  const knownTexts = [...split.values()].map(({ own }) => ` ${own.join(' ')} `);
  const isShort = (r) => r.split(' ').length < RUN;
  const secret = new Set(hidden.filter((b) => b.body !== HISTORY_NOTE.empty).flatMap((b) => runsWithin(b.body))
    .filter((r) => !known.has(r) && !(isShort(r) && knownTexts.some((t) => t.includes(` ${r} `)))));
  const short = [...secret].filter(isShort);
  return shared.filter((b) => {
    const { quoted } = split.get(b);
    const text = ` ${quoted.join(' ')} `;
    return !quoted.length || (!runsOf(quoted).some((r) => secret.has(r)) && !short.some((r) => text.includes(` ${r} `)));
  });
}

// ---------- Zitat bauen ----------

/** Text und HTML aus Blöcken (älteste zuerst), höchstens max Zeichen; die ältesten fallen zuerst weg, mit Hinweis. */
function render(shared, max) {
  const blocks = [];
  let room = max;
  let shortened = false;
  for (let i = shared.length - 1; i >= 0; i -= 1) {
    const { head } = shared[i];
    let { body } = shared[i];
    if (head.length + body.length > room) {
      if (blocks.length) break;
      body = `${body.slice(0, room - head.length).replace(/[\ud800-\udbff]$/, '').trimEnd()}\n${HISTORY_NOTE.rest}`;
      shortened = true;
    }
    room -= head.length + body.length;
    blocks.push({ head, body });
  }
  const cut = shared.length - blocks.length;
  const note = cut ? HISTORY_NOTE.cut(cut) : '';
  return {
    text: [...blocks.map(({ head, body }, i) => (i ? `> ${head}\n${quoteLines(body, '> >')}` : `${head}\n${quoteLines(body, '>')}`)), ...(note ? [`> ${note}`] : [])].join('\n>\n'),
    html: `<div class="gmail_quote gmail_quote_container">${blocks.map(({ head, body }) => `<div dir="ltr" class="gmail_attr">${asHtml(head)}<br></div>`
      + `<blockquote class="gmail_quote" style="${QUOTE_STYLE}">${asHtml(body)}</blockquote>`).join('<br>')}${note ? `<br><div>${asHtml(note)}</div>` : ''}</div>`,
    cut, shortened,
  };
}

const count = (n, one, many) => (n === 1 ? `1 ${one}` : `${n} ${many}`);
/**
 * Zitat unter einem Antwort-Entwurf aus dem frisch gelesenen Verlauf (threads.get, format=full).
 * Liegt im Verlauf nur eine Nachricht, ist es wie bisher deren Zitat mit Formatierung (buildQuote), sonst der ganze Verlauf.
 * Mit geht nur, woran jeder Empfänger des Entwurfs beteiligt war (From, Reply-To, To, Cc; nie Bcc); Entwürfe und Papierkorb nie.
 * @param {object[]} thread  Nachrichten in der Reihenfolge von Gmail
 * @param {{ mailbox: string, recipients: string[], own?: { text?: string, html?: string } }} o  recipients: An und Cc des Entwurfs
 * @returns {{ quote: { text: string, html: string }|null, note: string|null }}  note: was fehlt, für die Ausgabe
 */
export function buildThreadQuote(thread, { mailbox, recipients, own = {} }) {
  const messages = thread.filter((m) => !(m.labelIds ?? []).includes('DRAFT'));
  const to = addressesOf(recipients).split(', ').filter(Boolean);
  const isShared = (m) => {
    const known = ['From', 'Reply-To', 'To', 'Cc'].flatMap((h) => involvedIn(headerOf(m, h)));
    return !(m.labelIds ?? []).includes('TRASH') && to.length > 0 && to.every((a) => known.includes(a));
  };
  const visible = messages.filter(isShared);
  const none = { quote: null, note: 'Kein Verlauf im Entwurf: An jeder früheren Nachricht war mindestens ein Empfänger nicht beteiligt' };
  if (!visible.length) return none;
  if (messages.length === 1) return { quote: buildQuote(messages[0]), note: null };

  const blocks = blocksOf(messages, mailbox);
  const hidden = blocks.filter(({ m }) => !visible.includes(m));
  // Fällt ein Block weg, zählt auch er als nicht geteilt: Ein anderer könnte ihn zitieren
  let shared = blocks.filter(({ m }) => visible.includes(m));
  for (let rest = withoutLeaks(shared, hidden); rest.length < shared.length; rest = withoutLeaks(shared, hidden)) {
    hidden.push(...shared.filter((b) => !rest.includes(b)));
    shared = rest;
  }
  if (!shared.length) return none;

  const html = typeof own.html === 'string';
  const room = (html ? HTML_BYTES : TEXT_BYTES) - Buffer.byteLength(String((html ? own.html : own.text) ?? ''));
  let max = HISTORY_MAX;
  let r = render(shared, max);
  while (max > HISTORY_MIN && Buffer.byteLength(html ? r.html : r.text) > room) {
    max = Math.max(HISTORY_MIN, Math.floor(max * 0.8));
    r = render(shared, max);
  }
  const notes = [
    hidden.length && `${count(hidden.length, 'Nachricht fehlt', 'Nachrichten fehlen')}: Papierkorb, ein Empfänger war nicht beteiligt oder sie zitiert eine solche Nachricht`,
    r.cut && `${count(r.cut, 'älteste Nachricht fehlt', 'älteste Nachrichten fehlen')}: Verlauf zu lang`,
    r.shortened && 'Die neueste Nachricht ist gekürzt: zu lang',
  ].filter(Boolean);
  return { quote: { text: r.text, html: r.html }, note: notes.join('; ') || null };
}
