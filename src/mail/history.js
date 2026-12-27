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
import { dateOf, headerAddresses, linkTargets, mailText, senderOf, textVersions } from './support-text.js';

/** Zeichen des Verlaufs samt Köpfen, wie in der App. */
export const HISTORY_MAX = 100_000;
/** Bleibt neben dem eigenen Text weniger Platz, kommt kein Verlauf mit. */
const HISTORY_MIN = 500;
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

const PLAIN_NAME = '[^<>@"\\\\():;]*';
const NAMED_LIST = new RegExp(`^${PLAIN_NAME}<[^<>]*>(?:\\s*,${PLAIN_NAME}<[^<>]*>)*\\s*$`);
/**
 * Adressen einer Kopfzeile für „war beteiligt“. Gmail liefert Namen dekodiert, „Müller, Jörg <a@b>“ steht dann ohne
 * Anführungszeichen da: Das zählt, wenn die Zeile nur aus Einträgen „Name <adresse>“ mit Komma dazwischen besteht und kein Name
 * ein @ enthält. Alles andere Mehrdeutige zählt als niemand.
 */
function involvedIn(value) {
  const strict = headerAddresses(value);
  if (strict) return strict;
  const v = String(value).normalize('NFKC');
  const found = NAMED_LIST.test(v) && !v.includes('=?') ? [...v.matchAll(/<([^<>]*)>/g)].map(([, a]) => headerAddresses(a)) : [];
  return found.every((a) => a?.length === 1) ? found.flat() : [];
}

// ---------- Fremdes, das über das Zitat in einer anderen Nachricht käme ----------

const plainWords = (text) => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
const joined = (words) => ` ${words.join(' ')} `;
const HEAD_START = /^\s*(on|am|le|el|il)\b.*\d/i;
/**
 * Selbst geschriebene und zitierte Zeilen. Zitiert sind „>“-Zeilen und Köpfe; steht unter dem Kopf einer Antwort kein „>“, und nach
 * einem Outlook-Kopf oder einer Weiterleitung, alles bis zum Ende (dort ist Eigenes nicht zu unterscheiden).
 */
function splitQuotedLines(body) {
  const lines = body.replace(BIDI, '').split('\n');
  const quoted = lines.map((l) => /^\s*>/.test(l));
  for (let i = 0; i < lines.length; i += 1) {
    if (quoted[i]) continue;
    // Kopf auch umgebrochen: „Am … schrieb Name“ ⏎ „<adresse>:“
    const wrapped = i > 0 && !quoted[i - 1] && HEAD_START.test(lines[i - 1]) && !HEAD_START.test(lines[i]) && /[:<>@]/.test(lines[i]) && REPLY_HEAD.test(`${lines[i - 1]} ${lines[i]}`);
    const reply = wrapped || (REPLY_HEAD.test(lines[i]) && /\d/.test(lines[i]));
    if (wrapped) quoted[i - 1] = true;
    const next = lines.findIndex((l, k) => k > i && l.trim());
    if ((reply && !(next > 0 && /^\s*>/.test(lines[next]))) || FORWARD.test(lines[i]) || ORIGINAL_REPLY.test(lines[i]) || isOutlookHead(lines, i)) { quoted.fill(true, i); break; }
    if (reply) quoted[i] = true;
  }
  return { own: lines.filter((_, i) => !quoted[i]).join('\n'), quoted: lines.filter((_, i) => quoted[i]).map((l) => l.replace(/^[\s>]+/, '')) };
}
/** Wörter, die Mailprogramme in einen Zitatkopf schreiben, dazu Wochentage und Monate, auch gekürzt („Nov“). */
const HEAD_WORDS = new Set('am um uhr den schrieb on at wrote pm le à a écrit el il alle ore las escribió ha scritto cet cest mez mesz gmt utc giorno bst est edt pst pdt'.split(' '));
const DATE_WORDS = ['de', 'en', 'fr', 'es', 'it'].flatMap((l) => [...Array.from({ length: 12 }, (_, i) => new Date(Date.UTC(2026, i, 1)).toLocaleString(l, { month: 'long', timeZone: 'UTC' })),
  ...Array.from({ length: 7 }, (_, i) => new Date(Date.UTC(2026, 0, i + 1)).toLocaleString(l, { weekday: 'long', timeZone: 'UTC' }))].map((w) => w.toLowerCase()));
const SHORT_DAYS = new Set(['mo', 'di', 'mi', 'do', 'fr', 'sa', 'so']); // „Di.“ hat nur zwei Buchstaben
const HEADERS = ['From', 'Reply-To', 'To', 'Cc'];
const ownVersions = (m) => [...textVersions(m).map((t) => splitQuotedLines(clean(t)).own), linkTargets(m)];
/**
 * Prüfer: Steht eine zitierte Zeile am Stück in einem der Texte (Wörter und Linkziele), oder ist sie ein Zitatkopf, der nur Beteiligte
 * der Nachrichten blocks nennt?
 */
function lineChecker(blocks, texts) {
  const known = texts.map((t) => { const { text, links } = quoteWords(t); return { text: joined(plainWords(text)), links }; });
  const links = new Set(known.flatMap((k) => k.links));
  const lines = new Set(texts.flatMap((t) => t.split('\n')).map((l) => plainWords(l).join(' '))); // schneller Weg für unveränderte Zeilen
  const people = new Set(blocks.flatMap(({ m }) => HEADERS.flatMap((h) => plainWords(headerOf(m, h)))));
  const addresses = new Set(blocks.flatMap(({ m }) => HEADERS.flatMap((h) => involvedIn(headerOf(m, h)))));
  const seen = new Map();
  const has = (piece) => {
    const q = quoteWords(piece);
    const words = plainWords(q.text);
    return q.links.every((l) => links.has(l)) && (!words.length || lines.has(words.join(' ')) || known.some((k) => k.text.includes(joined(words))));
  };
  const check = (line) => {
    if (NOTE.test(line) || has(line)) return true;
    const label = OUTLOOK_FROM.test(line) || OUTLOOK_NEXT.test(line);
    const rest = label ? line.slice(line.indexOf(':') + 1) : line.replace(FORWARD, '').replace(ORIGINAL_REPLY, '');
    if (has(rest)) return true;
    // Vor der Adresse eines Beteiligten darf in einem Kopf jeder Name stehen, etwa der aus dem Adressbuch
    const named = REPLY_HEAD.test(line) || (label && !SUBJECT.test(line));
    const words = plainWords(named ? rest.replace(/[^<>,;:\d]{0,80}<([^<>\s]+)>/g, (all, a) => (addresses.has(a.toLowerCase()) ? ' ' : all)) : rest);
    if (named && !words.length) return true;
    return (label || named || words.some((w) => people.has(w)))
      && words.every((w) => /^\d{1,4}$/.test(w) || people.has(w) || HEAD_WORDS.has(w) || SHORT_DAYS.has(w) || (w.length >= 3 && DATE_WORDS.some((d) => d.startsWith(w))));
  };
  return (line) => { if (!seen.has(line)) seen.set(line, check(line)); return seen.get(line); };
}
const SUBJECT = /^\s*\**\s*(objet|subject|betreff|asunto|oggetto)\b/i;
const NOTE = /^\[(?:Nachricht ohne Text|Rest dieser Nachricht fehlt, zu lang|Die (?:älteste Nachricht fehlt|\d{1,4} ältesten Nachrichten fehlen), Verlauf zu lang)\]$/;
/**
 * Nachrichten ohne die, deren Zitat etwas zeigt, das nicht jeder Empfänger kennt. ownPart nimmt nur wörtliche Zitate am Ende heraus;
 * verändertes oder Weitergeleitetes bliebe sonst stehen. Ab der ersten nicht geteilten Nachricht muss darum jede zitierte Zeile
 * belegt sein; eine ältere kann sie nicht zitieren. Ein Zitat, von dem alles Unbelegte in einem Entwurf steht, ist eines aus dem Entwurf (eine
 * gleiche Grußzeile allein genügt nicht). Fällt eine Nachricht weg, dann ganz: Eine gekürzte hielte die App für geändert.
 */
function withoutLeaks(all, visible, drafts) {
  const unsent = drafts.flatMap((m) => ownVersions(m).map((t) => joined(plainWords(t))));
  const isUnsent = (l) => unsent.some((t) => t.includes(joined(plainWords(l))));
  let shared = visible;
  if (shared.length === all.length && !unsent.length) return shared;
  for (;;) {
    const first = all.findIndex((b) => !shared.includes(b));
    const older = first < 0 ? all : all.slice(0, first);
    const texts = shared.flatMap(({ m }) => [headerOf(m, 'Subject'), ...ownVersions(m)]);
    const written = lineChecker(shared, texts);
    // Was ältere Nachrichten zitieren (etwa eine Bestellbestätigung), kennen die Empfänger auch
    const known = lineChecker(shared, [...texts, ...older.map((b) => b.body)]);
    const next = shared.filter((b) => {
      const { quoted } = splitQuotedLines(b.body);
      if (!older.includes(b) && !quoted.every(known)) return false;
      const open = unsent.length ? quoted.filter((l) => plainWords(l).length && !written(l)) : [];
      return !open.length || !open.every(isUnsent);
    });
    if (next.length === shared.length) return shared;
    shared = next;
  }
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
      body = `${body.slice(0, Math.max(0, room - head.length)).replace(/[\ud800-\udbff]$/, '').trimEnd()}\n${HISTORY_NOTE.rest}`;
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
 * @param {{ mailbox: string, recipients: string[], own?: { text?: string, html?: string }, replyTo?: string|null, replace?: string|null }} o
 *   recipients: An und Cc des Entwurfs; replyTo: ID der beantworteten Mail; replace: ID des Entwurfs, der ersetzt wird
 * @returns {{ quote: { text: string, html: string }|null, note: string|null }}  note: was oder warum etwas fehlt, für die Ausgabe
 */
export function buildThreadQuote(thread, { mailbox, recipients, own = {}, replyTo = null, replace = null }) {
  const isDraft = (m) => (m.labelIds ?? []).includes('DRAFT');
  const messages = thread.filter((m) => !isDraft(m));
  const to = addressesOf(recipients).split(', ').filter(Boolean);
  const isShared = (m) => {
    const known = HEADERS.flatMap((h) => involvedIn(headerOf(m, h)));
    return !(m.labelIds ?? []).includes('TRASH') && to.length > 0 && to.every((a) => known.includes(a));
  };
  const blocks = blocksOf(messages, mailbox);
  const shared = withoutLeaks(blocks, blocks.filter(({ m }) => isShared(m)), thread.filter((m) => isDraft(m) && m.id !== replace));
  if (!shared.length) return { quote: null, note: 'Kein Verlauf im Entwurf: An jeder früheren Nachricht war mindestens ein Empfänger nicht beteiligt oder sie zitiert eine solche' };
  if (messages.length === 1) return { quote: buildQuote(messages[0]), note: null };

  const html = typeof own.html === 'string';
  const room = (html ? HTML_BYTES : TEXT_BYTES) - Buffer.byteLength(String((html ? own.html : own.text) ?? ''));
  let max = HISTORY_MAX;
  let r = render(shared, max);
  while (Buffer.byteLength(html ? r.html : r.text) > room) {
    max = Math.floor(max * 0.8);
    if (max < HISTORY_MIN) return { quote: null, note: 'Kein Verlauf im Entwurf: Der eigene Text ist zu lang, daneben ist kein Platz' };
    r = render(shared, max);
  }
  const missing = messages.length - shared.length;
  const notes = [
    replyTo && !shared.some(({ m }) => m.id === replyTo) && 'ACHTUNG: Die beantwortete Mail fehlt im Verlauf, siehe nächster Punkt',
    missing && `${count(missing, 'Nachricht fehlt', 'Nachrichten fehlen')}: Papierkorb, ein Empfänger war nicht beteiligt oder sie zitiert eine solche Nachricht`,
    r.cut && `${count(r.cut, 'älteste Nachricht fehlt', 'älteste Nachrichten fehlen')}: Verlauf zu lang`,
    r.shortened && 'Die neueste Nachricht ist gekürzt: zu lang',
  ].filter(Boolean);
  return { quote: { text: r.text, html: r.html }, note: notes.join('; ') || null };
}
