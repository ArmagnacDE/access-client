// Zitate in Mails erkennen: derselbe Code wie lib/quotes.mjs der Support-App (Stand support f33737c, 27.12.2026), ohne deren
// Kommentare. Nicht hier ändern: Die App erkennt einen Verlauf nur wieder, wenn beide Seiten Zitate gleich abschneiden;
// test/support-app-contract.test.mjs vergleicht den Code.
//
// quoteInfo/splitQuoted: Zitat am Ende. trailingQuote: dasselbe, auch ohne eigenen Text davor. dropQuotes: ohne jedes Zitat.
// ownPart: ohne das Zitat am Ende, wenn jeder Abschnitt davon in einer schon bekannten Nachricht steht (quoteWords).

export const REPLY_HEAD = /(a écrit|wrote|escribió|ha scritto)\s*:\s*$|\bschrieb\b.*:\s*$/i;
export const ORIGINAL_REPLY = /^\s*-{2,}\s*(original message|message d'origine|ursprüngliche nachricht|originalnachricht|mensaje original|messaggio originale)/i;
export const FORWARD = /^\s*(?:-{2,}\s*)?(forwarded message|message transféré|weitergeleitete nachricht|mensaje reenviado|messaggio inoltrato)\b|^\s*(?:-{2,}\s*)?(begin forwarded message|anfang der weitergeleiteten nachricht|début du message réexpédié|inicio del mensaje reenviado|inizio messaggio inoltrato)\s*:/i;
export const ORIGINAL = /^\s*-{2,}\s*(original message|message d'origine|ursprüngliche nachricht|originalnachricht|forwarded message|message transféré|weitergeleitete nachricht|mensaje original|messaggio originale)/i;
export const OUTLOOK_FROM = /^\s*\**\s*(de|from|von|da)\s*\**\s*:/i;
export const OUTLOOK_NEXT = /^\s*\**\s*(envoyé(?: le)?|sent|gesendet|date|datum|à|to|an|cc|objet|subject|betreff|inviato|enviado(?: el)?|para|asunto|fecha|a|oggetto|data)\s*\**\s*:/i;
export const isOutlookHead = (lines, i) => OUTLOOK_FROM.test(lines[i]) && lines.slice(i + 1, i + 4).some((n) => OUTLOOK_NEXT.test(n));
const OUTLOOK_SENT = /^\s*\**\s*(envoyé(?: le)?|sent|gesendet|date|datum|inviato|enviado(?: el)?|fecha|data)\s*\**\s*:.*\d/i;
const OUTLOOK_FWD_SUBJECT = /^\s*\**\s*(subject|betreff|objet|asunto|oggetto)\s*\**\s*:\s*(fw|fwd|wg|tr|rv|i|enc)\s*:/i;
const isMailHead = (lines, i) => OUTLOOK_FROM.test(lines[i]) && lines.slice(i + 1, i + 4).some((n) => OUTLOOK_SENT.test(n));
export const BIDI = /[‎‏‪-‮⁦-⁩﻿]/g;
const QUOTE_LINE = /^[ \t]*>/;
const BLANK = /^\s*$/;
const ANGLE_ADDR = /<[^<>\s@]+@[^<>\s@]+>/;
const BARE_ADDR = /[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+/;
const OPEN_ADDR = /<[^<>\s@]*$/;
const SEPARATOR = /^\s*(_{8,}|-{8,})\s*$/;
function isHeadLine(line) {
  const l = line.replace(BIDI, '').trim();
  if (!l.endsWith(':') || l.length > 500) return false;
  return REPLY_HEAD.test(l) || ANGLE_ADDR.test(l) || (BARE_ADDR.test(l) && /\p{Nd}/u.test(l.replace(BARE_ADDR, '')));
}
export function quoteStart(text) {
  return quoteInfo(text)?.at ?? null;
}
export function quoteInfo(text) {
  const src = String(text ?? '');
  if (!src.trim()) return null;
  const lines = src.split(/\r?\n/);
  const offsets = [];
  let pos = 0;
  for (const l of lines) {
    offsets.push(pos);
    pos += l.length + (src[pos + l.length] === '\r' ? 2 : 1);
  }
  const fwd = lines.findIndex((l) => FORWARD.test(l.replace(BIDI, '')));
  let cut = null;
  let kind = 'reply';
  let end = lines.length - 1;
  while (end >= 0 && BLANK.test(lines[end])) end--;
  if (end >= 0 && QUOTE_LINE.test(lines[end])) {
    let q = end;
    while (q > 0 && (QUOTE_LINE.test(lines[q - 1]) || BLANK.test(lines[q - 1]))) q--;
    while (BLANK.test(lines[q])) q++;
    let h = q - 1;
    while (h >= 0 && BLANK.test(lines[h])) h--;
    if (h >= 0 && isHeadLine(lines[h])) {
      cut = h;
      const prev = lines[h - 1];
      if (h > 0 && !BLANK.test(prev) && (OPEN_ADDR.test(prev.replace(BIDI, '').trimEnd())
        || (/^\s*(on|am|le|el|il)\b/i.test(prev) && !/^\s*(on|am|le|el|il)\b/i.test(lines[h]) && !/[.!?]\s*$/.test(prev)
          && REPLY_HEAD.test(`${prev} ${lines[h]}`)))) cut = h - 1;
    }
  }
  if (cut === null) {
    for (let i = 0; i < lines.length; i++) {
      if (ORIGINAL_REPLY.test(lines[i]) || isMailHead(lines, i)) {
        const rest = lines.slice(i);
        if (rest.slice(0, 8).some((l) => OUTLOOK_FWD_SUBJECT.test(l))) break;
        const firstQ = rest.findIndex((l) => QUOTE_LINE.test(l));
        if (firstQ !== -1 && rest.slice(firstQ).some((l) => !QUOTE_LINE.test(l) && !BLANK.test(l))) break;
        cut = i;
        kind = 'outlook';
        if (i > 0 && SEPARATOR.test(lines[i - 1])) cut = i - 1;
        break;
      }
    }
  }
  if (cut === null) return null;
  if (fwd !== -1 && fwd < cut) return null;
  if (!lines.slice(0, cut).some((l) => !BLANK.test(l.replace(BIDI, '')))) return null;
  return { at: offsets[cut], kind };
}
export function splitQuoted(text) {
  const q = quoteInfo(text);
  if (!q) return null;
  const src = String(text);
  return { body: src.slice(0, q.at).replace(/\s+$/, ''), quote: src.slice(q.at).replace(/\s+$/, ''), kind: q.kind };
}
const HEAD_START = /^\s*(on|am|le|el|il)\b/i;
export function dropQuotes(text) {
  const lines = String(text ?? '').split(/\r?\n/);
  const outlook = lines.findIndex((l, i) => ORIGINAL_REPLY.test(l) || isMailHead(lines, i));
  const out = [];
  let removed = false;
  for (const l of outlook < 0 ? lines : lines.slice(0, outlook)) {
    if (!QUOTE_LINE.test(l)) {
      if (removed && BLANK.test(l) && (!out.length || BLANK.test(out.at(-1)))) continue;
      removed = false;
      out.push(l);
      continue;
    }
    if (!removed) {
      let end = out.length;
      while (end > 0 && BLANK.test(out[end - 1])) end--;
      const head = (n) => end >= n && isHeadLine(out.slice(end - n, end).join(' '));
      const n = [1, 2, 3].find((k) => HEAD_START.test(out[end - k] ?? '') && head(k)) ?? (head(1) ? 1 : 0);
      if (n) out.length = end - n;
    }
    removed = true;
  }
  if (outlook > 0) while (out.length && (BLANK.test(out.at(-1)) || SEPARATOR.test(out.at(-1)))) out.pop();
  return out.join('\n').trimEnd();
}
export const HISTORY_NOTE = Object.freeze({
  empty: '[Nachricht ohne Text]',
  rest: '[Rest dieser Nachricht fehlt, zu lang]',
  cut: (n) => (n === 1 ? '[Die älteste Nachricht fehlt, Verlauf zu lang]' : `[Die ${n} ältesten Nachrichten fehlen, Verlauf zu lang]`),
});
const isNote = (l) => l === HISTORY_NOTE.empty || l === HISTORY_NOTE.rest || l === HISTORY_NOTE.cut(1) || l === HISTORY_NOTE.cut(Number(/^\[Die (\d{1,4}) /.exec(l)?.[1]));
function nameAfter(l) {
  const [, name, address] = /\bschrieb\b\s*([^,;!?]*?)\s*(<\s?[^\s<>]+>)?\s*:$/i.exec(l) ?? [];
  if (name === undefined || (!name && !address)) return false;
  return name.split(/\s+/).length <= 6 && !(address ? /^(ich|wir|er|sie|es|ihr|du|man)\s/ : /^(ich|wir|er|sie|es|ihr|du|man)\s/i).test(name);
}
function isSureHead(line) {
  const l = line.replace(BIDI, '').trim();
  return l.length <= 300 && REPLY_HEAD.test(l) && /\b\d{4}\b|\d{1,2}[./-]\d{1,2}[./-]\d{2}\b/.test(l) && (l.includes('@') || /\d{1,2}[:.h]\d{2}/.test(l))
    && (!/\bschrieb\b/i.test(l) || nameAfter(l));
}
function headLines(lines, i) {
  const [a, b = ''] = lines.slice(i, i + 2);
  if (isSureHead(a)) return 1;
  return a.length <= 300 && HEAD_START.test(a) && /\d/.test(a) && /^\s*<?[^\s<>@]{1,100}@[^\s<>]{1,200}>/.test(b) && isSureHead(`${a} ${b}`) ? 2 : 0;
}
const LINK_RE = /[(<]?(?:https?:\/\/|mailto:)[^\s<>]+>?/gi;
const linkKey = (u) => u.replace(/^[(<]?(?:https?:\/\/(?:www\.)?|mailto:)/i, '').replace(/[)>\].,;:!?/]{1,9}$/, '');
export function quoteWords(s) {
  const links = [];
  const text = String(s ?? '').normalize('NFC').replace(BIDI, '').replace(/\[(?:cid|image|bild|inline image): ?[^[\]\n]{0,200}\]/gi, ' ')
    .replace(LINK_RE, (u) => { links.push(linkKey(u)); return ' '; })
    .split(/\r?\n/).map((l) => l.replace(/^[\s>]+/, '').replace(/^[-•·–*]\s+/, '')).join(' ')
    .replace(/(^|\s)[*_]{1,3}|[*_]{1,3}(?=[\s.,;:!?]|$)/g, '$1').replace(/\s+/g, ' ').replace(/ ([.,;:!?)])/g, '$1').trim();
  return { text: ` ${text} `, links };
}
const holds = (known, piece) => (!piece.text.trim() || known.text.includes(piece.text)) && piece.links.every((l) => known.links.includes(l) || known.text.includes(l));
function quotedPieces(quote) {
  const lines = quote.split(/\r?\n/).map((l) => l.replace(BIDI, '').replace(/^[\s>]+/, ''));
  const pieces = [[]];
  for (let i = 0; i < lines.length; i += 1) {
    if (isNote(lines[i].trim()) || SEPARATOR.test(lines[i])) continue;
    const n = headLines(lines, i);
    if (n || /^[\s-]*$/.test(lines[i].replace(ORIGINAL_REPLY, ''))) { if (n || lines[i].trim()) pieces.push([]); i += Math.max(n, 1) - 1; continue; }
    if (isMailHead(lines, i)) {
      let k = i + 1;
      while (k < lines.length && OUTLOOK_NEXT.test(lines[k])) k += 1;
      if (k - i >= 3) { pieces.push([]); i = k - 1; continue; }
    }
    pieces.at(-1).push(lines[i]);
  }
  return pieces.map((p) => quoteWords(p.join('\n'))).filter((p) => p.text.trim() || p.links.length);
}
export function trailingQuote(text) {
  const s = splitQuoted(`x\n\n${text}`);
  if (s) return { own: s.body.slice(1).trim(), quote: s.quote };
  const lines = text.split(/\r?\n/);
  let q = lines.length;
  while (q > 0 && (QUOTE_LINE.test(lines[q - 1]) || BLANK.test(lines[q - 1]))) q -= 1;
  while (q < lines.length && BLANK.test(lines[q])) q += 1;
  if (q === lines.length) return null;
  const at = (i) => ({ own: lines.slice(0, i).join('\n').trim(), quote: lines.slice(i).join('\n') });
  if (headLines(lines.slice(q).map((l) => l.replace(/^[\s>]+/, '')), 0)) return at(q);
  let h = q;
  while (h > 0 && BLANK.test(lines[h - 1])) h -= 1;
  const k = [1, 2].find((x) => h >= x && headLines(lines.slice(h - x, h), 0) === x);
  return k ? at(h - k) : null;
}
const PIECES_MAX = 200;
export function ownPart(text, known) {
  const src = String(text ?? '');
  const t = src.trim() ? trailingQuote(src) : null;
  if (!t) return src;
  const pieces = quotedPieces(t.quote);
  if (pieces.length > PIECES_MAX) return src;
  const texts = pieces.length ? known() : [];
  return pieces.every((p) => texts.some((k) => holds(k, p))) ? t.own : src;
}
