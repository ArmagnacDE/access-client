// Text und Kopfzeilen einer Mail so lesen wie die Support-App (Stand support f33737c, 27.12.2026: lib/mail-text.mjs,
// lib/mailbox.mjs addressesOf/nameOf/ticketSender, lib/contact-form.mjs). Reine Logik ohne Netz. Weicht hier etwas ab, meldet
// die App bei Entwürfen mit Verlauf „im Zitat geändert“; test/support-app-contract.test.mjs prüft das gegen ihren Code.

import { emailOf, headerOf, messageText, PART_MAX } from '../gmail.js';
import { dropQuotes } from './support-quotes.js';

// ---------- Text (mail-text.mjs) ----------

const DEPTH_MAX = 40;
const typeOf = (p) => String(p?.mimeType ?? '').toLowerCase();
const isAttachment = (p) => /^\s*attachment\b/i.test(String((p?.headers ?? []).find((h) => String(h?.name).toLowerCase() === 'content-disposition')?.value ?? ''));

/** Textteile in Reihenfolge, von multipart/alternative eine Fassung (Klartext zuerst); nie Anhänge oder angehängte Mails. */
function textParts(p, depth = 0) {
  const type = typeOf(p);
  if (!p || depth > DEPTH_MAX || p.filename || isAttachment(p) || type.startsWith('message/')) return [];
  if (Array.isArray(p.parts)) {
    const children = p.parts.map((c) => textParts(c, depth + 1));
    if (type !== 'multipart/alternative') return children.flat();
    return (children.find((c) => c.some((x) => x.plain)) ?? children.find((c) => c.length) ?? []).map((x) => ({ ...x, version: true }));
  }
  if (type !== 'text/plain' && type !== 'text/html') return [];
  const { text } = messageText({ payload: p });
  return text.trim() ? [{ plain: type === 'text/plain', text }] : [];
}

// Nur für den Vergleich zweier Fassungen. Die App nimmt die ganze HTML-Tabelle; hier reichen Latin-1 und die üblichen Satzzeichen.
const LATIN1 = ('nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest '
  + 'Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig '
  + 'agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml').split(' ');
const NAMED = new Map([...LATIN1.map((n, i) => [n, String.fromCharCode(160 + i)]), ['amp', '&'], ['lt', '<'], ['gt', '>'], ['quot', '"'], ['apos', "'"], ['euro', '€'], ['ndash', '–'], ['mdash', '—'],
  ['hellip', '…'], ['bull', '•'], ['lsquo', '‘'], ['rsquo', '’'], ['sbquo', '‚'], ['ldquo', '“'], ['rdquo', '”'], ['bdquo', '„'], ['oelig', 'œ'], ['OElig', 'Œ'], ['trade', '™'], ['zwnj', '\u200c']]);
const decodeEntities = (s) => s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|([a-z][a-z0-9]{1,9}));/gi, (all, hex, dec, name) => {
  if (name) return NAMED.get(name) ?? all;
  const c = hex ? parseInt(hex, 16) : Number(dec);
  return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : all;
});
const wordsOf = (s) => (s.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).join(' ');
const withoutLinks = (s) => s.replace(/\[cid:[^\]\s]*\]|<?(?:https?:\/\/|mailto:)[^\s<>]+>?/gi, ' ');

/** Ganzer Text der Mail (format full). HTML neben Klartext ohne multipart/alternative fällt nur weg, wenn es derselbe Text ist. */
export function mailText(m) {
  let parts = textParts(m?.payload);
  const plain = parts.filter((x) => x.plain).map((x) => x.text);
  if (plain.length && plain.length !== parts.length) {
    const known = new Set([...plain, plain.join('\n')].flatMap((t) => [t, dropQuotes(t)]).flatMap((t) => [wordsOf(t), wordsOf(withoutLinks(t))]));
    parts = parts.filter((x) => { const w = x.plain || x.version ? '' : wordsOf(decodeEntities(x.text)); return !w || !known.has(w); });
  }
  if (!parts.length) return messageText(m).text;
  if (parts.length === 1) return parts[0].text;
  return parts.map((x, i) => (i ? x.text.replace(/^\s*\n/, '') : x.text).trimEnd()).join('\n\n').slice(0, PART_MAX);
}

// ---------- Adressen (mailbox.mjs) ----------

const ADDR_RE = /^[^@\s<>",;:()\\]+@[^@\s<>",;:()\\]+$/;
/** Kommentare im Anzeigenamen („Erika (Firma) <e@…>“) ausblenden; null, wenn darin eine Adresse stecken könnte. */
function withoutDisplayComments(entry) {
  const lt = entry.indexOf('<');
  if (lt < 0 || /[()]/.test(entry.slice(lt))) return null;
  let display = entry.slice(0, lt);
  const innermost = /\(([^()]*)\)/;
  for (let m = innermost.exec(display); m; m = innermost.exec(display)) {
    if (/[@<>"]/.test(m[1])) return null;
    display = display.slice(0, m.index) + ' ' + display.slice(m.index + m[0].length);
  }
  return /[()]/.test(display) ? null : display + entry.slice(lt);
}
/**
 * Adressen einer Kopfzeile, klein, streng: Was Anzeige und Ziel auseinanderbringen könnte, ergibt null statt einer Vermutung.
 * Leere Kopfzeile: [].
 * @returns {string[]|null}
 */
export function headerAddresses(v) {
  const raw = String(v ?? '');
  if (!raw.trim()) return [];
  if (raw.includes('\\')) return null;
  const parts = [];
  let cur = '';
  let quoted = false;
  let angle = false;
  let depth = 0;
  for (const ch of raw) {
    if (ch === '"' && !angle) quoted = !quoted;
    else if (ch === '<' && !quoted) { if (angle) return null; angle = true; }
    else if (ch === '>' && !quoted) { if (!angle) return null; angle = false; }
    else if (ch === '(' && !quoted && !angle) depth += 1;
    else if (ch === ')' && !quoted && !angle) { if (depth === 0) return null; depth -= 1; }
    if (ch === ',' && !quoted && !angle && depth === 0) { parts.push(cur); cur = ''; } else cur += ch;
  }
  if (quoted || angle || depth !== 0) return null;
  parts.push(cur);
  const out = [];
  for (const p of parts) {
    let bare = p.replace(/"[^"]*"/g, '""');
    if (!bare.trim()) return null;
    if (/[()]/.test(bare)) bare = withoutDisplayComments(bare);
    if (bare === null || /[();:]/.test(bare)) return null;
    let a = bare.trim();
    if (bare.includes('<')) {
      const m = /^([^<>]*)<([^<>]*)>\s*$/.exec(bare);
      if (!m || m[1].includes('@')) return null;
      a = m[2].trim();
    } else if (/[\s"]/.test(a)) return null;
    a = a.toLowerCase();
    if (!ADDR_RE.test(a) || a.includes('=?')) return null;
    out.push(a);
  }
  return out;
}

const nameOf = (from) => {
  const m = /^\s*"?([^"<]*?)"?\s*<[^>]+>\s*$/.exec(String(from ?? ''));
  return (m && m[1].trim()) || emailOf(from);
};
/** Adresse ist das Postfach selbst, auch mit +Zusatz. */
const isSelf = (a, mailbox) => {
  const [l, d] = String(a).toLowerCase().split('@');
  const [bl, bd] = String(mailbox).toLowerCase().split('@');
  return d === bd && l.split('+')[0] === bl;
};

// ---------- Kontaktformular des Shops (contact-form.mjs) ----------

const FORM_SENDER = 'mailer@shopify.com';
const INTRO = [/^du hast eine neue nachricht über das kontaktformular/i, /^you received a new message from your online store'?s contact form/i,
  /^vous avez reçu un nouveau message du formulaire de contact/i];
const FIELDS = new Map([
  ['ländercode', 'country'], ['country code', 'country'], ['indicatif de pays', 'country'],
  ['product', 'product'], ['produkt', 'product'], ['produit', 'product'],
  ['name', 'name'], ['nom', 'name'],
  ['e-mail', 'email'], ['email', 'email'], ['courriel', 'email'],
  ['text', 'body'], ['body', 'body'], ['corps', 'body'], ['nachricht', 'body'], ['message', 'body'],
]);
const LABEL = /^\s*([^\n:]{1,30}):\s*$/;
const FORM_ADDR = /^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
const CP1252 = new Map([...'€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008DŽ\u008F\u0090‘’“”•–—˜™š›œ\u009DžŸ'].map((ch, i) => [ch, 0x80 + i]));
/** UTF-8, als Windows-1252 gelesen („Ã¼“ statt „ü“), zurückwandeln, wenn das eindeutig geht. */
function repairMojibake(text) {
  if (!/[ÃÂ][\u0080-¿€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]/.test(text)) return text;
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const b = c < 0x100 ? c : CP1252.get(text[i]);
    if (b === undefined) return text;
    bytes[i] = b;
  }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return text; }
}
const onlyAddr = (v) => { const a = headerAddresses(v); return a?.length === 1 ? a[0] : null; };
/** { name, email } aus einer Kontaktformular-Mail von Shopify oder null. Reply-To muss die Adresse aus dem Formular sein. */
function contactForm({ from, replyTo, text }) {
  const rt = onlyAddr(from) === FORM_SENDER ? onlyAddr(replyTo) : null;
  if (!rt) return null;
  const t = repairMojibake(text.replace(/\r\n?/g, '\n')).trim();
  if (!INTRO.some((r) => r.test(t))) return null;
  const vals = {};
  let cur = null;
  for (const line of t.split('\n')) {
    const lab = LABEL.exec(line);
    const key = lab ? FIELDS.get(lab[1].trim().toLowerCase()) : undefined;
    if (key) {
      cur = key;
      if (key === 'body') break;
      if (key in vals) return null;
      vals[key] = '';
    } else if (cur) vals[cur] += `${line}\n`;
  }
  const email = String(vals.email ?? '').trim().toLowerCase();
  if (cur !== 'body' || !FORM_ADDR.test(email) || /@(.+\.)?shopify\.com$/.test(email) || rt !== email) return null;
  return { name: String(vals.name ?? '').replace(/\s+/g, ' ').trim().slice(0, 200), email };
}

/** { name, address } für die Kopfzeile im Verlauf: beim Kontaktformular der Kunde, nicht das Formular. */
export function senderOf(m, text, mailbox) {
  const from = headerOf(m, 'From');
  const replyTo = headerOf(m, 'Reply-To');
  const form = contactForm({ from, replyTo, text });
  let header = from;
  if (form) header = `${form.name} <${form.email}>`;
  // Formular mit unserem Postfach als Absender (ohne SENT): Wer schrieb, steht in Reply-To
  else if (!(m.labelIds ?? []).includes('SENT') && isSelf(emailOf(from), mailbox) && replyTo.trim() && !headerAddresses(replyTo)?.every((a) => isSelf(a, mailbox))) header = replyTo;
  return { name: nameOf(header), address: headerAddresses(header)?.[0] ?? '' };
}

/** Zeitpunkt: Eingang bei Gmail, sonst der Date-Kopf, sonst null. */
export function dateOf(m) {
  const ms = Number(m.internalDate);
  const t = Number.isFinite(ms) && ms > 0 ? ms : Date.parse(headerOf(m, 'Date'));
  return Number.isFinite(t) ? new Date(t) : null;
}
