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

// Nur für den Wortvergleich zweier Fassungen (die App nimmt die ganze HTML-Tabelle): Es zählen Buchstaben und Ziffern, darum stehen
// hier nur solche Zeichen; jeder andere Name („&rarr;“) ist ein Zeichen ohne Wort.
const LETTERS = new Map((
  'aacute:á agrave:à acirc:â auml:ä atilde:ã aogon:ą abreve:ă aring:å amacr:ā cacute:ć ccirc:ĉ ccedil:ç ccaron:č cdot:ċ dcaron:ď '
  + 'dstrok:đ eacute:é egrave:è ecirc:ê euml:ë eogon:ę ecaron:ě edot:ė emacr:ē eth:ð gacute:ǵ gcirc:ĝ gbreve:ğ gdot:ġ hcirc:ĥ '
  + 'hstrok:ħ hslash:ℏ iacute:í igrave:ì icirc:î iuml:ï itilde:ĩ iogon:į imacr:ī inodot:ı jcirc:ĵ kcedil:ķ lacute:ĺ lcedil:ļ '
  + 'lcaron:ľ lstrok:ł lmidot:ŀ nacute:ń ntilde:ñ ncedil:ņ ncaron:ň oacute:ó ograve:ò ocirc:ô ouml:ö otilde:õ omacr:ō oslash:ø '
  + 'odblac:ő racute:ŕ rcedil:ŗ rcaron:ř sacute:ś scirc:ŝ scedil:ş scaron:š tcedil:ţ tcaron:ť tstrok:ŧ uacute:ú ugrave:ù ucirc:û '
  + 'uuml:ü utilde:ũ uogon:ų ubreve:ŭ uring:ů umacr:ū udblac:ű wcirc:ŵ yacute:ý ycirc:ŷ yuml:ÿ zacute:ź zcaron:ž zdot:ż Aacute:Á '
  + 'Agrave:À Acirc:Â Auml:Ä Atilde:Ã Aogon:Ą Abreve:Ă Aring:Å Amacr:Ā Cacute:Ć Ccirc:Ĉ Ccedil:Ç Ccaron:Č Cdot:Ċ Dcaron:Ď Dstrok:Đ '
  + 'Eacute:É Egrave:È Ecirc:Ê Euml:Ë Eogon:Ę Ecaron:Ě Edot:Ė Emacr:Ē Gcirc:Ĝ Gcedil:Ģ Gbreve:Ğ Gdot:Ġ Hcirc:Ĥ Hstrok:Ħ Iacute:Í '
  + 'Igrave:Ì Icirc:Î Iuml:Ï Itilde:Ĩ Iogon:Į Idot:İ Imacr:Ī Jcirc:Ĵ Kcedil:Ķ Lacute:Ĺ Lcedil:Ļ Lcaron:Ľ Lstrok:Ł Lmidot:Ŀ '
  + 'Nacute:Ń Ntilde:Ñ Ncedil:Ņ Ncaron:Ň Oacute:Ó Ograve:Ò Ocirc:Ô Ouml:Ö Otilde:Õ Omacr:Ō Oslash:Ø Odblac:Ő Racute:Ŕ Rcedil:Ŗ '
  + 'Rcaron:Ř Sacute:Ś Scirc:Ŝ Scedil:Ş Scaron:Š Tcedil:Ţ Tcaron:Ť Tstrok:Ŧ Uacute:Ú Ugrave:Ù Ucirc:Û Uuml:Ü Utilde:Ũ Uogon:Ų '
  + 'Ubreve:Ŭ Uring:Ů Umacr:Ū Udblac:Ű Wcirc:Ŵ Yacute:Ý Ycirc:Ŷ Yuml:Ÿ Zacute:Ź Zcaron:Ž Zdot:Ż alpha:α beta:β gamma:γ delta:δ '
  + 'epsilon:ε epsi:ε zeta:ζ eta:η theta:θ iota:ι kappa:κ lambda:λ mu:μ nu:ν xi:ξ omicron:ο pi:π rho:ρ sigma:σ sigmaf:ς tau:τ '
  + 'upsilon:υ upsi:υ phi:φ chi:χ psi:ψ omega:ω Alpha:Α Beta:Β Gamma:Γ Delta:Δ Epsilon:Ε Zeta:Ζ Eta:Η Theta:Θ Iota:Ι Kappa:Κ '
  + 'Lambda:Λ Mu:Μ Nu:Ν Xi:Ξ Omicron:Ο Pi:Π Rho:Ρ Sigma:Σ Tau:Τ Upsilon:Υ Upsi:ϒ Phi:Φ Chi:Χ Psi:Ψ Omega:Ω ordf:ª ordm:º szlig:ß '
  + 'ETH:Ð thorn:þ THORN:Þ fnof:ƒ kgreen:ĸ OElig:Œ oelig:œ AElig:Æ aelig:æ IJlig:Ĳ ijlig:ĳ imath:ı sup1:¹ sup2:² sup3:³ frac12:½ '
  + 'frac14:¼ frac34:¾ micro:µ eng:ŋ ENG:Ŋ'
).split(' ').map((x) => x.split(':')));
const decodeEntities = (s) => s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|([a-z][a-z0-9]{1,30}));/gi, (_, hex, dec, name) => {
  if (name) return LETTERS.get(name) ?? ' ';
  const c = hex ? parseInt(hex, 16) : Number(dec);
  return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : ' ';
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

/** Jede Textfassung der Mail einzeln (auch die, die mailText nicht nimmt); aus HTML ohne Zitat. */
export function textVersions(m) {
  return [mailText(m), ...textLeaves(m?.payload).map((p) => messageText({ payload: p }).text)];
}
const textLeaves = (p, depth = 0) => (!p || depth > DEPTH_MAX || p.filename || isAttachment(p) ? []
  : Array.isArray(p.parts) ? p.parts.flatMap((c) => textLeaves(c, depth + 1)) : /^text\/(plain|html)$/.test(typeOf(p)) ? [p] : []);
/** Linkziele aus dem HTML vor dem ersten Zitat, je Zeile eins: Der Text daraus nennt sie nicht, ein Zitat im Klartext schon. */
export function linkTargets(m) {
  return textLeaves(m?.payload).flatMap((p) => {
    const own = String(messageText({ payload: p }).html ?? '').split(/<blockquote|<[^<>]*gmail_quote/i, 1)[0];
    return [...own.matchAll(/\shref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)].map((x) => (x[1] ?? x[2]).replace(/&amp;/gi, '&').trim());
  }).join('\n');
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
