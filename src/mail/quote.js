// Zitat der Ausgangsmail in einem Antwort-Entwurf (Sascha 18.12.2026, Thema 139: „Soll einfach unten der bisherige
// Verlauf sein“): wie eine normale Gmail-Antwort, im HTML als gmail_quote mit Attributzeile, im Klartext mit „> “.
// Zitiert wird nur der Body (messageText: erster text/plain- bzw. text/html-Teil, nie Anhänge). Das Gmail-API liefert
// bei format=full die Teile schon ohne Transfer-Kodierung (base64/quoted-printable), als base64url; decodePart
// dekodiert base64url und den Zeichensatz des Teils.
//
// Das zitierte HTML ist fremder Inhalt und kommt nie roh in den Entwurf: sanitizeHtml baut jedes Tag aus geprüften
// Teilen neu (kein Durchreichen von Rohtext zwischen < und >).

import { headerOf, messageText } from '../gmail.js';

// Elemente, die samt Inhalt wegfallen: ausführbarer oder eingebetteter Inhalt, Kopf und Stilblöcke (die würden die
// ganze Antwort umformatieren oder Text verstecken).
const DROP_WITH_CONTENT = new Set(['script', 'style', 'head', 'title', 'iframe', 'frame', 'frameset', 'object', 'embed',
  'applet', 'noscript', 'noembed', 'noframes', 'template', 'svg', 'math', 'xmp', 'plaintext', 'textarea', 'select']);
// Tags, die wegfallen, deren Inhalt aber bleibt (Dokumentrahmen, Formulare, Metadaten).
const DROP_TAG = new Set(['html', 'body', 'base', 'meta', 'link', 'form', 'input', 'button', 'option', 'param', 'source', 'track']);
// Attribute mit URL: nur ungefährliche Schemata.
const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'background', 'poster', 'cite', 'longdesc', 'lowsrc',
  'dynsrc', 'data', 'xlink:href', 'usemap', 'codebase', 'manifest', 'ping', 'srcset']);
const ATTR_NAME = /^[a-z_][a-z0-9_.:-]*$/;
// Leere Elemente: kein End-Tag, kommen nie auf den Stapel offener Elemente (PR #22).
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
// style: nur diese Eigenschaften (Farben, Schrift, Abstände, Ränder, Ausrichtung, Maße; PR #22). position, z-index,
// display, opacity, transform, background(-image) u. ä. fallen weg: damit ließe sich das Zitat über unseren Text legen
// oder Text verstecken.
const STYLE_PROPS = new Set(['color', 'background-color', 'font', 'font-family', 'font-size', 'font-style', 'font-weight',
  'font-variant', 'line-height', 'letter-spacing', 'word-spacing', 'text-decoration', 'text-transform', 'text-indent',
  'text-align', 'vertical-align', 'white-space', 'width', 'height', 'min-width', 'max-width', 'min-height', 'max-height',
  'border-collapse', 'border-spacing', 'list-style-type']);
const STYLE_PREFIX = /^(margin|padding|border)(-(top|right|bottom|left))?(-(width|style|color|radius))?$|^border-(top|bottom)-(left|right)-radius$/;
const ALLOWED_SCHEMES = ['http', 'https', 'mailto', 'tel'];
const TAG_NAME = /^[a-z][a-z0-9-]*/;

const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/** Entities für die Prüfung auflösen (&#106; &#x6A; &colon; …), damit „java&#115;cript:“ nicht durchrutscht. */
function decodeForCheck(v) {
  return String(v)
    // führende Nullen sind beliebig lang erlaubt („&#0000000000106;“, PR #22)
    .replace(/&#x0*([0-9a-f]{1,6});?/gi, (_, h) => safeChar(parseInt(h, 16)))
    .replace(/&#0*(\d{1,7});?/g, (_, d) => safeChar(Number(d)))
    .replace(/&(colon|tab|newline|lpar|rpar|sol|bsol|period);/gi, (_, n) => ({ colon: ':', tab: '\t', newline: '\n', lpar: '(', rpar: ')', sol: '/', bsol: '\\', period: '.' })[n.toLowerCase()]);
}
const safeChar = (c) => (c > 0 && c < 0x110000 ? String.fromCodePoint(c) : '');

/** Zulässiger URL-Wert? Gesperrt: javascript:, vbscript:, data: (außer Bilder in src), auch versteckt durch Entities/Leerzeichen. */
function urlOk(name, value) {
  const v = decodeForCheck(value).replace(/[\u0000-\u0020\u007f-\u00a0\u200b-\u200f\u2028\u2029\ufeff]/g, '').toLowerCase();
  if (name === 'srcset') return !/(?:^|,)(?:javascript|vbscript|data|livescript|mocha):/.test(v) && !v.includes('script:');
  // Schema = alles vor dem ersten „:“, sofern davor kein „/“, „?“ oder „#“ steht; was keine erlaubte Form hat (auch
  // ungelöste Entities wie „&#x…;avascript“), wird abgelehnt (PR #22)
  const kopf = v.split(/[/?#]/, 1)[0];
  if (!kopf.includes(':')) return true; // relativ, #anker
  const scheme = kopf.slice(0, kopf.indexOf(':'));
  if (scheme === 'data') return name === 'src' && /^data:image\/(png|gif|jpe?g|webp);/.test(v);
  return ALLOWED_SCHEMES.includes(scheme);
}

/** style-Wert → nur erlaubte Eigenschaften mit harmlosen Werten, als „a:b;c:d“; '' wenn nichts bleibt. */
function cleanStyle(value) {
  const out = [];
  for (const decl of decodeForCheck(value).split(';')) {
    const c = decl.indexOf(':');
    if (c < 0) continue;
    const prop = decl.slice(0, c).trim().toLowerCase();
    const val = decl.slice(c + 1).trim();
    if (!(STYLE_PROPS.has(prop) || STYLE_PREFIX.test(prop)) || !val) continue;
    // keine CSS-Escapes, Funktionen mit URL/Ausdruck, Kommentare, spitze Klammern oder Anführungszeichen-Tricks
    if (/[\\<>{}]|\/\*|url\s*\(|expression|javascript:|vbscript:|-moz-binding|behavior|@import|image-set|var\s*\(/i.test(val)) continue;
    out.push(`${prop}:${val}`);
  }
  return out.join(';');
}

/** Attribute eines Start-Tags (Text zwischen Name und „>“) → [[name, wert|null]]. Linear, ohne Rückverfolgung. */
function parseAttrs(s) {
  const out = [];
  let i = 0;
  while (i < s.length) {
    const start = i;
    while (i < s.length && /[\s/]/.test(s[i])) i++;
    if (i >= s.length) break;
    let j = i;
    while (j < s.length && !/[\s/=>]/.test(s[j])) j++;
    const name = s.slice(i, j).toLowerCase();
    i = j;
    while (i < s.length && /\s/.test(s[i])) i++;
    let value = null;
    if (s[i] === '=') {
      i++;
      while (i < s.length && /\s/.test(s[i])) i++;
      if (s[i] === '"' || s[i] === "'") {
        const q = s[i];
        const e = s.indexOf(q, i + 1);
        value = s.slice(i + 1, e < 0 ? s.length : e);
        i = e < 0 ? s.length : e + 1;
      } else {
        let e = i;
        while (e < s.length && !/\s/.test(s[e])) e++;
        value = s.slice(i, e);
        i = e;
      }
    }
    if (name) out.push([name, value]);
    if (i === start) i++;
  }
  return out;
}

/** Ende eines Tags ab `from` (Index des „>“), Anführungszeichen in Attributen beachtet; -1 ohne Ende. */
function tagEnd(src, from) {
  for (let i = from; i < src.length; i++) {
    const c = src[i];
    if (c === '>') return i;
    if (c !== '=') continue;
    let j = i + 1;
    while (j < src.length && /\s/.test(src[j])) j++;
    if (src[j] === '"' || src[j] === "'") {
      const e = src.indexOf(src[j], j + 1);
      if (e === -1) return -1;
      i = e;
    }
  }
  return -1;
}

/**
 * Fremdes HTML für das Zitat entschärfen: script/style/iframe/… samt Inhalt weg, Kommentare und Doctype weg,
 * Ereignis-Attribute (on…), srcdoc und gefährliche URLs (javascript:, vbscript:, data: außer Bildern) weg, style mit
 * expression()/url(javascript:) weg. Jedes erhaltene Tag wird aus Name und geprüften Attributen neu geschrieben;
 * ein „<“ ohne Ende wird als Text maskiert. Ein Durchlauf, linear in der Länge.
 */
export function sanitizeHtml(html) {
  const src = String(html ?? '');
  const lower = src.toLowerCase();
  let out = '';
  let i = 0;
  // Stapel offener Elemente: ein End-Tag ohne passendes offenes Element fällt weg, sonst würde fremder Text aus dem
  // Zitat-Block ausbrechen („</blockquote></div>“, PR #22); am Ende wird alles Offene rückwärts geschlossen.
  const offen = [];
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt === -1) { out += src.slice(i); break; }
    out += src.slice(i, lt);
    // Kommentar (auch bedingte Kommentare mit Skript darin)
    if (src.startsWith('<!--', lt)) {
      const e = src.indexOf('-->', lt + 4);
      if (e === -1) break;
      i = e + 3;
      continue;
    }
    const closing = src[lt + 1] === '/';
    const nameStart = lt + (closing ? 2 : 1);
    const name = TAG_NAME.exec(lower.slice(nameStart, nameStart + 40))?.[0] ?? '';
    if (!name) {
      // <!DOCTYPE …>, <?xml …?>, </ …>: weg; ein freies „<“ ist Text
      if (/^[!?/]/.test(src[lt + 1] ?? '')) {
        const e = src.indexOf('>', lt + 1);
        if (e === -1) break;
        i = e + 1;
      } else { out += '&lt;'; i = lt + 1; }
      continue;
    }
    const gt = tagEnd(src, nameStart + name.length);
    if (gt === -1) { out += escapeHtml(src.slice(lt)); break; }
    i = gt + 1;
    if (DROP_WITH_CONTENT.has(name)) {
      if (closing) continue;
      if (/\/\s*$/.test(src.slice(nameStart, gt))) continue; // <svg/>
      const e = lower.indexOf(`</${name}`, i);
      if (e === -1) break; // nicht geschlossen: der Rest gehört dazu
      const c = src.indexOf('>', e);
      if (c === -1) break;
      i = c + 1;
      continue;
    }
    if (DROP_TAG.has(name)) continue;
    if (closing) {
      const k = offen.lastIndexOf(name);
      if (k === -1) continue;
      while (offen.length > k) out += `</${offen.pop()}>`;
      continue;
    }
    const roh = parseAttrs(src.slice(nameStart + name.length, gt));
    // eingebettetes Bild (cid:) kann im Entwurf nicht angezeigt werden: an seiner Stelle der alt-Text (PR #22)
    if (name === 'img') {
      const srcWert = roh.find(([a]) => a === 'src')?.[1];
      if (srcWert != null && /^cid:/.test(decodeForCheck(srcWert).replace(/[\u0000-\u0020]/g, '').toLowerCase())) {
        const alt = roh.find(([a]) => a === 'alt')?.[1]?.trim();
        if (alt) out += `[${escapeHtml(decodeForCheck(alt))}]`;
        continue;
      }
    }
    const attrs = [];
    for (const [a, v] of roh) {
      if (!ATTR_NAME.test(a) || a.startsWith('on') || a === 'srcdoc' || a.startsWith('xmlns') || a === 'is') continue;
      if (v == null) { attrs.push(a); continue; }
      if (URL_ATTRS.has(a) && !urlOk(a, v)) continue;
      if (a === 'style') {
        const st = cleanStyle(v);
        if (st) attrs.push(`style="${escapeHtml(st)}"`);
        continue;
      }
      // Wert neu maskieren: vorhandene Entities bleiben, Anführungszeichen und spitze Klammern werden zu Entities
      attrs.push(`${a}="${String(v).replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')}"`);
    }
    out += `<${name}${attrs.length ? ` ${attrs.join(' ')}` : ''}>`;
    if (!VOID.has(name)) offen.push(name);
  }
  while (offen.length) out += `</${offen.pop()}>`;
  return out;
}

/** Attributzeile wie Gmail: „On <Date> <From> wrote:“ (Kopfzeilen der Ausgangsmail, ohne Umbrüche). */
export function attribution(msg) {
  const eine = (s) => String(s ?? '').replace(/[\r\n]+/g, ' ').trim();
  const datum = eine(headerOf(msg, 'Date'));
  const von = eine(headerOf(msg, 'From'));
  return `On ${[datum, von].filter(Boolean).join(' ')} wrote:`;
}

/**
 * Zitat der Ausgangsmail (format=full) für beide Entwurfsformen.
 * @returns {{ text: string, html: string }}  text: „On … wrote:“ und jede Zeile mit „> “; html: gmail_quote-Block.
 */
export function buildQuote(msg) {
  const { text, html, source, truncated, htmlTruncated } = messageText(msg);
  const kopf = attribution(msg);
  // aus HTML gewonnener Text (htmlToText) trägt Leerzeichen an Stelle der Tags: Zeilenränder dann glätten
  const zeilen = String(text ?? '').replace(/\r\n?/g, '\n').replace(/\n+$/, '').split('\n').map((z) => (source === 'html' ? z.trim() : z));
  if (truncated) zeilen.push('[…]');
  const textZitat = `${kopf}\n${zeilen.map((z) => `> ${z}`).join('\n')}`;
  // gekürzter HTML-Teil: bis zum letzten vollständigen „>“ zurück, damit kein halbes Tag als Text erscheint (PR #22)
  const inhalt = html != null && html.trim()
    ? (htmlTruncated ? `${sanitizeHtml(html.slice(0, html.lastIndexOf('>') + 1))} […]` : sanitizeHtml(html))
    : escapeHtml(String(text ?? '').replace(/\r\n?/g, '\n').replace(/\n+$/, '')).replace(/\n/g, '<br>\n') + (truncated ? '<br>\n[…]' : '');
  const htmlZitat = `<div class="gmail_quote"><div dir="ltr" class="gmail_attr">${escapeHtml(kopf)}<br></div>`
    + `<blockquote class="gmail_quote" style="margin:0 0 0 .8ex;border-left:1px #ccc solid;padding-left:1ex">${inhalt}</blockquote></div>`;
  return { text: textZitat, html: htmlZitat };
}

/** Text bzw. HTML des Entwurfs mit angehängtem Zitat (genau eins von text/html ist gesetzt). */
export function withQuote({ text, html }, quote) {
  if (typeof html === 'string') return { html: `${html}<br><br>${quote.html}` };
  return { text: `${String(text).replace(/\n+$/, '')}\n\n${quote.text}\n` };
}
