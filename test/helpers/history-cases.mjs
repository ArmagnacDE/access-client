// Erfundene Verläufe für den Verlauf unter Antwort-Entwürfen (S578). Dieselben Fälle prüfen test/access-mail-history.test.mjs
// (gegen gespeicherte Ergebnisse der Support-App) und test/support-app-contract.test.mjs (gegen ihren Code).
import { createHash } from 'node:crypto';
import { DOM } from './google-mail-fake.mjs';

export const BOX = `hello@${DOM}`;
export const SHOP = `Shop Beispiel <${BOX}>`;
export const ERIKA = 'Erika Beispiel <erika@kunde.example>';
export const SPED = 'Spedition Muster <dispo@spedition.example>';
const T0 = Date.parse('2026-11-24T09:00:00Z');
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64url');
export const part = (mimeType, s) => ({ mimeType, filename: '', headers: [{ name: 'Content-Type', value: `${mimeType}; charset="UTF-8"` }], body: { size: s.length, data: b64(s) } });
const PHOTO = { mimeType: 'image/jpeg', filename: 'foto.jpg', headers: [], body: { attachmentId: 'a1', size: 9 } };

/** Verlauf „t-1“ aus Kurzform: { n1: {…}, n2: {…} }, je eine Stunde auseinander. */
export function thread(...list) {
  return Object.fromEntries(list.map(({ from = ERIKA, to = SHOP, cc, bcc, replyTo, text, html, body, labels, at }, i) => {
    const ours = from === SHOP;
    const headers = { From: from, To: to, ...(cc ? { Cc: cc } : {}), ...(bcc ? { Bcc: bcc } : {}), ...(replyTo ? { 'Reply-To': replyTo } : {}), ...(at === null ? {} : { Date: new Date(T0 + i * 3_600_000).toUTCString().replace('GMT', '+0000') }), Subject: 'Frage zur Lieferung', 'Message-ID': `<n${i + 1}@kunde.example>` };
    const parts = body ?? (html == null ? part('text/plain', text ?? '') : text == null ? part('text/html', html) : { mimeType: 'multipart/alternative', filename: '', parts: [part('text/plain', text), part('text/html', html)] });
    return [`n${i + 1}`, { labels: labels ?? (ours ? ['SENT'] : ['INBOX']), headers, body: parts, thread: 't-1', ...(at === null ? {} : { internalDate: String(T0 + i * 3_600_000) }) }];
  }));
}
const HEAD_1 = 'Am Di., 24. Nov. 2026 um 10:00 Uhr schrieb Erika Beispiel <erika@kunde.example>:';
const HEAD_2 = `Am Di., 24. Nov. 2026 um 11:00 Uhr schrieb Shop Beispiel <${BOX}>:`;
const q = (s, mark = '> ') => s.split('\n').map((l) => `${mark}${l}`).join('\n');
const EINS = 'EINS: Wann kommt mein Paket mit den drei Flaschen?\n\nGruß Erika';
export const ZWEI = 'ZWEI: Es ist seit heute früh unterwegs zu Dir.\n\nViele Grüße\nNina';
export const DREI = 'DREI: Danke, und die  Rechnung?\n\n„Gruß“ & <Erika> 🙂';
const FORM = (text) => `Du hast eine neue Nachricht über das Kontaktformular deines Onlineshops erhalten.\n\nLändercode:\nDE\n\nName:\nErika Beispiel\n\nE-Mail:\nerika@kunde.example\n\nText:\n${text}`;
const form = (text) => ({ from: 'Shop Beispiel (Shopify) <mailer@shopify.com>', replyTo: 'erika@kunde.example', text: FORM(text) });
const TO_SPED = { from: SHOP, to: SPED };

/**
 * Je Fall: mails (Kurzform), args (zusätzliche Argumente), has/not (Text, der genau einmal bzw. nie im Entwurf steht), single
 * (nur eine Nachricht: Zitat wie vor S578), own (unser Ergebnis weicht bewusst von dem der App ab: strenger).
 */
export const CASES = {
  'eine Nachricht': { mails: [{ text: EINS }], has: ['EINS'], single: true },
  'eine Nachricht, HTML': { mails: [{ html: '<div>EINS: Wann kommt <b>mein Paket</b>?</div><div><a href="https://kunde.example/x">Link</a><img src="cid:x" alt="Foto"></div>' }], has: ['EINS'], single: true },
  Kontaktformular: { mails: [form('EINS: Wann kommt mein Paket?')], has: ['EINS'], single: true },
  'drei Nachrichten, die sich gegenseitig zitieren': { mails: [
    { text: EINS },
    { from: SHOP, to: ERIKA, text: `${ZWEI}\n\n${HEAD_1}\n${q(EINS)}` },
    { text: `${DREI}\n\n${HEAD_2}\n${q(ZWEI)}\n>\n${q(`${HEAD_1}\n${q(EINS)}`)}` },
  ], has: ['EINS', 'ZWEI', 'DREI'] },
  // Aufbau vom 27.12.2026: Unsere gesendete Mail trägt die Kundenmail nicht
  'unsere Antwort zitiert die Kundenmail nicht': { mails: [{ text: EINS }, { from: SHOP, to: ERIKA, html: '<p>ZWEI: Es ist unterwegs.</p><p>Nina</p>' }], args: ['--to', 'erika@kunde.example'], has: ['EINS', 'ZWEI'] },
  'Kontaktformular mit Antwort': { mails: [form('EINS: Wann kommt mein Paket?'), { from: SHOP, to: 'erika@kunde.example', text: ZWEI }, { text: DREI }], has: ['EINS', 'ZWEI', 'DREI'] },
  'Formular mit unserem Postfach als Absender': { mails: [{ from: SHOP, replyTo: ERIKA, text: EINS, labels: ['INBOX'] }, { from: SHOP, to: ERIKA, text: ZWEI }, { text: DREI }], has: ['EINS', 'ZWEI', 'DREI'] },
  'HTML-Mails mit gmail_quote': { mails: [
    { html: '<div dir="ltr">EINS: Wann &amp; wo?<br><ul><li>Punkt</li></ul><script>böse()</script></div>' },
    { from: SHOP, to: ERIKA, text: ZWEI, html: '<p>ZWEI: Es ist unterwegs</p>' },
    { html: `<div>DREI: Danke</div><div class="gmail_quote"><div class="gmail_attr">${HEAD_2}<br></div><blockquote class="gmail_quote">ZWEI: Es ist</blockquote></div>` },
  ], has: ['EINS', 'ZWEI', 'DREI'], not: ['böse'] },
  'Text, Foto, Text und doppelte Fassung': { mails: [
    { body: { mimeType: 'multipart/mixed', filename: '', parts: [part('text/plain', 'EINS: vor dem Foto'), PHOTO, part('text/plain', '\nVIER: nach dem Foto')] } },
    { body: { mimeType: 'multipart/mixed', filename: '', parts: [part('text/plain', 'ZWEI: Grüße aus Köln'), part('text/html', '<p>ZWEI: Gr&uuml;&szlig;e aus K&ouml;ln</p>')] } },
  ], has: ['EINS', 'VIER', 'ZWEI'] },
  'doppelte Fassung mit seltenen Zeichen (Codex B6)': { mails: [
    { body: { mimeType: 'multipart/mixed', filename: '', parts: [part('text/plain', 'EINS: Preis → 75 € für Šibenik, α und œuf'), part('text/html', '<p>EINS: Preis &rarr; 75 &euro; f&uuml;r &Scaron;ibenik, &alpha; und &oelig;uf</p>')] } },
    { from: SHOP, to: ERIKA, text: ZWEI },
  ], args: ['--to', 'erika@kunde.example'], has: ['EINS', 'ZWEI'] },
  'Namen, Zeichen und Nachrichten ohne Text oder Datum': { mails: [
    { from: '"Beispiel: Erika; (Privat)" <erika@kunde.example>', text: 'EINS: <b>nicht fett</b>  zwei  Leerzeichen‮\n\n\n> alt zitiert\nweiter' },
    { from: 'Erika Eins Zwei Drei Vier Fünf Sechs Sieben <erika@kunde.example>', text: '' },
    { from: 'erika@kunde.example', text: '- ZWEI: https://kunde.example/a?b=1&c=2\r\n- Punkt', at: null },
  ], has: ['EINS', 'ZWEI', '[Nachricht ohne Text]'] },
  'zu langer Verlauf': { mails: [{ text: `EINS ${'alt '.repeat(9000)}` }, { text: `ZWEI ${'mitte '.repeat(9000)}` }, { text: `DREI ${'"neu" '.repeat(9000)}` }],
    has: ['DREI', '[Die 2 ältesten Nachrichten fehlen, Verlauf zu lang]'], not: ['EINS', 'ZWEI'] },
  'neueste Nachricht zu lang': { mails: [{ text: EINS }, { text: `DREI ${'neu '.repeat(40_000)}` }], has: ['DREI', '[Rest dieser Nachricht fehlt, zu lang]'], not: ['EINS'] },
  'Papierkorb und Entwurf im Papierkorb': { mails: [{ text: EINS }, { text: 'WEG: gelöschte Nachricht', labels: ['TRASH'] }, { text: 'ENTWURF verworfen', labels: ['DRAFT', 'TRASH'] },
    { text: `${DREI}\n\n${HEAD_1}\n${q('WEG: gelöschte Nachricht')}` }], has: ['EINS', 'DREI'], not: ['WEG', 'ENTWURF'] },
  'Spedition: Entwurf an die Kundin': { mails: [
    { text: EINS },
    { ...TO_SPED, text: `INTERN: Bitte die Sendung noch heute prüfen, Kundin ist verärgert.\n\n---------- Forwarded message ---------\nVon: ${ERIKA}\nDate: Di., 24. Nov. 2026 um 10:00 Uhr\nSubject: Frage zur Lieferung\nTo: ${SHOP}\n\n${EINS}` },
    { from: SPED, text: 'SPEDITION: Das Paket liegt im falschen Depot, unser Fehler.' },
    { from: SHOP, to: ERIKA, text: ZWEI },
    { text: DREI },
  ], has: ['EINS', 'ZWEI', 'DREI'], not: ['INTERN', 'SPEDITION', 'verärgert', 'spedition.example'] },
  'mehrere Empfänger': { mails: [{ text: EINS }, { from: SHOP, to: ERIKA, cc: 'Max Muster <max@kunde.example>', text: ZWEI }, { cc: 'max@kunde.example', text: DREI }],
    args: ['--to', 'erika@kunde.example', '--cc', 'max@kunde.example'], has: ['ZWEI', 'DREI'], not: ['EINS'] },
  'Bcc zählt nicht als beteiligt': { mails: [{ text: EINS }, { from: SHOP, to: ERIKA, bcc: 'max@kunde.example', text: ZWEI }, { cc: 'max@kunde.example', text: DREI }],
    args: ['--to', 'erika@kunde.example', '--cc', 'max@kunde.example'], has: ['DREI'], not: ['EINS', 'ZWEI'] },
  'verändertes Zitat einer internen Mail': { mails: [
    { text: EINS },
    { ...TO_SPED, text: 'INTERN: Bitte die Sendung noch heute prüfen, Kundin ist verärgert.' },
    { from: SHOP, to: ERIKA, text: `ZWEI: Es ist unterwegs.\n\n${HEAD_2}\n> INTERN: Bitte die Sendung noch heute\n> prüfen, Kundin ist (sehr) verärgert.` },
    { text: DREI },
  ], has: ['EINS', 'DREI'], not: ['INTERN', 'ZWEI', 'verärgert'], own: true },
  'Spedition: Entwurf an die Spedition': { mails: [
    { text: EINS },
    { ...TO_SPED, text: 'INTERN: Bitte die Sendung noch heute prüfen.' },
    { from: SPED, text: `SPEDITION: Liegt im Depot.\n\n${HEAD_2}\n> INTERN: Bitte die Sendung noch heute prüfen.` },
  ], has: ['INTERN', 'SPEDITION'], not: ['EINS', 'erika@'] },
  'weitergeleitete Kundenmail, Entwurf an die Spedition': { mails: [
    { text: EINS },
    { ...TO_SPED, text: `WEITER: siehe unten\n\n---------- Forwarded message ---------\nVon: ${ERIKA}\nDate: Di., 24. Nov. 2026 um 10:00 Uhr\n\n${EINS}` },
    { from: SPED, text: 'SPEDITION: Liegt im Depot.' },
  ], has: ['SPEDITION'], not: ['EINS', 'WEITER', 'erika@'], own: true },
};
/** Ausgangsmail eines Falls: die letzte Nachricht, die kein Entwurf ist. */
export const lastId = (mails) => Object.keys(mails).filter((id) => !mails[id].labels.includes('DRAFT')).at(-1);
/** Ein Verlauf, wie er in test/fixtures/support-history.json steht: feste Domain, lange nur als Prüfsumme. */
export function stored(quote) {
  const s = quote.replaceAll(DOM, 'shop.example');
  return s.length > 5000 ? `sha256:${createHash('sha256').update(s).digest('hex')}` : s;
}
