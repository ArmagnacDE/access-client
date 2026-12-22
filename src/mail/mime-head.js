// Kopfzeilen einer rohen Mail (raw aus der Gmail-API) lesbar machen: für die Anzeige eines Entwurfs aus genau dem Inhalt,
// dessen Fingerabdruck danebensteht. Reicht für Anzeige und Vergleich, ist kein vollständiger MIME-Parser.

/** Bytes als UTF-8; was kein UTF-8 ist, als Latin-1 (alte Mails mit rohen Umlauten). */
function bytesToText(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return bytes.toString('latin1'); }
}

const WORD = '=\\?[^?\\s]+\\?[bq]\\?[^?\\s]*\\?=';
const WORDS_RE = new RegExp(`${WORD}(?:\\s+${WORD})*`, 'gi');
/** Kodierte Wörter (RFC 2047) dekodieren; benachbarte gehören zusammen, auch wenn ein Zeichen auf zwei verteilt ist. */
function decodeWords(value) {
  return value.replace(WORDS_RE, (lauf) => {
    const teile = [];
    for (const wort of lauf.split(/\s+/)) {
      const [, satz, art, inhalt] = wort.split('?');
      const zeichensatz = satz.replace(/\*.*$/, '').toLowerCase();
      const bytes = art.toLowerCase() === 'b' ? Buffer.from(inhalt, 'base64')
        : Buffer.from(inhalt.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1');
      if (teile.at(-1)?.zeichensatz === zeichensatz) teile.at(-1).bytes.push(bytes);
      else teile.push({ zeichensatz, bytes: [bytes] });
    }
    try { return teile.map((t) => new TextDecoder(t.zeichensatz).decode(Buffer.concat(t.bytes))).join(''); } catch { return lauf; }
  });
}

/**
 * Kopfzeilen aus `raw` (base64url), entfaltet und dekodiert, in der Form von payload.headers der Gmail-API.
 * @returns {Array<{ name: string, value: string }>}
 */
export function rawHeaders(raw) {
  const kopf = Buffer.from(raw, 'base64url').toString('latin1').split(/\r?\n\r?\n/, 1)[0];
  return kopf.replace(/\r?\n(?=[ \t])/g, '').split(/\r?\n/).filter((z) => z.indexOf(':') > 0).map((z) => {
    const i = z.indexOf(':');
    return { name: z.slice(0, i).trim(), value: decodeWords(bytesToText(Buffer.from(z.slice(i + 1), 'latin1')).trim()) };
  });
}
